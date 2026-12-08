// Spike S2: do conditional and Range GETs on an unknown-visibility object leak
// that a private object exists? Throwaway code; no unit tests.
package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	awshttp "github.com/aws/aws-sdk-go-v2/aws/transport/http"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/smithy-go"
	smithyhttp "github.com/aws/smithy-go/transport/http"

	"github.com/oluwatobiiloba/rumbu/spikes/harness"
)

const bodyLen = 100

func main() {
	targets, err := harness.Targets()
	if err != nil {
		fmt.Println("targets:", harness.Redact(err.Error()))
		os.Exit(1)
	}
	for _, t := range targets {
		runTarget(t)
	}
}

// obs is one observed response, reduced to the fields the leak check compares.
type obs struct {
	status int
	meta   bool // any x-amz-meta-* present
	clen   string
	etag   bool
	code   string // error code (SDK) or <Code> from XML body (raw)
	errTyp string // SDK error type
	nbody  int
}

func (o obs) cell() string {
	s := fmt.Sprintf("%d meta:%s len:%s etag:%s", o.status, yn(o.meta), o.clen, yn(o.etag))
	if o.code != "" {
		s += " code:" + o.code
	}
	return s
}

// sig is what must be equal for priv and missing (no leak).
func (o obs) sig() string {
	return fmt.Sprintf("%d|%v|%s|%v|%s|%s", o.status, o.meta, o.clen, o.etag, o.code, o.errTyp)
}

func yn(b bool) string {
	if b {
		return "y"
	}
	return "n"
}

var codeRe = regexp.MustCompile(`<Code>([^<]*)</Code>`)

type cond struct {
	id, desc string
	own      bool   // If-None-Match uses each object's own ETag
	ifRange  string // sent as If-Range (the SDK input has no field for it)
	apply    func(in *s3.GetObjectInput, etag string)
}

func conds() []cond {
	future := time.Now().Add(24 * time.Hour)
	return []cond{
		{id: "C0", desc: "no conditions", apply: func(*s3.GetObjectInput, string) {}},
		{id: "C1", desc: "If-None-Match: pub's ETag (same value for all three)", apply: func(in *s3.GetObjectInput, e string) { in.IfNoneMatch = aws.String(e) }},
		{id: "C1b", desc: "If-None-Match: the object's own ETag (pub's for missing)", own: true, apply: func(in *s3.GetObjectInput, e string) { in.IfNoneMatch = aws.String(e) }},
		{id: "C2", desc: `If-Match: "wrong"`, apply: func(in *s3.GetObjectInput, _ string) { in.IfMatch = aws.String(`"wrong"`) }},
		{id: "C3", desc: "If-Modified-Since: now+24h", apply: func(in *s3.GetObjectInput, _ string) { in.IfModifiedSince = &future }},
		{id: "C4", desc: "Range: bytes=0-9", apply: func(in *s3.GetObjectInput, _ string) { in.Range = aws.String("bytes=0-9") }},
		{id: "C5", desc: "Range: bytes=500-", apply: func(in *s3.GetObjectInput, _ string) { in.Range = aws.String("bytes=500-") }},
		{id: "C6", desc: `Range: bytes=0-9 + If-Range: "wrong"`, apply: func(in *s3.GetObjectInput, _ string) {
			in.Range = aws.String("bytes=0-9")
		}, ifRange: `"wrong"`},
	}
}

// opt adds the If-Range header, which s3.GetObjectInput cannot express.
func (c cond) opt() func(*s3.Options) {
	return func(o *s3.Options) {
		if c.ifRange != "" {
			o.APIOptions = append(o.APIOptions, smithyhttp.AddHeaderValue("If-Range", c.ifRange))
		}
	}
}

func put(ctx context.Context, t harness.Target, key, vis string, fill byte) error {
	_, err := t.Client.PutObject(ctx, &s3.PutObjectInput{
		Bucket: &t.Bucket, Key: &key,
		Body:        bytes.NewReader(bytes.Repeat([]byte{fill}, bodyLen)),
		ContentType: aws.String("application/octet-stream"),
		Metadata:    map[string]string{"rumbu-visibility": vis, "rumbu-classification": "none"},
	})
	return err
}

func sdkGet(ctx context.Context, t harness.Target, key string, c cond, etag string) obs {
	in := &s3.GetObjectInput{Bucket: &t.Bucket, Key: &key}
	c.apply(in, etag)
	o, err := t.Client.GetObject(ctx, in, c.opt())
	if err != nil {
		r := obs{errTyp: fmt.Sprintf("%T", err)}
		var re *awshttp.ResponseError
		if errors.As(err, &re) {
			r.status = re.HTTPStatusCode()
			if re.Response != nil && re.Response.Response != nil {
				r.clen = re.Response.Header.Get("Content-Length")
				r.etag = re.Response.Header.Get("ETag") != ""
				for k := range re.Response.Header {
					if strings.HasPrefix(strings.ToLower(k), "x-amz-meta-") {
						r.meta = true
					}
				}
			}
		}
		var ae smithy.APIError
		if errors.As(err, &ae) {
			r.code = ae.ErrorCode()
		}
		return r
	}
	defer o.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(o.Body, 4096))
	r := obs{status: 200, meta: len(o.Metadata) > 0, etag: aws.ToString(o.ETag) != "", errTyp: "nil", nbody: len(b)}
	if o.ContentRange != nil {
		r.status = 206
	}
	r.clen = fmt.Sprint(aws.ToInt64(o.ContentLength))
	return r
}

func rawGet(ctx context.Context, t harness.Target, key string, c cond, etag string) obs {
	in := &s3.GetObjectInput{Bucket: &t.Bucket, Key: &key}
	c.apply(in, etag)
	ps, err := t.Presign.PresignGetObject(ctx, in, s3.WithPresignExpires(5*time.Minute), s3.WithPresignClientFromClientOptions(c.opt()))
	if err != nil {
		return obs{code: "presign-error"}
	}
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, ps.URL, nil)
	for k, vs := range ps.SignedHeader {
		lk := strings.ToLower(k)
		if lk == "host" {
			continue
		}
		req.Header[k] = append([]string(nil), vs...)
	}
	res, err := t.HTTP.Do(req)
	if err != nil {
		return obs{code: "transport-error"}
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(res.Body, 4096))
	r := obs{status: res.StatusCode, etag: res.Header.Get("ETag") != "", nbody: len(b), errTyp: "-"}
	r.clen = res.Header.Get("Content-Length")
	if r.clen == "" {
		r.clen = fmt.Sprint(len(b))
	}
	for k := range res.Header {
		if strings.HasPrefix(strings.ToLower(k), "x-amz-meta-") {
			r.meta = true
		}
	}
	if m := codeRe.FindSubmatch(b); m != nil {
		r.code = string(m[1])
	}
	return r
}

func runTarget(t harness.Target) {
	ctx := context.Background()
	pfx := harness.Prefix("s2")
	keys := map[string]string{"pub": pfx + "pub", "priv": pfx + "priv", "missing": pfx + "missing"}
	fmt.Printf("\n### %s\n\n", t.Name)
	defer func() {
		for _, n := range []string{"pub", "priv", "missing"} {
			k := keys[n]
			_, _ = t.Client.DeleteObject(ctx, &s3.DeleteObjectInput{Bucket: &t.Bucket, Key: &k})
		}
		_, e1 := t.Client.HeadObject(ctx, &s3.HeadObjectInput{Bucket: &t.Bucket, Key: aws.String(keys["pub"])})
		_, e2 := t.Client.HeadObject(ctx, &s3.HeadObjectInput{Bucket: &t.Bucket, Key: aws.String(keys["priv"])})
		fmt.Printf("\ncleanup: pub gone=%s priv gone=%s\n", yn(e1 != nil), yn(e2 != nil))
	}()
	if err := put(ctx, t, keys["pub"], "public", 'a'); err != nil {
		fmt.Println("put pub:", harness.Redact(err.Error()))
		return
	}
	if err := put(ctx, t, keys["priv"], "private", 'b'); err != nil {
		fmt.Println("put priv:", harness.Redact(err.Error()))
		return
	}
	etags := map[string]string{"missing": ""}
	for _, n := range []string{"pub", "priv"} {
		h, err := t.Client.HeadObject(ctx, &s3.HeadObjectInput{Bucket: &t.Bucket, Key: aws.String(keys[n])})
		if err != nil {
			fmt.Println("head:", harness.Redact(err.Error()))
			return
		}
		etags[n] = aws.ToString(h.ETag)
	}
	etags["missing"] = etags["pub"]

	fmt.Println("| Case | Path | pub | priv | missing | priv vs missing |")
	fmt.Println("| --- | --- | --- | --- | --- | --- |")
	var leaks []string
	for _, c := range conds() {
		for _, path := range []string{"sdk", "raw"} {
			got := map[string]obs{}
			for _, n := range []string{"pub", "priv", "missing"} {
				e := etags["pub"]
				if c.own {
					e = etags[n]
				}
				if path == "sdk" {
					got[n] = sdkGet(ctx, t, keys[n], c, e)
				} else {
					got[n] = rawGet(ctx, t, keys[n], c, e)
				}
			}
			verdict := "same"
			if got["priv"].sig() != got["missing"].sig() {
				verdict = "DIFFERS"
				leaks = append(leaks, c.id+"/"+path)
			}
			line := fmt.Sprintf("| %s | %s | %s | %s | %s | %s |", c.id, path, got["pub"].cell(), got["priv"].cell(), got["missing"].cell(), verdict)
			fmt.Println(harness.Redact(line))
		}
	}
	fmt.Printf("\nleaks (priv differs from missing): %s\n", strings.Join(leaks, ", "))
}
