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
	v4 "github.com/aws/aws-sdk-go-v2/aws/signer/v4"
	awshttp "github.com/aws/aws-sdk-go-v2/aws/transport/http"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/smithy-go"
	smithyhttp "github.com/aws/smithy-go/transport/http"

	"github.com/oluwatobiiloba/rumbu/spikes/harness"
)

const (
	bodyLen = 100
	hVis    = "X-Amz-Meta-Rumbu-Visibility"
)

func main() {
	targets, err := harness.Targets()
	if err != nil {
		fmt.Println("targets:", harness.Redact(err.Error()))
		os.Exit(1)
	}
	var all []row
	for _, t := range targets {
		all = append(all, runTarget(t)...)
	}
	printTables(all)
}

// row is one observation: case/path/object on one target.
type row struct {
	target, id, path, object string
	o                        obs
}

var allTargets = []string{"garage", "seaweedfs", "aws", "r2", "b2", "gcs"}

func pending(t string) string {
	switch t {
	case "aws", "r2":
		return "not run (credentials pending)"
	}
	return "not run (no account yet)"
}

func printTables(rows []row) {
	type key struct{ id, path, object string }
	var order []key
	seen := map[key]bool{}
	cells := map[[2]string]obs{}
	ran := map[string]bool{}
	for _, r := range rows {
		k := key{r.id, r.path, r.object}
		if !seen[k] {
			seen[k] = true
			order = append(order, k)
		}
		cells[[2]string{fmt.Sprint(k), r.target}] = r.o
		ran[r.target] = true
	}
	fmt.Println("| Case | Path | Object | " + strings.Join(allTargets, " | ") + " |")
	fmt.Println("|" + strings.Repeat(" --- |", 3+len(allTargets)))
	for _, k := range order {
		line := fmt.Sprintf("| %s | %s | %s |", k.id, k.path, k.object)
		for _, tn := range allTargets {
			if !ran[tn] {
				line += " " + pending(tn) + " |"
				continue
			}
			line += " " + cells[[2]string{fmt.Sprint(k), tn}].cell() + " |"
		}
		fmt.Println(harness.Redact(line))
	}
	fmt.Println("\nPriv vs missing (same = identical status, vis header, length, ETag, code, SDK error type):")
	fmt.Println()
	fmt.Println("| Case | Path | " + strings.Join(allTargets, " | ") + " |")
	fmt.Println("|" + strings.Repeat(" --- |", 2+len(allTargets)))
	type k2 struct{ id, path string }
	var o2 []k2
	s2 := map[k2]bool{}
	for _, k := range order {
		if !s2[k2{k.id, k.path}] {
			s2[k2{k.id, k.path}] = true
			o2 = append(o2, k2{k.id, k.path})
		}
	}
	for _, k := range o2 {
		line := fmt.Sprintf("| %s | %s |", k.id, k.path)
		for _, tn := range allTargets {
			if !ran[tn] {
				line += " " + pending(tn) + " |"
				continue
			}
			p := cells[[2]string{fmt.Sprint(key{k.id, k.path, "priv"}), tn}]
			m := cells[[2]string{fmt.Sprint(key{k.id, k.path, "missing"}), tn}]
			v := "same"
			if p.sig() != m.sig() {
				v = "DIFFERS"
			}
			line += " " + v + " |"
		}
		fmt.Println(line)
	}
}

// obs is one observed response, reduced to the fields the leak check compares.
type obs struct {
	status int
	meta   bool // x-amz-meta-rumbu-visibility present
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
	head     bool   // HEAD instead of GET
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
		{id: "C7", desc: "Range: bytes=-10 (suffix)", apply: func(in *s3.GetObjectInput, _ string) { in.Range = aws.String("bytes=-10") }},
		{id: "C8", desc: "Range: bytes=0-1,5-6 (multi-range)", apply: func(in *s3.GetObjectInput, _ string) { in.Range = aws.String("bytes=0-1,5-6") }},
		{id: "C9", desc: "Range: bytes=abc (malformed)", apply: func(in *s3.GetObjectInput, _ string) { in.Range = aws.String("bytes=abc") }},
		{id: "C10", desc: "Range: bytes=0-0", apply: func(in *s3.GetObjectInput, _ string) { in.Range = aws.String("bytes=0-0") }},
		{id: "H0", desc: "HEAD, no conditions", head: true, apply: func(*s3.GetObjectInput, string) {}},
		{id: "H1", desc: "HEAD, Range: bytes=0-9", head: true, apply: func(in *s3.GetObjectInput, _ string) { in.Range = aws.String("bytes=0-9") }},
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
	if c.head {
		return sdkHead(ctx, t, in)
	}
	o, err := t.Client.GetObject(ctx, in, c.opt())
	if err != nil {
		r := obs{errTyp: fmt.Sprintf("%T", err)}
		var re *awshttp.ResponseError
		if errors.As(err, &re) {
			r.status = re.HTTPStatusCode()
			if re.Response != nil && re.Response.Response != nil {
				r.clen = re.Response.Header.Get("Content-Length")
				r.etag = re.Response.Header.Get("ETag") != ""
				r.meta = re.Response.Header.Get(hVis) != ""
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
	r := obs{status: 200, meta: o.Metadata["rumbu-visibility"] != "", etag: aws.ToString(o.ETag) != "", errTyp: "nil", nbody: len(b)}
	if o.ContentRange != nil {
		r.status = 206
	}
	r.clen = fmt.Sprint(aws.ToInt64(o.ContentLength))
	return r
}

func sdkHead(ctx context.Context, t harness.Target, g *s3.GetObjectInput) obs {
	o, err := t.Client.HeadObject(ctx, &s3.HeadObjectInput{Bucket: g.Bucket, Key: g.Key, Range: g.Range})
	if err != nil {
		r := obs{errTyp: fmt.Sprintf("%T", err)}
		var re *awshttp.ResponseError
		if errors.As(err, &re) {
			r.status = re.HTTPStatusCode()
			if re.Response != nil && re.Response.Response != nil {
				r.clen = re.Response.Header.Get("Content-Length")
				r.etag = re.Response.Header.Get("ETag") != ""
				r.meta = re.Response.Header.Get(hVis) != ""
			}
		}
		var ae smithy.APIError
		if errors.As(err, &ae) {
			r.code = ae.ErrorCode()
		}
		return r
	}
	r := obs{status: 200, meta: o.Metadata["rumbu-visibility"] != "", etag: aws.ToString(o.ETag) != "", errTyp: "nil"}
	if o.ContentRange != nil {
		r.status = 206
	}
	r.clen = fmt.Sprint(aws.ToInt64(o.ContentLength))
	return r
}

func rawGet(ctx context.Context, t harness.Target, key string, c cond, etag string) obs {
	in := &s3.GetObjectInput{Bucket: &t.Bucket, Key: &key}
	c.apply(in, etag)
	method := http.MethodGet
	var ps *v4.PresignedHTTPRequest
	var err error
	if c.head {
		method = http.MethodHead
		ps, err = t.Presign.PresignHeadObject(ctx, &s3.HeadObjectInput{Bucket: in.Bucket, Key: in.Key, Range: in.Range}, s3.WithPresignExpires(5*time.Minute))
	} else {
		ps, err = t.Presign.PresignGetObject(ctx, in, s3.WithPresignExpires(5*time.Minute), s3.WithPresignClientFromClientOptions(c.opt()))
	}
	if err != nil {
		return obs{code: "presign-error"}
	}
	req, _ := http.NewRequestWithContext(ctx, method, ps.URL, nil)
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
	r.meta = res.Header.Get(hVis) != ""
	if m := codeRe.FindSubmatch(b); m != nil {
		r.code = string(m[1])
	}
	return r
}

func runTarget(t harness.Target) []row {
	ctx := context.Background()
	pfx := harness.Prefix("s2")
	keys := map[string]string{"pub": pfx + "pub", "priv": pfx + "priv", "missing": pfx + "missing"}
	var rows []row
	defer func() {
		for _, n := range []string{"pub", "priv", "missing"} {
			k := keys[n]
			_, _ = t.Client.DeleteObject(ctx, &s3.DeleteObjectInput{Bucket: &t.Bucket, Key: &k})
		}
		_, e1 := t.Client.HeadObject(ctx, &s3.HeadObjectInput{Bucket: &t.Bucket, Key: aws.String(keys["pub"])})
		_, e2 := t.Client.HeadObject(ctx, &s3.HeadObjectInput{Bucket: &t.Bucket, Key: aws.String(keys["priv"])})
		fmt.Printf("cleanup %s: pub gone=%s priv gone=%s\n", t.Name, yn(e1 != nil), yn(e2 != nil))
	}()
	if err := put(ctx, t, keys["pub"], "public", 'a'); err != nil {
		fmt.Println("put pub:", harness.Redact(err.Error()))
		return nil
	}
	if err := put(ctx, t, keys["priv"], "private", 'b'); err != nil {
		fmt.Println("put priv:", harness.Redact(err.Error()))
		return nil
	}
	etags := map[string]string{"missing": ""}
	for _, n := range []string{"pub", "priv"} {
		h, err := t.Client.HeadObject(ctx, &s3.HeadObjectInput{Bucket: &t.Bucket, Key: aws.String(keys[n])})
		if err != nil {
			fmt.Println("head:", harness.Redact(err.Error()))
			return nil
		}
		etags[n] = aws.ToString(h.ETag)
	}
	etags["missing"] = etags["pub"]

	for _, c := range conds() {
		for _, path := range []string{"sdk", "raw"} {
			for _, n := range []string{"pub", "priv", "missing"} {
				e := etags["pub"]
				if c.own {
					e = etags[n]
				}
				var o obs
				if path == "sdk" {
					o = sdkGet(ctx, t, keys[n], c, e)
				} else {
					o = rawGet(ctx, t, keys[n], c, e)
				}
				rows = append(rows, row{t.Name, c.id, path, n, o})
			}
		}
	}
	return rows
}
