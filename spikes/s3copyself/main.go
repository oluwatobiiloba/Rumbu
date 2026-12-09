// Spike S3: CopyObject to self with MetadataDirective REPLACE, used to flip an
// object's visibility. Throwaway code; no unit tests.
package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	awshttp "github.com/aws/aws-sdk-go-v2/aws/transport/http"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	s3types "github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/aws/smithy-go"

	"github.com/oluwatobiiloba/rumbu/spikes/harness"
)

var allTargets = []string{"garage", "seaweedfs", "aws", "r2", "b2", "gcs"}

// The six content headers, in the order used by the cell encoding.
var hdrNames = []string{"Content-Type", "Cache-Control", "Content-Disposition", "Content-Encoding", "Content-Language", "Expires"}
var hdrLetters = "TCDELX"

var expires = time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)

type content struct{ ct, cc, cd, ce, cl, ex string }

func (c content) list() []string { return []string{c.ct, c.cc, c.cd, c.ce, c.cl, c.ex} }

var orig = content{"image/png", "max-age=60", "attachment", "gzip", "en", expires.Format(time.RFC1123)}

// snap is one HEAD observation.
type snap struct {
	ok   bool
	c    content
	vis  string
	meta map[string]string
	etag string
	err  string
}

func (s snap) String() string {
	if !s.ok {
		return "HEAD failed: " + s.err
	}
	var parts []string
	for i, n := range hdrNames {
		parts = append(parts, fmt.Sprintf("%s=%q", n, s.c.list()[i]))
	}
	return fmt.Sprintf("%s meta=%v etag=%s", strings.Join(parts, " "), s.meta, s.etag)
}

// kept returns the six-letter string: a letter if that header equals want, else '-'.
func (s snap) kept(want content) string {
	if !s.ok {
		return "??????"
	}
	out := []byte("------")
	for i, v := range s.c.list() {
		if v == want.list()[i] {
			out[i] = hdrLetters[i]
		}
	}
	return string(out)
}

func errInfo(err error) (int, string) {
	st, code := 0, ""
	var re *awshttp.ResponseError
	if errors.As(err, &re) {
		st = re.HTTPStatusCode()
	}
	var ae smithy.APIError
	if errors.As(err, &ae) {
		code = ae.ErrorCode()
	}
	return st, code
}

func head(ctx context.Context, t harness.Target, key string, ver *string) snap {
	o, err := t.Client.HeadObject(ctx, &s3.HeadObjectInput{Bucket: &t.Bucket, Key: &key, VersionId: ver})
	if err != nil {
		st, code := errInfo(err)
		return snap{err: fmt.Sprintf("status=%d code=%s", st, code)}
	}
	s := snap{ok: true, meta: o.Metadata, vis: o.Metadata["rumbu-visibility"], etag: aws.ToString(o.ETag)}
	s.c = content{aws.ToString(o.ContentType), aws.ToString(o.CacheControl), aws.ToString(o.ContentDisposition),
		aws.ToString(o.ContentEncoding), aws.ToString(o.ContentLanguage), aws.ToString(o.ExpiresString)}
	return s
}

func put(ctx context.Context, t harness.Target, key, vis string, body []byte) error {
	_, err := t.Client.PutObject(ctx, &s3.PutObjectInput{
		Bucket: &t.Bucket, Key: &key, Body: bytes.NewReader(body),
		ContentType: &orig.ct, CacheControl: &orig.cc, ContentDisposition: &orig.cd,
		ContentEncoding: &orig.ce, ContentLanguage: &orig.cl, Expires: &expires,
		Metadata: map[string]string{"rumbu-visibility": vis},
	})
	return err
}

// copySelf copies key onto itself with REPLACE. resend adds all six content headers.
func copySelf(ctx context.Context, t harness.Target, key, vis string, resend bool, ifMatch string) (int, string, string) {
	in := &s3.CopyObjectInput{
		Bucket: &t.Bucket, Key: &key, CopySource: aws.String(t.Bucket + "/" + key),
		MetadataDirective: s3types.MetadataDirectiveReplace,
		Metadata:          map[string]string{"rumbu-visibility": vis},
	}
	if resend {
		in.ContentType, in.CacheControl, in.ContentDisposition = &orig.ct, &orig.cc, &orig.cd
		in.ContentEncoding, in.ContentLanguage, in.Expires = &orig.ce, &orig.cl, &expires
	}
	if ifMatch != "" {
		in.CopySourceIfMatch = &ifMatch
	}
	out, err := t.Client.CopyObject(ctx, in)
	if err != nil {
		st, code := errInfo(err)
		return st, code, ""
	}
	etag := ""
	if out.CopyObjectResult != nil {
		etag = aws.ToString(out.CopyObjectResult.ETag)
	}
	return 200, "", etag
}

func yn(b bool) string {
	if b {
		return "y"
	}
	return "n"
}

func main() {
	targets, err := harness.Targets()
	if err != nil {
		fmt.Println("targets:", harness.Redact(err.Error()))
		os.Exit(1)
	}
	var rs []harness.Result
	ran := map[string]bool{}
	for _, t := range targets {
		ran[t.Name] = true
		rs = append(rs, runTarget(t)...)
	}
	for _, c := range []string{"C1", "C2", "C3", "C4", "C4b", "C5", "C6", "C7"} {
		for _, tn := range allTargets {
			if ran[tn] {
				continue
			}
			o := "not run (no account yet)"
			if tn == "aws" || tn == "r2" {
				o = "not run (credentials pending)"
			}
			rs = append(rs, harness.Result{Case: c, Target: tn, Outcome: o})
		}
	}
	// Order columns as allTargets.
	var ordered []harness.Result
	for _, c := range []string{"C1", "C2", "C3", "C4", "C4b", "C5", "C6", "C7"} {
		for _, tn := range allTargets {
			for _, r := range rs {
				if r.Case == c && r.Target == tn {
					ordered = append(ordered, r)
				}
			}
		}
	}
	fmt.Println()
	harness.WriteTable(os.Stdout, ordered)
}

func runTarget(t harness.Target) (rs []harness.Result) {
	ctx := context.Background()
	pfx := harness.Prefix("s3")
	var keys []string
	defer func() {
		gone := true
		for _, k := range keys {
			_, _ = t.Client.DeleteObject(ctx, &s3.DeleteObjectInput{Bucket: &t.Bucket, Key: aws.String(k)})
			if _, err := t.Client.HeadObject(ctx, &s3.HeadObjectInput{Bucket: &t.Bucket, Key: aws.String(k)}); err == nil {
				gone = false
			}
		}
		fmt.Printf("cleanup %s: %d objects, all gone=%s\n", t.Name, len(keys), yn(gone))
	}()
	log := func(f string, a ...any) {
		fmt.Println(harness.Redact(fmt.Sprintf("[%s] ", t.Name) + fmt.Sprintf(f, a...)))
	}
	add := func(c, o string) { rs = append(rs, harness.Result{Case: c, Target: t.Name, Outcome: o}) }
	fresh := func(name string, body string) (string, snap, bool) {
		k := pfx + name
		keys = append(keys, k)
		if err := put(ctx, t, k, "private", []byte(body)); err != nil {
			log("%s put failed: %s", name, err.Error())
			return k, snap{}, false
		}
		s := head(ctx, t, k, nil)
		log("%s after PUT: %s", name, s)
		return k, s, s.ok
	}
	fail := func(c string) { add(c, "setup error") }

	// C1: metadata only.
	if k, before, ok := fresh("c1", "body-c1"); ok {
		st, code, cetag := copySelf(ctx, t, k, "public", false, "")
		after := head(ctx, t, k, nil)
		log("C1 copy status=%d code=%s resultETag=%s", st, code, cetag)
		log("C1 after copy: %s", after)
		add("C1", fmt.Sprintf("%d hdr:%s vis:%s etag:%s", st, after.kept(before.c), after.vis, same(before.etag, after.etag)))
	} else {
		fail("C1")
	}

	// C2: all content headers resent.
	if k, before, ok := fresh("c2", "body-c2"); ok {
		st, code, cetag := copySelf(ctx, t, k, "public", true, "")
		after := head(ctx, t, k, nil)
		log("C2 copy status=%d code=%s resultETag=%s", st, code, cetag)
		log("C2 after copy: %s", after)
		add("C2", fmt.Sprintf("%d hdr:%s vis:%s etag:%s", st, after.kept(before.c), after.vis, same(before.etag, after.etag)))

		// C5: versioned only, using the object just copied.
		if t.Versioned {
			add("C5", c5(ctx, t, k, log))
		} else {
			add("C5", "n/a (not versioned)")
		}
	} else {
		fail("C2")
		fail("C5")
	}

	// C3: CopySourceIfMatch with the current ETag.
	if k, before, ok := fresh("c3", "body-c3"); ok {
		st, code, cetag := copySelf(ctx, t, k, "public", true, before.etag)
		after := head(ctx, t, k, nil)
		log("C3 copy status=%d code=%s resultETag=%s ifMatch=%s", st, code, cetag, before.etag)
		log("C3 after copy: %s", after)
		add("C3", fmt.Sprintf("%d hdr:%s vis:%s etag:%s", st, after.kept(before.c), after.vis, same(before.etag, after.etag)))
	} else {
		fail("C3")
	}

	// C4: C2-style copy first, then a copy sending the PREVIOUS ETag.
	if k, before, ok := fresh("c4", "body-c4"); ok {
		copySelf(ctx, t, k, "public", true, "")
		mid := head(ctx, t, k, nil)
		log("C4 after first copy: %s", mid)
		stale := before.etag
		isStale := mid.etag != stale
		st, code, _ := copySelf(ctx, t, k, "private", true, stale)
		after := head(ctx, t, k, nil)
		log("C4 second copy (ifMatch=previous %s, current %s, actually stale=%s) status=%d code=%s", stale, mid.etag, yn(isStale), st, code)
		log("C4 after second copy: %s", after)
		changed := after.vis != mid.vis
		add("C4", fmt.Sprintf("%d stale:%s vis-changed:%s", st, yn(isStale), yn(changed)))
	} else {
		fail("C4")
	}

	// C4b: a real concurrent writer: overwrite with a different body, then copy with the old ETag.
	if k, before, ok := fresh("c4b", "body-c4b-original"); ok {
		if err := put(ctx, t, k, "writer-set", []byte("body-c4b-WRITER-different")); err != nil {
			log("C4b writer put failed: %s", err.Error())
			fail("C4b")
		} else {
			mid := head(ctx, t, k, nil)
			st, code, _ := copySelf(ctx, t, k, "public", true, before.etag)
			after := head(ctx, t, k, nil)
			log("C4b writer etag=%s, copy ifMatch=%s (stale=%s) status=%d code=%s", mid.etag, before.etag, yn(mid.etag != before.etag), st, code)
			log("C4b after copy: %s", after)
			add("C4b", fmt.Sprintf("%d stale:%s vis-changed:%s", st, yn(mid.etag != before.etag), yn(after.vis != mid.vis)))
		}
	} else {
		fail("C4b")
	}

	add("C6", "not run (needs multipart copy, v0.4)")

	// C7: private -> public -> private via two C2-style copies.
	if k, s0, ok := fresh("c7", "body-c7"); ok {
		copySelf(ctx, t, k, "public", true, "")
		s1 := head(ctx, t, k, nil)
		log("C7 after flip to public: %s", s1)
		copySelf(ctx, t, k, "private", true, "")
		s2 := head(ctx, t, k, nil)
		log("C7 after flip back to private: %s", s2)
		add("C7", fmt.Sprintf("%s>%s>%s hdr:%s/%s", s0.vis, s1.vis, s2.vis, s1.kept(s0.c), s2.kept(s0.c)))
	} else {
		fail("C7")
	}
	return rs
}

func same(a, b string) string {
	if a == b {
		return "same"
	}
	return "chg"
}

// c5: after a C2-style copy on a versioned bucket, list versions and HEAD the old one.
func c5(ctx context.Context, t harness.Target, key string, log func(string, ...any)) string {
	lv, err := t.Client.ListObjectVersions(ctx, &s3.ListObjectVersionsInput{Bucket: &t.Bucket, Prefix: &key})
	if err != nil {
		log("C5 list versions: %s", err.Error())
		return "list error"
	}
	n, oldVis := 0, "?"
	for _, v := range lv.Versions {
		if aws.ToString(v.Key) != key {
			continue
		}
		n++
		if !aws.ToBool(v.IsLatest) {
			s := head(ctx, t, key, v.VersionId)
			log("C5 old version: %s", s)
			oldVis = s.vis
		}
	}
	return fmt.Sprintf("versions:%d old-vis:%s", n, oldVis)
}
