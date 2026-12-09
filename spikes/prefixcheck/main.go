// prefixcheck lists (and with -delete removes) everything under a key prefix on
// every configured target: objects, noncurrent versions (versioned targets only)
// and in-progress multipart uploads. Throwaway helper for real-provider spike runs.
//
//	go run ./prefixcheck [-delete] spike/s1/
package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"

	"github.com/oluwatobiiloba/rumbu/spikes/harness"
)

func main() {
	del := flag.Bool("delete", false, "delete what is found")
	flag.Parse()
	if flag.NArg() != 1 {
		fmt.Println("usage: prefixcheck [-delete] <prefix>")
		os.Exit(2)
	}
	prefix := flag.Arg(0)
	targets, err := harness.Targets()
	if err != nil {
		fmt.Println("targets:", harness.Redact(err.Error()))
		os.Exit(1)
	}
	bad := false
	for _, t := range targets {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
		objs, vers, mpus, err := scan(ctx, t, prefix, *del)
		cancel()
		if err != nil {
			fmt.Printf("prefix %s on %s: ERROR %s\n", prefix, t.Name, harness.Redact(err.Error()))
			bad = true
			continue
		}
		fmt.Printf("prefix %s on %s: objects=%d versions=%d in-progress-multipart=%d\n", prefix, t.Name, objs, vers, mpus)
		if objs+vers+mpus != 0 {
			bad = true
		}
	}
	if bad {
		os.Exit(1)
	}
}

func scan(ctx context.Context, t harness.Target, prefix string, del bool) (objs, vers, mpus int, err error) {
	var tok *string
	for {
		lo, e := t.Client.ListObjectsV2(ctx, &s3.ListObjectsV2Input{Bucket: &t.Bucket, Prefix: &prefix, ContinuationToken: tok})
		if e != nil {
			return 0, 0, 0, e
		}
		for _, o := range lo.Contents {
			objs++
			if del {
				_, _ = t.Client.DeleteObject(ctx, &s3.DeleteObjectInput{Bucket: &t.Bucket, Key: o.Key})
			}
		}
		if !aws.ToBool(lo.IsTruncated) {
			break
		}
		tok = lo.NextContinuationToken
	}
	if t.Versioned {
		lv, e := t.Client.ListObjectVersions(ctx, &s3.ListObjectVersionsInput{Bucket: &t.Bucket, Prefix: &prefix})
		if e != nil {
			return 0, 0, 0, e
		}
		for _, v := range lv.Versions {
			vers++
			if del {
				_, _ = t.Client.DeleteObject(ctx, &s3.DeleteObjectInput{Bucket: &t.Bucket, Key: v.Key, VersionId: v.VersionId})
			}
		}
		for _, m := range lv.DeleteMarkers {
			vers++
			if del {
				_, _ = t.Client.DeleteObject(ctx, &s3.DeleteObjectInput{Bucket: &t.Bucket, Key: m.Key, VersionId: m.VersionId})
			}
		}
	}
	lm, e := t.Client.ListMultipartUploads(ctx, &s3.ListMultipartUploadsInput{Bucket: &t.Bucket, Prefix: &prefix})
	if e != nil {
		return objs, vers, 0, e
	}
	for _, u := range lm.Uploads {
		mpus++
		if del {
			_, _ = t.Client.AbortMultipartUpload(ctx, &s3.AbortMultipartUploadInput{Bucket: &t.Bucket, Key: u.Key, UploadId: u.UploadId})
		}
	}
	return objs, vers, mpus, nil
}
