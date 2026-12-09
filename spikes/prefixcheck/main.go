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
	"regexp"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"

	"github.com/oluwatobiiloba/rumbu/spikes/harness"
)

// spikePrefix is the only shape -delete accepts: spike/s<N>/ with optional deeper segments.
var spikePrefix = regexp.MustCompile(`^spike/s[0-9]+/([^/]+/)*$`)

// maxPages caps each paginated listing; hitting it is printed as a warning.
const maxPages = 100

func main() {
	del := flag.Bool("delete", false, "delete what is found")
	flag.Parse()
	if flag.NArg() != 1 {
		fmt.Println("usage: prefixcheck [-delete] <prefix>")
		os.Exit(2)
	}
	prefix := flag.Arg(0)
	if *del && !spikePrefix.MatchString(prefix) {
		fmt.Println("refusing -delete: prefix must look like spike/s<N>/ (trailing slash required), got", prefix)
		os.Exit(2)
	}
	targets, err := harness.Targets()
	if err != nil {
		fmt.Println("targets:", harness.Redact(err.Error()))
		os.Exit(1)
	}
	bad := false
	for _, t := range targets {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
		objs, vers, mpus, derrs, err := scan(ctx, t, prefix, *del)
		cancel()
		if err != nil {
			fmt.Printf("prefix %s on %s: ERROR %s\n", prefix, t.Name, harness.Redact(err.Error()))
			bad = true
			continue
		}
		fmt.Printf("prefix %s on %s: objects=%d versions=%d in-progress-multipart=%d delete-errors=%d\n", prefix, t.Name, objs, vers, mpus, derrs)
		if objs+vers+mpus != 0 || derrs != 0 {
			bad = true
		}
	}
	if bad {
		os.Exit(1)
	}
}

func scan(ctx context.Context, t harness.Target, prefix string, del bool) (objs, vers, mpus, derrs int, err error) {
	rm := func(e error) {
		if e != nil {
			derrs++
		}
	}
	capped := func(what string) {
		fmt.Printf("warning: %s: %s listing capped at %d pages\n", t.Name, what, maxPages)
	}
	var tok *string
	for page := 0; ; page++ {
		if page >= maxPages {
			capped("object")
			break
		}
		lo, e := t.Client.ListObjectsV2(ctx, &s3.ListObjectsV2Input{Bucket: &t.Bucket, Prefix: &prefix, ContinuationToken: tok})
		if e != nil {
			return 0, 0, 0, derrs, e
		}
		for _, o := range lo.Contents {
			objs++
			if del {
				_, e := t.Client.DeleteObject(ctx, &s3.DeleteObjectInput{Bucket: &t.Bucket, Key: o.Key})
				rm(e)
			}
		}
		if !aws.ToBool(lo.IsTruncated) {
			break
		}
		tok = lo.NextContinuationToken
	}
	if t.Versioned {
		var km, vm *string
		for page := 0; ; page++ {
			if page >= maxPages {
				capped("version")
				break
			}
			lv, e := t.Client.ListObjectVersions(ctx, &s3.ListObjectVersionsInput{Bucket: &t.Bucket, Prefix: &prefix, KeyMarker: km, VersionIdMarker: vm})
			if e != nil {
				return objs, vers, 0, derrs, e
			}
			for _, v := range lv.Versions {
				vers++
				if del {
					_, e := t.Client.DeleteObject(ctx, &s3.DeleteObjectInput{Bucket: &t.Bucket, Key: v.Key, VersionId: v.VersionId})
					rm(e)
				}
			}
			for _, m := range lv.DeleteMarkers {
				vers++
				if del {
					_, e := t.Client.DeleteObject(ctx, &s3.DeleteObjectInput{Bucket: &t.Bucket, Key: m.Key, VersionId: m.VersionId})
					rm(e)
				}
			}
			if !aws.ToBool(lv.IsTruncated) {
				break
			}
			km, vm = lv.NextKeyMarker, lv.NextVersionIdMarker
		}
	}
	var km, um *string
	for page := 0; ; page++ {
		if page >= maxPages {
			capped("multipart")
			break
		}
		lm, e := t.Client.ListMultipartUploads(ctx, &s3.ListMultipartUploadsInput{Bucket: &t.Bucket, Prefix: &prefix, KeyMarker: km, UploadIdMarker: um})
		if e != nil {
			return objs, vers, mpus, derrs, e
		}
		for _, u := range lm.Uploads {
			mpus++
			if del {
				_, e := t.Client.AbortMultipartUpload(ctx, &s3.AbortMultipartUploadInput{Bucket: &t.Bucket, Key: u.Key, UploadId: u.UploadId})
				rm(e)
			}
		}
		if !aws.ToBool(lm.IsTruncated) {
			break
		}
		km, um = lm.NextKeyMarker, lm.NextUploadIdMarker
	}
	return objs, vers, mpus, derrs, nil
}
