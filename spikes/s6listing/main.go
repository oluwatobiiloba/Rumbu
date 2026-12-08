// Spike S6: list cursors across nested keys, byte order, and whether the
// provider continuation token can be wrapped portably. Throwaway code; no unit
// tests.
package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"os"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	awshttp "github.com/aws/aws-sdk-go-v2/aws/transport/http"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	s3types "github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/aws/smithy-go"

	"github.com/oluwatobiiloba/rumbu/spikes/harness"
)

var allTargets = []string{"garage", "seaweedfs", "aws", "r2", "b2", "gcs"}

var caseOrder = []string{
	"PUT", "LV1-1000", "LV1-7", "LV1-1", "LV2-1000", "LV2-7", "LV2-1",
	"LV3-1000", "LV3-7", "LV3-1", "LV3-10", "FLAT-1000", "FLAT-7", "MIX-7",
	"SA-CP", "SA-CPMAX", "SA-KEY", "CUR-L1-7", "CUR-L2-7", "CUR-L3-7", "CUR-L3-1",
	"TOK-REPLAY", "TOK-MAXKEYS", "TOK-PREFIX", "SA+TOK-early", "SA+TOK-late",
	"MUT-TOK", "MUT-SA", "EMPTY", "DEL",
}

const maxRune = "\U0010ffff"

// Tricky sibling names (byte order differs from naive order). Escapes are used
// so the source holds no literal non-ASCII.
var tricky = []string{"a", "a-", "a0", "A", "é", "é", "s p", "t~"}
var trickyFiles = []string{"a", "a-", "a0", "A", "é", "é", "s p", "t~"}

func folderNames() []string {
	n := append([]string{}, tricky...)
	for i := 0; len(n) < 50; i++ {
		n = append(n, fmt.Sprintf("f%02d", i))
	}
	return n
}

func fileNames() []string { return append(append([]string{}, trickyFiles...), "b", "Z") }

type ent struct {
	name string
	cp   bool
}

type page struct {
	cps, keys []string
	trunc     bool
	next      string
	kc        int32
	merged    []ent
}

type target struct {
	harness.Target
	all       []string
	workers   int
	ctx       context.Context
	reqs      atomic.Int64
	pages     atomic.Int64
	emptyTr   atomic.Int64
	truncThen atomic.Int64
}

func errInfo(err error) string {
	st, code := 0, ""
	var re *awshttp.ResponseError
	if errors.As(err, &re) {
		st = re.HTTPStatusCode()
	}
	var ae smithy.APIError
	if errors.As(err, &ae) {
		code = ae.ErrorCode()
	}
	if st == 0 && code == "" {
		m := harness.Redact(err.Error())
		if len(m) > 160 {
			m = m[:160]
		}
		return "no-response: " + m
	}
	return fmt.Sprintf("status=%d code=%s", st, code)
}

// retry repeats fn on throttling responses (503 SlowDown, 429) with backoff.
var retries atomic.Int64

func retry(fn func() error) error {
	var err error
	for i := 0; i < 8; i++ {
		if err = fn(); err == nil {
			return nil
		}
		var re *awshttp.ResponseError
		throttled := false
		if !errors.As(err, &re) {
			re = nil
		}
		if re != nil && (re.HTTPStatusCode() == 503 || re.HTTPStatusCode() == 429) {
			throttled = true
		}
		var ae smithy.APIError
		if !errors.As(err, &ae) {
			ae = nil
		}
		if ae != nil && (ae.ErrorCode() == "SlowDown" || ae.ErrorCode() == "RequestLimitExceeded") {
			throttled = true
		}
		transient := false
		if !throttled && re == nil && ae == nil && i < 4 {
			transient = true // no HTTP response at all: timeout, reset, EOF
		}
		if !throttled && !transient {
			return err
		}
		retries.Add(1)
		time.Sleep(time.Duration(200<<i) * time.Millisecond)
	}
	return err
}

func (t *target) put(key string) error {
	return retry(func() error {
		ctx, cancel := context.WithTimeout(t.ctx, 30*time.Second)
		defer cancel()
		_, err := t.Client.PutObject(ctx, &s3.PutObjectInput{Bucket: &t.Bucket, Key: aws.String(key), Body: bytes.NewReader(nil)})
		return err
	})
}

func (t *target) list(prefix, delim, sa, tok string, mk int32) (page, error) {
	in := &s3.ListObjectsV2Input{Bucket: &t.Bucket, Prefix: aws.String(prefix), MaxKeys: aws.Int32(mk)}
	if delim != "" {
		in.Delimiter = aws.String(delim)
	}
	if sa != "" {
		in.StartAfter = aws.String(sa)
	}
	if tok != "" {
		in.ContinuationToken = aws.String(tok)
	}
	t.reqs.Add(1)
	var o *s3.ListObjectsV2Output
	err := retry(func() (e error) {
		ctx, cancel := context.WithTimeout(t.ctx, 30*time.Second)
		defer cancel()
		o, e = t.Client.ListObjectsV2(ctx, in)
		return
	})
	if err != nil {
		return page{}, err
	}
	t.pages.Add(1)
	p := page{trunc: aws.ToBool(o.IsTruncated), next: aws.ToString(o.NextContinuationToken), kc: aws.ToInt32(o.KeyCount)}
	for _, c := range o.CommonPrefixes {
		p.cps = append(p.cps, aws.ToString(c.Prefix))
	}
	for _, c := range o.Contents {
		p.keys = append(p.keys, aws.ToString(c.Key))
	}
	for _, c := range p.cps {
		p.merged = append(p.merged, ent{c, true})
	}
	for _, k := range p.keys {
		p.merged = append(p.merged, ent{k, false})
	}
	sort.SliceStable(p.merged, func(i, j int) bool { return p.merged[i].name < p.merged[j].name })
	return p, nil
}

func samePage(a, b page) bool {
	if a.trunc != b.trunc || (a.next == "") != (b.next == "") || len(a.merged) != len(b.merged) {
		return false
	}
	for i := range a.merged {
		if a.merged[i] != b.merged[i] {
			return false
		}
	}
	return true
}

func cursorOf(e ent) string {
	if e.cp {
		return e.name + maxRune
	}
	return e.name
}

type walkRes struct {
	pgs   []page
	items []ent
	err   error
	note  string
}

// walk pages a listing to the end. mode "tok" uses the provider token, mode
// "sa" uses a StartAfter cursor built from the last returned entry.
func (t *target) walk(prefix, delim string, mk int32, mode string, sa string) walkRes {
	var r walkRes
	tok := ""
	limit := len(expected(t.all, prefix, delim, sa)) + 50
	seen := map[string]bool{}
	for n := 0; ; n++ {
		if n >= limit {
			r.err = errors.New("page limit (cursor did not advance)")
			return r
		}
		key := tok
		if mode != "tok" {
			key = sa
		}
		if n > 0 {
			if seen[key] {
				r.err = fmt.Errorf("repeated cursor, walk stopped (%s)", cursorName(mode, key, r.pgs))
				return r
			}
			seen[key] = true
		}
		var p page
		var err error
		if mode == "tok" {
			p, err = t.list(prefix, delim, sa, tok, mk)
		} else {
			p, err = t.list(prefix, delim, sa, "", mk)
		}
		if err != nil {
			r.err = err
			return r
		}
		if p.trunc && len(p.merged) == 0 {
			t.emptyTr.Add(1)
		}
		if n > 0 && len(r.pgs[n-1].merged) > 0 && r.pgs[n-1].trunc && len(p.merged) == 0 {
			t.truncThen.Add(1)
		}
		r.pgs = append(r.pgs, p)
		r.items = append(r.items, p.merged...)
		if !p.trunc {
			return r
		}
		if mode == "tok" {
			if p.next == "" {
				r.err = errors.New("truncated without token")
				return r
			}
			tok = p.next
		} else {
			if len(p.merged) == 0 {
				r.err = errors.New("truncated empty page (cursor cannot advance)")
				return r
			}
			sa = cursorOf(p.merged[len(p.merged)-1])
		}
	}
}

// cursorName names the entry a repeated cursor stands for (never the token).
func cursorName(mode, key string, pgs []page) string {
	if mode == "tok" || len(pgs) == 0 || len(pgs[len(pgs)-1].merged) == 0 {
		return "token " + tokInfo(key)
	}
	e := pgs[len(pgs)-1].merged[len(pgs[len(pgs)-1].merged)-1]
	return fmt.Sprintf("last entry %q cp=%v", strings.TrimPrefix(e.name, ""), e.cp)
}

// expected generates the listing from the key set: keys > sa under prefix,
// grouped by delimiter, in Go bytes.Compare order.
func expected(all []string, prefix, delim, sa string) []ent {
	i := sort.SearchStrings(all, prefix)
	var out []ent
	last := ""
	for ; i < len(all) && strings.HasPrefix(all[i], prefix); i++ {
		k := all[i]
		if sa != "" && bytes.Compare([]byte(k), []byte(sa)) <= 0 {
			continue
		}
		if delim != "" {
			if j := strings.Index(k[len(prefix):], delim); j >= 0 {
				cp := k[:len(prefix)+j+len(delim)]
				if cp != last {
					out = append(out, ent{cp, true})
					last = cp
				}
				continue
			}
		}
		out = append(out, ent{k, false})
	}
	return out
}

type stats struct {
	jobs, pages, dup, gap, extra, order, errs int
	over, shortNonFinal, maxItems             int
	samples                                   []string
	mu                                        sync.Mutex
}

func (s *stats) sample(f string, a ...any) {
	if len(s.samples) < 10 {
		s.samples = append(s.samples, fmt.Sprintf(f, a...))
	}
}

func (s *stats) merge(exp []ent, w walkRes, label string, mk int32, pfx string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.jobs++
	s.pages += len(w.pgs)
	if w.err != nil {
		s.errs++
		s.sample("%s: error %s", label, errText(w.err))
	}
	for i, p := range w.pgs {
		for _, l := range [][]string{p.cps, p.keys} {
			for j := 1; j < len(l); j++ {
				if l[j-1] > l[j] {
					s.order++
					s.sample("%s: page %d out of byte order in the response: %q before %q", label, i, strings.TrimPrefix(l[j-1], pfx), strings.TrimPrefix(l[j], pfx))
					break
				}
			}
		}
		n := len(p.merged)
		if n > s.maxItems {
			s.maxItems = n
		}
		if int32(n) > mk {
			s.over++
		}
		if p.trunc && int32(n) < mk && n > 0 {
			s.shortNonFinal++
		}
	}
	cnt := map[string]int{}
	for _, e := range w.items {
		cnt[e.name]++
	}
	expSet := map[string]bool{}
	for _, e := range exp {
		expSet[e.name] = true
	}
	d, g, x := 0, 0, 0
	for k, c := range cnt {
		if c > 1 {
			d += c - 1
			s.sample("%s: duplicate %q x%d", label, trim(k, pfx), c)
		}
		if !expSet[k] {
			x++
			s.sample("%s: unexpected %q", label, trim(k, pfx))
		}
	}
	for _, e := range exp {
		if cnt[e.name] == 0 {
			g++
			s.sample("%s: missing %q", label, trim(e.name, pfx))
		}
	}
	s.dup += d
	s.gap += g
	s.extra += x
	if d == 0 && g == 0 && x == 0 && w.err == nil {
		for i := range exp {
			if exp[i].name != w.items[i].name {
				s.order++
				s.sample("%s: order differs at %d: want %q got %q", label, i, trim(exp[i].name, pfx), trim(w.items[i].name, pfx))
				break
			}
		}
	}
}

func errText(e error) string {
	if strings.Contains(e.Error(), "cursor") || strings.Contains(e.Error(), "token") || strings.Contains(e.Error(), "truncated") {
		return e.Error()
	}
	return errInfo(e)
}

func trim(s, pfx string) string { return fmt.Sprintf("%q", strings.TrimPrefix(s, pfx)) }

func (s *stats) clean() bool { return s.dup+s.gap+s.extra+s.order+s.errs == 0 }

func (s *stats) cell() string {
	if s.clean() {
		return fmt.Sprintf("ok jobs=%d pages=%d", s.jobs, s.pages)
	}
	return fmt.Sprintf("ANOMALY dup=%d gap=%d unexpected=%d order=%d err=%d jobs=%d pages=%d", s.dup, s.gap, s.extra, s.order, s.errs, s.jobs, s.pages)
}

func parallel(n, workers int, fn func(i int)) {
	var wg sync.WaitGroup
	ch := make(chan int)
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range ch {
				fn(i)
			}
		}()
	}
	for i := 0; i < n; i++ {
		ch <- i
	}
	close(ch)
	wg.Wait()
}

func tokInfo(tok string) string {
	h := sha256.Sum256([]byte(tok))
	return fmt.Sprintf("len=%d sha256[:8]=%s", len(tok), hex.EncodeToString(h[:4]))
}

func tokContains(tok, key string) bool {
	b := []byte(key)
	for _, e := range []*base64.Encoding{base64.StdEncoding, base64.URLEncoding, base64.RawStdEncoding, base64.RawURLEncoding} {
		if strings.Contains(tok, e.EncodeToString(b)) {
			return true
		}
	}
	return strings.Contains(tok, key) || strings.Contains(tok, hex.EncodeToString(b))
}

func main() {
	targets, err := harness.Targets()
	if err != nil {
		fmt.Println("targets:", harness.Redact(err.Error()))
		os.Exit(1)
	}
	var rs []harness.Result
	ran := map[string]bool{}
	only := os.Getenv("S6_ONLY") // optional comma list, e.g. garage,seaweedfs
	for _, tg := range targets {
		if only != "" && !strings.Contains(","+only+",", ","+tg.Name+",") {
			continue
		}
		ran[tg.Name] = true
		// Keep-alive pool large enough for the worker count, so list
		// bursts do not churn sockets.
		tr := http.DefaultTransport.(*http.Transport).Clone()
		tr.MaxIdleConns, tr.MaxIdleConnsPerHost = 128, 64
		tg.HTTP.Transport = tr
		workers := 16
		if v := os.Getenv("S6_WORKERS"); v != "" {
			fmt.Sscan(v, &workers)
		}
		rs = append(rs, runTarget(&target{Target: tg, ctx: context.Background(), workers: workers})...)
	}
	var ordered []harness.Result
	for _, c := range caseOrder {
		for _, tn := range allTargets {
			if ran[tn] {
				for _, r := range rs {
					if r.Case == c && r.Target == tn {
						ordered = append(ordered, r)
					}
				}
				continue
			}
			o := "not run (no account yet)"
			if tn == "aws" || tn == "r2" {
				o = "not run (credentials pending)"
			}
			ordered = append(ordered, harness.Result{Case: c, Target: tn, Outcome: o})
		}
	}
	fmt.Println()
	harness.WriteTable(os.Stdout, ordered)
}

func runTarget(t *target) (rs []harness.Result) {
	pfx := harness.Prefix("s6")
	resume := os.Getenv("S6_RESUME") != "" // reuse the existing s6 prefix, skip PUT
	if resume {
		if o, err := t.Client.ListObjectsV2(t.ctx, &s3.ListObjectsV2Input{Bucket: &t.Bucket, Prefix: aws.String("spike/s6/"), Delimiter: aws.String("/")}); err == nil && len(o.CommonPrefixes) > 0 {
			pfx = aws.ToString(o.CommonPrefixes[len(o.CommonPrefixes)-1].Prefix)
			fmt.Printf("[%s] resume: %d existing s6 prefix(es); using the latest\n", t.Name, len(o.CommonPrefixes))
		} else {
			fmt.Printf("[%s] resume: no existing s6 prefix found\n", t.Name)
			return nil
		}
	}
	cases := map[string]bool{}
	for _, c := range strings.Split(os.Getenv("S6_CASES"), ",") {
		if c != "" {
			cases[c] = true
		}
	}
	want := func(names ...string) bool {
		if len(cases) == 0 {
			return true
		}
		for _, n := range names {
			if cases[n] {
				return true
			}
		}
		return false
	}
	log := func(f string, a ...any) {
		fmt.Println(harness.Redact(fmt.Sprintf("[%s] ", t.Name) + fmt.Sprintf(f, a...)))
	}
	add := func(c, o, d string) { rs = append(rs, harness.Result{Case: c, Target: t.Name, Outcome: o, Detail: d}) }
	folders := folderNames()
	files := fileNames()

	// Key set: 50 x 50 x 10 = 25,000, plus 8 mixed-level files under the
	// first tricky folder so CommonPrefixes and Contents share a level.
	var all []string
	for _, f := range folders {
		for _, s := range folders {
			for _, n := range files {
				all = append(all, pfx+f+"/"+s+"/"+n)
			}
		}
	}
	core := len(all)
	for _, n := range trickyFiles {
		all = append(all, pfx+tricky[0]+"/"+n)
	}
	created := append([]string{}, all...)
	sort.Strings(all)
	t.all = all
	if os.Getenv("S6_DIAG") != "" {
		// diag returns before the deferred cleanup: it must never PUT.
		diag(t, pfx, folders, all)
		return nil
	}

	deleted := false
	defer func() {
		if !deleted {
			cleanup(t, pfx, created, log, add)
		}
	}()

	// PUT
	var failed atomic.Int64
	putN := len(created)
	if resume {
		putN = 0
	}
	parallel(putN, 32, func(i int) {
		if err := t.put(created[i]); err != nil {
			failed.Add(1)
		}
	})
	log("PUT: %d keys (%d core + %d mixed), failures=%d", putN, core, len(created)-core, failed.Load())
	if resume {
		add("PUT", "reused existing keys from the interrupted run", "")
	} else if failed.Load() == 0 {
		add("PUT", fmt.Sprintf("ok %d keys", len(created)), "")
	} else {
		add("PUT", fmt.Sprintf("ANOMALY %d of %d failed", failed.Load(), len(created)), "")
	}

	// Level definitions.
	var l2, l3 []string
	for _, f := range folders {
		l2 = append(l2, pfx+f+"/")
		for _, s := range folders {
			l3 = append(l3, pfx+f+"/"+s+"/")
		}
	}
	var l3tricky, l3trickyFiles []string // 8 tricky folders x 50 subs; 8 x 8
	for fi := range tricky {
		for si, s := range folders {
			l3tricky = append(l3tricky, pfx+folders[fi]+"/"+s+"/")
			if si < 8 {
				l3trickyFiles = append(l3trickyFiles, pfx+folders[fi]+"/"+s+"/")
			}
		}
	}

	type job struct {
		prefix, delim, mode, sa string
		mk                      int32
	}
	runJobs := func(name string, js []job) *stats {
		st := &stats{}
		if !want(name) {
			return st
		}
		parallel(len(js), t.workers, func(i int) {
			j := js[i]
			w := t.walk(j.prefix, j.delim, j.mk, j.mode, j.sa)
			st.merge(expected(all, j.prefix, j.delim, j.sa), w, strings.TrimPrefix(j.prefix, pfx), j.mk, pfx)
		})
		log("%s: %s", name, st.cell())
		for _, s := range st.samples {
			log("  ANOM %s %s", name, s)
		}
		add(name, st.cell(), "")
		return st
	}
	mk := func(prefixes []string, delim, mode string, m int32) []job {
		var js []job
		for _, p := range prefixes {
			js = append(js, job{prefix: p, delim: delim, mode: mode, mk: m})
		}
		return js
	}
	one := []string{pfx}
	for _, m := range []int32{1000, 7, 1} {
		runJobs(fmt.Sprintf("LV1-%d", m), mk(one, "/", "tok", m))
		runJobs(fmt.Sprintf("LV2-%d", m), mk(l2, "/", "tok", m))
		switch m {
		case 1:
			runJobs("LV3-1", mk(l3tricky, "/", "tok", 1))
		default:
			runJobs(fmt.Sprintf("LV3-%d", m), mk(l3, "/", "tok", m))
		}
	}
	runJobs("LV3-10", mk(l3, "/", "tok", 10))
	runJobs("FLAT-1000", mk(one, "", "tok", 1000))
	runJobs("FLAT-7", mk(one, "", "tok", 7))

	// MIX-7: level 2 of the mixed folder (50 CommonPrefixes + 8 Contents).
	mixPrefix := pfx + tricky[0] + "/"
	mixSt := runJobs("MIX-7", mk([]string{mixPrefix}, "/", "tok", 7))
	if want("MIX-7") {
		w := t.walk(mixPrefix, "/", 7, "tok", "")
		both, maxKC := 0, int32(0)
		for _, p := range w.pgs {
			if len(p.cps) > 0 && len(p.keys) > 0 {
				both++
			}
			if p.kc > maxKC {
				maxKC = p.kc
			}
		}
		verdict := "joint"
		if mixSt.over > 0 {
			verdict = "SEPARATE"
		}
		d := fmt.Sprintf("MaxKeys=7 counts CommonPrefixes+Contents %s: pages=%d, max items/page=%d, pages over 7=%d, non-final pages under 7=%d, pages holding both kinds=%d, max KeyCount=%d", verdict, len(w.pgs), mixSt.maxItems, mixSt.over, mixSt.shortNonFinal, both, maxKC)
		log("MIX-7 detail: %s", d)
		add("MIX-7", mixSt.cell()+" "+verdict, d)
		rs = dropFirst(rs, "MIX-7")
	}

	// SA-*: StartAfter at CommonPrefix boundaries (level 1), one request each.
	saCase := func(name string, suffix string) {
		if !want(name) {
			return
		}
		st := &stats{}
		reissued, skipped := 0, 0
		for _, f := range folders {
			sa := pfx + f + "/" + suffix
			exp := expected(all, pfx, "/", sa)
			p, err := t.list(pfx, "/", sa, "", 1000)
			w := walkRes{pgs: []page{p}, items: p.merged, err: err}
			st.merge(exp, w, "sa="+f+"/"+suffix, 1000, pfx)
			if err == nil && len(p.merged) > 0 && p.merged[0].name == pfx+f+"/" {
				reissued++
			} else {
				skipped++
			}
		}
		d := fmt.Sprintf("%d StartAfter values; first returned entry equals the StartAfter CommonPrefix itself in %d, differs in %d", len(folders), reissued, skipped)
		log("%s: %s | %s", name, st.cell(), d)
		for _, s := range st.samples {
			log("  ANOM %s %s", name, s)
		}
		add(name, st.cell()+fmt.Sprintf(" CP-returned-again=%d/%d", reissued, len(folders)), d)
	}
	saCase("SA-CP", "")
	saCase("SA-CPMAX", maxRune)
	// SA-KEY: StartAfter = a leaf key (the 5th) in every level-3 listing.
	if want("SA-KEY") {
		st := &stats{}
		parallel(len(l3), t.workers, func(i int) {
			sa := ""
			cnt := 0
			for _, k := range expected(all, l3[i], "/", "") {
				cnt++
				if cnt == 5 {
					sa = k.name
				}
			}
			p, err := t.list(l3[i], "/", sa, "", 1000)
			st.merge(expected(all, l3[i], "/", sa), walkRes{pgs: []page{p}, items: p.merged, err: err}, "sa-key "+strings.TrimPrefix(l3[i], pfx), 1000, pfx)
		})
		log("SA-KEY: %s", st.cell())
		for _, s := range st.samples {
			log("  ANOM SA-KEY %s", s)
		}
		add("SA-KEY", st.cell(), "")
	}

	// CUR-*: Rumbu's own StartAfter cursor = last returned entry; for a
	// CommonPrefix the cursor is the prefix plus U+10FFFF.
	runJobs("CUR-L1-7", mk(one, "/", "sa", 7))
	runJobs("CUR-L2-7", mk(l2, "/", "sa", 7))
	runJobs("CUR-L3-7", mk(l3, "/", "sa", 7))
	runJobs("CUR-L3-1", mk(l3trickyFiles, "/", "sa", 1))

	// TOK-REPLAY: every page's token re-issued twice; replies must be
	// identical to the original page.
	if want("TOK-REPLAY") {
		type rj struct {
			prefix string
			mk     int32
		}
		var js []rj
		js = append(js, rj{pfx, 7}, rj{mixPrefix, 7})
		for i := 0; i < len(l3); i += 50 {
			js = append(js, rj{l3[i], 3})
		}
		var mu sync.Mutex
		tested, identical, tokDistinctBad, tokKeyLeak := 0, 0, 0, 0
		var firstTok string
		var samples []string
		parallel(len(js), t.workers, func(i int) {
			w := t.walk(js[i].prefix, "/", js[i].mk, "tok", "")
			// replay page 0 request too
			if p0, err := t.list(js[i].prefix, "/", "", "", js[i].mk); err == nil && len(w.pgs) > 0 {
				mu.Lock()
				tested++
				if samePage(p0, w.pgs[0]) {
					identical++
				} else if len(samples) < 10 {
					samples = append(samples, "page 0 re-request differs from first request")
				}
				mu.Unlock()
			}
			seen := map[string]bool{}
			for pi := 0; pi+1 < len(w.pgs); pi++ {
				tok := w.pgs[pi].next
				for r := 0; r < 2; r++ {
					p, err := t.list(js[i].prefix, "/", "", tok, js[i].mk)
					mu.Lock()
					tested++
					if err == nil && samePage(p, w.pgs[pi+1]) {
						identical++
					} else if len(samples) < 10 {
						samples = append(samples, fmt.Sprintf("replay differs (err=%v)", err != nil))
					}
					mu.Unlock()
				}
				mu.Lock()
				if seen[tok] {
					tokDistinctBad++
				}
				seen[tok] = true
				if pi == 0 && js[i].prefix == pfx {
					firstTok = tok
				}
				if len(w.pgs[pi].merged) > 0 && tokContains(tok, w.pgs[pi].merged[len(w.pgs[pi].merged)-1].name) {
					tokKeyLeak++
				}
				mu.Unlock()
			}
		})
		d := fmt.Sprintf("%d of %d replays identical (page 0 re-request, and each token re-issued twice); level-1 page-1 token %s; tokens repeated within one listing=%d; tokens embedding the last key in plain, base64 or hex=%d", identical, tested, tokInfo(firstTok), tokDistinctBad, tokKeyLeak)
		log("TOK-REPLAY: %s", d)
		for _, s := range samples {
			log("  ANOM TOK-REPLAY %s", s)
		}
		if identical == tested {
			add("TOK-REPLAY", fmt.Sprintf("ok %d/%d identical", identical, tested), d)
		} else {
			add("TOK-REPLAY", fmt.Sprintf("ANOMALY %d/%d identical", identical, tested), d)
		}
	}

	// TOK-MAXKEYS / TOK-PREFIX / SA+TOK on a level-1 mk7 page-1 token.
	if want("TOK-MAXKEYS", "TOK-PREFIX", "SA+TOK-early", "SA+TOK-late") {
		p1, err := t.list(pfx, "/", "", "", 7)
		if err != nil || !p1.trunc {
			log("token cases skipped: %v", err)
		} else {
			T := p1.next
			exp := expected(all, pfx, "/", "")
			// TOK-MAXKEYS: same token, MaxKeys 1.
			p, err := t.list(pfx, "/", "", T, 1)
			switch {
			case err != nil:
				add("TOK-MAXKEYS", "rejected "+errInfo(err), "token from MaxKeys=7 reused with MaxKeys=1")
			case len(p.merged) == 1 && p.merged[0].name == exp[7].name:
				add("TOK-MAXKEYS", "accepted, continues at the same position", "token from MaxKeys=7 reused with MaxKeys=1; first entry is the 8th expected entry")
			default:
				add("TOK-MAXKEYS", fmt.Sprintf("accepted, ANOMALY position items=%d", len(p.merged)), "token from MaxKeys=7 reused with MaxKeys=1; entry differs from the 8th expected")
			}
			log("TOK-MAXKEYS: %s", last(rs))
			// TOK-PREFIX: token from level 1 used under a different prefix.
			other := pfx + folders[0] + "/"
			p, err = t.list(other, "/", "", T, 7)
			switch {
			case err != nil:
				add("TOK-PREFIX", "rejected "+errInfo(err), "level-1 token used with Prefix of one folder")
			default:
				e0 := expected(all, other, "/", "")
				first := ""
				if len(p.merged) > 0 {
					first = p.merged[0].name
				}
				same := len(p.merged) > 0 && first == e0[0].name
				add("TOK-PREFIX", fmt.Sprintf("accepted items=%d first-is-start-of-new-prefix=%v", len(p.merged), same), "level-1 token used with Prefix of one folder; accepted means the token does not bind the prefix")
			}
			log("TOK-PREFIX: %s", last(rs))
			// SA+TOK: token wins, StartAfter wins, error, or other.
			tokOnly, _ := t.list(pfx, "/", "", T, 7)
			classify := func(sa string) string {
				p, err := t.list(pfx, "/", sa, T, 7)
				if err != nil {
					return "rejected " + errInfo(err)
				}
				saOnly, _ := t.list(pfx, "/", sa, "", 7)
				switch {
				case samePage(p, tokOnly):
					return "token wins"
				case samePage(p, saOnly):
					return "StartAfter wins"
				default:
					return "other"
				}
			}
			early := exp[0].name
			late := exp[20].name + maxRune
			add("SA+TOK-early", classify(early), "StartAfter is the first entry (before the token position), sent with the page-1 token (position after entry 7)")
			add("SA+TOK-late", classify(late), "StartAfter is entry 21 plus U+10FFFF (after the token position), sent with the page-1 token")
			log("SA+TOK: early=%s late=%s", rs[len(rs)-2].Outcome, rs[len(rs)-1].Outcome)
		}
	}

	// MUT-TOK / MUT-SA: keys added before and after the cursor, then replay.
	if want("MUT-TOK", "MUT-SA") {
		pm := pfx + "mut/"
		base := []string{"d1/x", "d3/x", "k00", "k01", "k02", "k03", "k04", "k05"}
		for _, b := range base {
			created = append(created, pm+b)
			all = append(all, pm+b)
		}
		sort.Strings(all)
		t.all = all
		parallel(len(base), 8, func(i int) {
			_ = t.put(pm + base[i])
		})
		p1, err := t.list(pm, "/", "", "", 3)
		if err != nil || !p1.trunc {
			log("mutation cases skipped: %v", err)
		} else {
			T := p1.next
			cursor := cursorOf(p1.merged[len(p1.merged)-1])
			consumed := map[string]bool{}
			for _, e := range p1.merged {
				consumed[e.name] = true
			}
			before := []string{"!b", "!c/x", "d4/x"}
			after := []string{"k03a", "zz", "zzc/x"}
			for _, k := range append(append([]string{}, before...), after...) {
				created = append(created, pm+k)
				all = append(all, pm+k)
				_ = t.put(pm + k)
			}
			sort.Strings(all)
			t.all = all
			// Expected entries beyond the cursor in the mutated set.
			wantAfter := map[string]bool{}
			for _, e := range expected(all, pm, "/", cursor) {
				wantAfter[e.name] = true
			}
			beforeNames := map[string]bool{pm + "!b": true, pm + "!c/": true, pm + "d4/": true}
			afterNames := map[string]bool{pm + "k03a": true, pm + "zz": true, pm + "zzc/": true}
			summarize := func(mode string) {
				var w walkRes
				if mode == "tok" {
					w = t.walkFrom(pm, "/", 3, T)
				} else {
					w = t.walk(pm, "/", 3, "sa", cursor)
				}
				name := "MUT-TOK"
				if mode == "sa" {
					name = "MUT-SA"
				}
				if w.err != nil {
					add(name, "rejected "+errInfo(w.err), "replay after adding 3 entries before and 3 after the cursor position")
					log("%s: rejected %s", name, errInfo(w.err))
					return
				}
				seen := map[string]int{}
				for _, e := range w.items {
					seen[e.name]++
				}
				aSeen, bLeak, missing, dups := 0, 0, 0, 0
				for k := range afterNames {
					if seen[k] > 0 {
						aSeen++
					}
				}
				for k := range beforeNames {
					if seen[k] > 0 {
						bLeak++
					}
				}
				for k := range wantAfter {
					if seen[k] == 0 && !afterNames[k] {
						missing++
					}
				}
				for k, c := range seen {
					if c > 1 {
						dups++
					}
					if consumed[k] {
						dups++
					}
				}
				o := fmt.Sprintf("accepted; added-after seen %d/3, added-before seen %d/3, original-after missing %d, repeats %d", aSeen, bLeak, missing, dups)
				add(name, o, "replay after adding 3 entries before and 3 after the cursor position (recorded, not asserted)")
				log("%s: %s", name, o)
			}
			summarize("tok")
			summarize("sa")
		}
	}

	// EMPTY
	if want("EMPTY") {
		p, err := t.list(pfx, "/", "zzzz", "", 1000)
		past := "err"
		if err == nil {
			past = fmt.Sprintf("items=%d trunc=%v", len(p.merged), p.trunc)
		}
		o := fmt.Sprintf("trunc-with-empty-page=%d trunc-then-empty-next=%d of %d pages", t.emptyTr.Load(), t.truncThen.Load(), t.pages.Load())
		if t.emptyTr.Load()+t.truncThen.Load() > 0 {
			o = "ANOMALY " + o
		} else {
			o = "never; " + o
		}
		add("EMPTY", o, "StartAfter past the last key: "+past)
		log("EMPTY: %s | StartAfter past end: %s", o, past)
	}

	cleanup(t, pfx, created, log, add)
	deleted = true
	log("requests=%d transient/throttle retries=%d", t.reqs.Load(), retries.Load())
	return rs
}

// walkFrom continues a token listing from a saved token.
func (t *target) walkFrom(prefix, delim string, mk int32, tok string) walkRes {
	var r walkRes
	seen := map[string]bool{}
	for n := 0; n < 200; n++ {
		if seen[tok] {
			r.err = errors.New("repeated token, walk stopped")
			return r
		}
		seen[tok] = true
		p, err := t.list(prefix, delim, "", tok, mk)
		if err != nil {
			r.err = err
			return r
		}
		r.pgs = append(r.pgs, p)
		r.items = append(r.items, p.merged...)
		if !p.trunc {
			return r
		}
		tok = p.next
	}
	r.err = errors.New("page limit")
	return r
}

func last(rs []harness.Result) string { return rs[len(rs)-1].Outcome }

func dropFirst(rs []harness.Result, c string) []harness.Result {
	for i, r := range rs {
		if r.Case == c {
			return append(rs[:i:i], rs[i+1:]...)
		}
	}
	return rs
}

func cleanup(t *target, pfx string, keys []string, log func(string, ...any), add func(c, o, d string)) {
	nb, errs := 0, 0
	for i := 0; i < len(keys); i += 1000 {
		end := i + 1000
		if end > len(keys) {
			end = len(keys)
		}
		var ids []s3types.ObjectIdentifier
		for _, k := range keys[i:end] {
			ids = append(ids, s3types.ObjectIdentifier{Key: aws.String(k)})
		}
		var o *s3.DeleteObjectsOutput
		err := retry(func() (e error) {
			o, e = t.Client.DeleteObjects(t.ctx, &s3.DeleteObjectsInput{Bucket: &t.Bucket, Delete: &s3types.Delete{Objects: ids, Quiet: aws.Bool(true)}})
			return
		})
		nb++
		if err != nil {
			errs += end - i
			log("DeleteObjects batch %d failed: %s", nb, errInfo(err))
			continue
		}
		errs += len(o.Errors)
	}
	left := 0
	for {
		p, err := t.list(pfx, "", "", "", 1000)
		if err != nil || len(p.keys) == 0 {
			if err != nil {
				left = -1
			}
			break
		}
		left += len(p.keys)
		var ids []s3types.ObjectIdentifier
		for _, k := range p.keys {
			ids = append(ids, s3types.ObjectIdentifier{Key: aws.String(k)})
		}
		_ = retry(func() error {
			_, e := t.Client.DeleteObjects(t.ctx, &s3.DeleteObjectsInput{Bucket: &t.Bucket, Delete: &s3types.Delete{Objects: ids, Quiet: aws.Bool(true)}})
			return e
		})
		if left > 100000 {
			break
		}
	}
	empty := false
	if p, err := t.list(pfx, "", "", "", 1000); err == nil && len(p.keys) == 0 && !p.trunc {
		empty = true
	}
	verNote := ""
	verLeft := 0
	if t.Versioned {
		// Remove noncurrent versions and delete markers under the prefix.
		removed := 0
		for round := 0; round < 200; round++ {
			var lo *s3.ListObjectVersionsOutput
			err := retry(func() (e error) {
				lo, e = t.Client.ListObjectVersions(t.ctx, &s3.ListObjectVersionsInput{Bucket: &t.Bucket, Prefix: aws.String(pfx), MaxKeys: aws.Int32(1000)})
				return
			})
			if err != nil {
				verLeft = -1
				break
			}
			var ids []s3types.ObjectIdentifier
			for _, v := range lo.Versions {
				ids = append(ids, s3types.ObjectIdentifier{Key: v.Key, VersionId: v.VersionId})
			}
			for _, v := range lo.DeleteMarkers {
				ids = append(ids, s3types.ObjectIdentifier{Key: v.Key, VersionId: v.VersionId})
			}
			if len(ids) == 0 {
				break
			}
			err = retry(func() error {
				_, e := t.Client.DeleteObjects(t.ctx, &s3.DeleteObjectsInput{Bucket: &t.Bucket, Delete: &s3types.Delete{Objects: ids, Quiet: aws.Bool(true)}})
				return e
			})
			if err != nil {
				log("version delete failed: %s", errInfo(err))
				verLeft = -1
				break
			}
			removed += len(ids)
		}
		if verLeft == 0 {
			if lo, err := t.Client.ListObjectVersions(t.ctx, &s3.ListObjectVersionsInput{Bucket: &t.Bucket, Prefix: aws.String(pfx), MaxKeys: aws.Int32(1000)}); err != nil {
				verLeft = -1
			} else {
				verLeft = len(lo.Versions) + len(lo.DeleteMarkers)
			}
		}
		verNote = fmt.Sprintf(", versioned: %d versions/markers removed by VersionId, remaining=%d", removed, verLeft)
	}
	o := fmt.Sprintf("%d keys in %d batches, per-key errors=%d, left after batches=%d, prefix empty=%v%s", len(keys), nb, errs, left, empty, verNote)
	if errs > 0 || left != 0 || !empty || verLeft != 0 {
		o = "ANOMALY " + o
	} else {
		o = "ok " + o
	}
	log("DEL: %s", o)
	add("DEL", o, "")
}

// diag prints a few raw observations for the write-up (S6_DIAG=1, with S6_RESUME=1).
func diag(t *target, pfx string, folders, all []string) {
	rel := func(s string) string { return fmt.Sprintf("%q", strings.TrimPrefix(s, pfx)) }
	pr := func(f string, a ...any) {
		fmt.Println(harness.Redact(fmt.Sprintf("[%s] diag ", t.Name) + fmt.Sprintf(f, a...)))
	}
	nfc, nfd := "\u00e9", "e\u0301"
	// 1. Level 1, MaxKeys 1, StartAfter cursor walk, every page.
	sa := ""
	for n := 0; n < 70; n++ {
		p, err := t.list(pfx, "/", sa, "", 1)
		if err != nil {
			pr("L1 mk1 step %d sa=%s: error %s", n, rel(sa), errInfo(err))
			break
		}
		var names []string
		for _, e := range p.merged {
			names = append(names, rel(e.name))
		}
		pr("L1 mk1 step %d sa=%s -> %v trunc=%v", n, rel(sa), names, p.trunc)
		if !p.trunc || len(p.merged) == 0 {
			break
		}
		sa = cursorOf(p.merged[len(p.merged)-1])
	}
	// 2. Same level with the provider token, MaxKeys 7.
	tok := ""
	for n := 0; n < 12; n++ {
		p, err := t.list(pfx, "/", "", tok, 7)
		if err != nil {
			pr("L1 mk7 tok page %d: error %s", n, errInfo(err))
			break
		}
		var names []string
		for _, e := range p.merged {
			names = append(names, rel(e.name))
		}
		pr("L1 mk7 tok page %d (%d items, trunc=%v): %v", n, len(names), p.trunc, names)
		if !p.trunc {
			break
		}
		tok = p.next
	}
	// 3. Unicode: is NFC and NFD kept apart? Flat list under each prefix.
	for _, f := range []string{nfc, nfd} {
		w := t.walk(pfx+f+"/", "", 1000, "tok", "")
		pr("flat list under %s/: %d keys (expected %d) err=%v", rel(f), len(w.items), len(expected(all, pfx+f+"/", "", "")), w.err != nil)
	}
	w := t.walk(pfx, "/", 1000, "tok", "")
	var l1 []string
	for _, e := range w.items {
		if strings.Contains(e.name, "\u00e9") || strings.Contains(e.name, "e\u0301") {
			l1 = append(l1, rel(e.name))
		}
	}
	pr("level-1 CommonPrefixes containing either e-acute form: %v", l1)
	var raw []string
	for _, e := range w.items {
		if strings.Contains(e.name, "\u00e9") || strings.Contains(e.name, "e\u0301") {
			raw = append(raw, hex.EncodeToString([]byte(strings.TrimPrefix(e.name, pfx))))
		}
	}
	pr("same, as hex bytes: %v", raw)
	// 4. Errors: list a/e-acute/ at MaxKeys 1000 several times.
	for i := 0; i < 6; i++ {
		_, err := t.list(pfx+"a/"+nfc+"/", "/", "", "", 1000)
		if err != nil {
			pr("list a/<NFC>/ attempt %d: %s", i, errInfo(err))
		} else {
			pr("list a/<NFC>/ attempt %d: ok", i)
		}
	}
	// 5. StartAfter cursor walk over the files of one subfolder, MaxKeys 1.
	for _, sub := range []string{"a/a/", "a/" + nfc + "/"} {
		sa := ""
		seen := map[string]bool{}
		for n := 0; n < 16; n++ {
			p, err := t.list(pfx+sub, "/", sa, "", 1)
			if err != nil {
				pr("files %s mk1 step %d: error %s", rel(sub), n, errInfo(err))
				break
			}
			var names []string
			for _, e := range p.merged {
				names = append(names, rel(strings.TrimPrefix(e.name, pfx+sub)))
			}
			pr("files %s mk1 step %d sa=%s -> %v trunc=%v", rel(sub), n, rel(strings.TrimPrefix(sa, pfx+sub)), names, p.trunc)
			if !p.trunc || len(p.merged) == 0 {
				break
			}
			sa = cursorOf(p.merged[len(p.merged)-1])
			if seen[sa] {
				pr("files %s: cursor repeated, stopping", rel(sub))
				break
			}
			seen[sa] = true
		}
	}
	// 6. Burst: 16 workers x 150 list requests, no retry shielding counted separately.
	before := retries.Load()
	var errMu sync.Mutex
	hist := map[string]int{}
	parallel(2400, 16, func(i int) {
		_, err := t.list(pfx+"a/"+nfc+"/", "/", "", "", 1000)
		if err != nil {
			errMu.Lock()
			hist[errInfo(err)]++
			errMu.Unlock()
		}
	})
	pr("burst of 2400 lists at 16 workers: failures after retry=%v, client retries=%d", hist, retries.Load()-before)
	// 7. Raw response order (not re-sorted) for a few listings.
	rawDump := func(label, prefix, delim string, mk int32) {
		p, err := t.list(prefix, delim, "", "", mk)
		if err != nil {
			pr("raw %s: error %s", label, errInfo(err))
			return
		}
		var cps, ks []string
		for _, c := range p.cps {
			cps = append(cps, rel(strings.TrimPrefix(c, prefix)))
		}
		for _, k := range p.keys {
			ks = append(ks, rel(strings.TrimPrefix(k, prefix)))
		}
		pr("raw %s: CommonPrefixes=%v Contents=%v trunc=%v", label, cps, ks, p.trunc)
		var hx []string
		for _, e := range p.merged {
			r := strings.TrimPrefix(e.name, prefix)
			if strings.ContainsAny(r, "\u00e9\u0301") {
				hx = append(hx, hex.EncodeToString([]byte(r)))
			}
		}
		if len(hx) > 0 {
			pr("raw %s: non-ASCII entries as hex: %v", label, hx)
		}
	}
	rawDump("flat a/a/ mk1000", pfx+"a/a/", "", 1000)
	rawDump("delim a/a/ mk1000", pfx+"a/a/", "/", 1000)
	rawDump("delim level-1 mk1000 (CPs relative)", pfx, "/", 1000)
	rawDump("delim a/ mk1000 (mixed folder)", pfx+"a/", "/", 1000)
	rawDump("delim a/<NFC>/ mk5", pfx+"a/"+nfc+"/", "/", 5)
	rawDump("delim a/<NFD>/ mk5", pfx+"a/"+nfd+"/", "/", 5)
	rawDump("flat a/<NFC>/<NFC>/ mk1000", pfx+"a/"+nfc+"/"+nfc+"/", "", 1000)
	// 8. NFC-prefix listings at several MaxKeys, timed.
	for _, mk := range []int32{5, 5, 5, 1, 7, 1000} {
		st := time.Now()
		p, err := t.list(pfx+"a/"+nfc+"/", "/", "", "", mk)
		d := time.Since(st).Round(time.Millisecond)
		if err != nil {
			pr("NFC-prefix a/<NFC>/ mk%d: error after %v: %s", mk, d, errInfo(err))
		} else {
			pr("NFC-prefix a/<NFC>/ mk%d: %d items in %v", mk, len(p.merged), d)
		}
	}
	for _, mk := range []int32{5, 1000} {
		st := time.Now()
		p, err := t.list(pfx+"a/"+nfd+"/", "/", "", "", mk)
		d := time.Since(st).Round(time.Millisecond)
		if err != nil {
			pr("NFD-prefix a/<NFD>/ mk%d: error after %v: %s", mk, d, errInfo(err))
		} else {
			pr("NFD-prefix a/<NFD>/ mk%d: %d items in %v", mk, len(p.merged), d)
		}
	}
}
