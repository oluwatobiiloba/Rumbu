# S6: list cursors across nested keys

## Question

Rumbu lists a folder-style view of a bucket (`Delimiter "/"`) and hands the client its own cursor. Can that cursor simply wrap the provider's continuation token portably, or must it be store-specific? Duplicates, gaps or ordering differences between providers would break pagination. A third option is considered explicitly: a cursor made of the last returned key, replayed as `StartAfter` (no provider token stored).

## Setup

- Date: 2026-12-08. Code: `spikes/s6listing/main.go` (throwaway, no unit tests).
- SDK: `aws-sdk-go-v2` v1.49.0, `service/s3` v1.117.1, `ListObjectsV2`, path-style addressing.
- Targets run: Garage v2.6.0 and SeaweedFS 4.56 (local Docker, compose project `rumbu-backends`), AWS S3 and Cloudflare R2. Targets not run: b2 and gcs (no account yet). **The conclusion is final for the four targets run and provisional for b2 and gcs.** The aws and r2 buckets were not versioned (the cleanup code prints a versioned note for versioned buckets; none was printed).
- Key set, generated in code and used both to create the keys and to compute the expected listing: 50 folders x 50 subfolders x 10 files = 25,000 zero-byte keys under `Prefix("s6")`, plus 8 files placed directly in the first folder (`a`) so one level mixes CommonPrefixes and Contents (25,008 keys, 32 PUT workers). Folder and subfolder names: `a`, `a-`, `a0`, `A`, `e` with acute accent as one code point (NFC), `e` plus combining acute (NFD), `s p` (space), `t~` (0x7e), and 42 names `f00`..`f41`. File names: the same eight plus `b` and `Z`. Expected order is Go `bytes.Compare` on the UTF-8 key; the expected listing for any (prefix, delimiter, StartAfter) is computed from the sorted set (CommonPrefix emitted at its first key).
- List workers: 16 per target (8 for the R2 remainder run). A request has a 30 s timeout; 503/SlowDown/429 and responses that never arrive are retried with backoff (`transient/throttle retries=0` on every target in runs 2 and 3; run 1 did not log it). Each walk stops at `expected + 50` pages ("page limit, cursor did not advance") and when a StartAfter value or token repeats within one walk. These guards were added after run 1, see Runs.
- Pages are checked after merging CommonPrefixes and Contents by byte order. Separately, the order inside the response itself is checked (`out of byte order in the response`), because the merge would hide it.
- Continuation tokens are recorded only as length and the first four bytes of their SHA-256, never raw.
- All output passes through `harness.Redact`. Cleanup is DeleteObjects in batches of 1,000 followed by a flat list that must be empty (no lifecycle rules on local targets).

### Runs (raw files in `docs/spikes/S6-raw/`)

| File | Contents |
| --- | --- |
| `full-run-1-interrupted.txt` | First run, all four targets, old code (no guards, token strings compared too). Garage, SeaweedFS, aws complete; r2 stopped (interrupted) during CUR-L3-1, so r2 was not cleaned up in this run. Used here only for the r2 cells up to CUR-L3-7 and for the aws token-string observation. |
| `full-run-2-r2-rest.txt` | r2 remaining cases on the existing r2 keys (no re-upload), with the guards; ends with the r2 cleanup. |
| `full-run-3-garage-seaweedfs-aws.txt` | Garage, SeaweedFS and aws re-run with the final code (aws ran a second time to get the guards and the in-response order check; extra cost about one more full AWS run: 25,008 PUTs and about 30,000 list calls). Table cells for these three come from here. |
| `r2-diagnosis.txt` | Targeted requests against the r2 keys (see R2 below). |

R2 cells up to CUR-L3-7 come from run 1 (old code), the rest from run 2. The r2 numbers in run 1 are inflated by looping (LV2-1 made 75,458 pages for 50 jobs) and by jobs that failed with a client-side timeout, so read them as "anomalous", not as counts of lost keys.

## Results

Cell encoding:

- `ok jobs=<J> pages=<P>`: J listings (walks) each matched the generated listing exactly (every entry once, in byte order, no in-page misorder, no error), over P pages in total.
- `ANOMALY dup=<d> gap=<g> unexpected=<u> order=<o> err=<e> jobs=<J> pages=<P>`: d entries returned more than once, g expected entries never returned, u entries returned that are not expected, o walks whose sequence differed from byte order or whose response was out of byte order, e walks that ended in an error (timeout, repeated cursor, page limit).
- Row names: `LV<n>-<m>` = listing at level n (1 = prefix, 2 = one folder, 3 = one subfolder) with `Delimiter "/"`, `MaxKeys` m, pages followed by the provider token (LV3-1 uses the 8 tricky folders x 50 subfolders; LV3-10 is the exact-fit case, 10 files per page). `FLAT-m`: whole prefix, no delimiter. `MIX-7`: the mixed folder (50 CommonPrefixes + 8 Contents), 7 per page; `joint` = every page held at most 7 entries counting CommonPrefixes and Contents together, all non-final pages held exactly 7, and 4 pages held both kinds (garage, seaweedfs and aws: `max KeyCount=7`).
- `SA-CP`, `SA-CPMAX`: for each of the 50 level-1 CommonPrefixes X, one request with `StartAfter = X` (SA-CP) or `X + U+10FFFF` (SA-CPMAX). `CP-returned-again=n/50` counts requests whose first entry was X itself. `SA-KEY`: StartAfter = the 5th key of each of the 2,500 level-3 listings.
- `CUR-L<n>-<m>`: Rumbu's own cursor, walked with no provider token: the cursor is the last returned key, or for a CommonPrefix the prefix plus U+10FFFF, sent as `StartAfter`.
- `TOK-REPLAY`: every token re-issued twice, plus page 0 re-requested; the page content (entries, IsTruncated, whether a next token exists) must be identical. `TOK-MAXKEYS`: a token from MaxKeys 7 re-used with MaxKeys 1. `TOK-PREFIX`: a level-1 token re-used with a folder prefix. `SA+TOK-early` / `-late`: StartAfter before / after the token position sent with the token; the result is classified as `token wins`, `StartAfter wins`, error, or other.
- `MUT-TOK` / `MUT-SA`: after fetching page 1 (3 entries) of a small listing, 3 entries were added before the cursor position and 3 after it, then the token (or StartAfter cursor) was replayed to the end. Recorded, not asserted.
- `EMPTY`: pages with `IsTruncated` true and no entries, and pages with `IsTruncated` true whose next page was empty, counted across every listing in the run (29,899 pages for garage, seaweedfs and aws; 779 for the r2 remainder run).

| Case | garage | seaweedfs | aws | r2 | b2 | gcs |
| --- | --- | --- | --- | --- | --- | --- |
| PUT | ok 25008 keys | ok 25008 keys | ok 25008 keys | ok 25008 keys | not run (no account yet) | not run (no account yet) |
| LV1-1000 | ok jobs=1 pages=1 | ANOMALY dup=0 gap=0 unexpected=0 order=1 err=0 jobs=1 pages=1 | ok jobs=1 pages=1 | ANOMALY dup=0 gap=1 unexpected=0 order=1 err=0 jobs=1 pages=1 | not run (no account yet) | not run (no account yet) |
| LV1-7 | ok jobs=1 pages=8 | ANOMALY dup=0 gap=0 unexpected=0 order=1 err=0 jobs=1 pages=8 | ok jobs=1 pages=8 | ANOMALY dup=0 gap=1 unexpected=0 order=1 err=0 jobs=1 pages=8 | not run (no account yet) | not run (no account yet) |
| LV1-1 | ok jobs=1 pages=50 | ok jobs=1 pages=50 | ok jobs=1 pages=50 | ANOMALY dup=0 gap=1 unexpected=0 order=0 err=0 jobs=1 pages=50 | not run (no account yet) | not run (no account yet) |
| LV2-1000 | ok jobs=50 pages=50 | ANOMALY dup=0 gap=0 unexpected=0 order=50 err=0 jobs=50 pages=50 | ok jobs=50 pages=50 | ANOMALY dup=0 gap=84 unexpected=0 order=49 err=1 jobs=50 pages=49 | not run (no account yet) | not run (no account yet) |
| LV2-7 | ok jobs=50 pages=401 | ANOMALY dup=0 gap=0 unexpected=0 order=50 err=0 jobs=50 pages=401 | ok jobs=50 pages=401 | ANOMALY dup=0 gap=100 unexpected=0 order=47 err=1 jobs=50 pages=392 | not run (no account yet) | not run (no account yet) |
| LV2-1 | ok jobs=50 pages=2508 | ok jobs=50 pages=2508 | ok jobs=50 pages=2508 | ANOMALY dup=73001 gap=100 unexpected=1 order=0 err=1 jobs=50 pages=75458 | not run (no account yet) | not run (no account yet) |
| LV3-1000 | ok jobs=2500 pages=2500 | ok jobs=2500 pages=2500 | ok jobs=2500 pages=2500 | ANOMALY dup=0 gap=3394 unexpected=35 order=2402 err=85 jobs=2500 pages=2415 | not run (no account yet) | not run (no account yet) |
| LV3-7 | ok jobs=2500 pages=5000 | ok jobs=2500 pages=5000 | ok jobs=2500 pages=5000 | ANOMALY dup=0 gap=3409 unexpected=22 order=3694 err=97 jobs=2500 pages=4804 | not run (no account yet) | not run (no account yet) |
| LV3-1 | ok jobs=400 pages=4000 | ok jobs=400 pages=4000 | ok jobs=400 pages=4000 | ANOMALY dup=0 gap=4000 unexpected=0 order=0 err=400 jobs=400 pages=0 | not run (no account yet) | not run (no account yet) |
| LV3-10 | ok jobs=2500 pages=2500 | ok jobs=2500 pages=2500 | ok jobs=2500 pages=2500 | ANOMALY dup=0 gap=7460 unexpected=24 order=1949 err=541 jobs=2500 pages=1959 | not run (no account yet) | not run (no account yet) |
| FLAT-1000 | ok jobs=1 pages=26 | ok jobs=1 pages=26 | ok jobs=1 pages=26 | ANOMALY dup=0 gap=3392 unexpected=0 order=22 err=0 jobs=1 pages=22 | not run (no account yet) | not run (no account yet) |
| FLAT-7 | ok jobs=1 pages=3573 | ok jobs=1 pages=3573 | ok jobs=1 pages=3573 | ANOMALY dup=0 gap=3392 unexpected=0 order=2642 err=0 jobs=1 pages=3088 | not run (no account yet) | not run (no account yet) |
| MIX-7 | ok jobs=1 pages=9 joint | ANOMALY dup=0 gap=0 unexpected=0 order=1 err=0 jobs=1 pages=9 joint | ok jobs=1 pages=9 joint | ANOMALY dup=0 gap=2 unexpected=0 order=1 err=0 jobs=1 pages=8 joint | not run (no account yet) | not run (no account yet) |
| SA-CP | ok jobs=50 pages=50 CP-returned-again=50/50 | ANOMALY dup=0 gap=50 unexpected=0 order=1 err=0 jobs=50 pages=50 CP-returned-again=0/50 | ANOMALY dup=0 gap=50 unexpected=0 order=0 err=0 jobs=50 pages=50 CP-returned-again=0/50 | ANOMALY dup=0 gap=144 unexpected=44 order=47 err=0 jobs=50 pages=50 | not run (no account yet) | not run (no account yet) |
| SA-CPMAX | ok jobs=50 pages=50 CP-returned-again=0/50 | ANOMALY dup=0 gap=0 unexpected=0 order=1 err=0 jobs=50 pages=50 CP-returned-again=0/50 | ok jobs=50 pages=50 CP-returned-again=0/50 | ANOMALY dup=0 gap=94 unexpected=44 order=47 err=0 jobs=50 pages=50 | not run (no account yet) | not run (no account yet) |
| SA-KEY | ok jobs=2500 pages=2500 | ok jobs=2500 pages=2500 | ok jobs=2500 pages=2500 | ANOMALY dup=0 gap=2896 unexpected=2433 order=1297 err=85 jobs=2500 pages=2500 | not run (no account yet) | not run (no account yet) |
| CUR-L1-7 | ok jobs=1 pages=8 | ANOMALY dup=0 gap=0 unexpected=0 order=1 err=0 jobs=1 pages=8 | ok jobs=1 pages=8 | ANOMALY dup=1 gap=1 unexpected=0 order=1 err=0 jobs=1 pages=8 | not run (no account yet) | not run (no account yet) |
| CUR-L2-7 | ok jobs=50 pages=401 | ANOMALY dup=0 gap=0 unexpected=0 order=50 err=0 jobs=50 pages=401 | ok jobs=50 pages=401 | ANOMALY dup=49 gap=86 unexpected=0 order=49 err=1 jobs=50 pages=393 | not run (no account yet) | not run (no account yet) |
| CUR-L3-7 | ok jobs=2500 pages=5000 | ok jobs=2500 pages=5000 | ok jobs=2500 pages=5000 | ANOMALY dup=17 gap=3409 unexpected=22 order=3694 err=97 jobs=2500 pages=4805 | not run (no account yet) | not run (no account yet) |
| CUR-L3-1 | ok jobs=64 pages=640 | ok jobs=64 pages=640 | ok jobs=64 pages=640 | ANOMALY dup=63 gap=396 unexpected=17 order=0 err=63 jobs=64 pages=325 | not run (no account yet) | not run (no account yet) |
| TOK-REPLAY | ok 382/382 identical | ok 382/382 identical | ok 382/382 identical | ok 275/275 identical | not run (no account yet) | not run (no account yet) |
| TOK-MAXKEYS | accepted, continues at the same position | accepted, continues at the same position | accepted, continues at the same position | accepted, ANOMALY position items=1 | not run (no account yet) | not run (no account yet) |
| TOK-PREFIX | accepted items=0 first-is-start-of-new-prefix=false | accepted items=0 first-is-start-of-new-prefix=false | accepted items=0 first-is-start-of-new-prefix=false | accepted items=0 first-is-start-of-new-prefix=false | not run (no account yet) | not run (no account yet) |
| SA+TOK-early | token wins | token wins | token wins | token wins | not run (no account yet) | not run (no account yet) |
| SA+TOK-late | token wins | token wins | token wins | StartAfter wins | not run (no account yet) | not run (no account yet) |
| MUT-TOK | accepted; added-after seen 3/3, added-before seen 0/3, original-after missing 0, repeats 0 | accepted; added-after seen 3/3, added-before seen 0/3, original-after missing 0, repeats 0 | accepted; added-after seen 3/3, added-before seen 0/3, original-after missing 0, repeats 0 | accepted; added-after seen 3/3, added-before seen 0/3, original-after missing 0, repeats 0 | not run (no account yet) | not run (no account yet) |
| MUT-SA | accepted; added-after seen 3/3, added-before seen 0/3, original-after missing 0, repeats 0 | accepted; added-after seen 3/3, added-before seen 0/3, original-after missing 0, repeats 0 | accepted; added-after seen 3/3, added-before seen 0/3, original-after missing 0, repeats 0 | accepted; added-after seen 3/3, added-before seen 0/3, original-after missing 0, repeats 0 | not run (no account yet) | not run (no account yet) |
| EMPTY | never; trunc-with-empty-page=0 trunc-then-empty-next=0 of 29899 pages | never; trunc-with-empty-page=0 trunc-then-empty-next=0 of 29899 pages | never; trunc-with-empty-page=0 trunc-then-empty-next=0 of 29899 pages | ANOMALY trunc-with-empty-page=0 trunc-then-empty-next=2 of 779 pages | not run (no account yet) | not run (no account yet) |
| DEL | ok 25022 keys in 26 batches, per-key errors=0, left after batches=0, prefix empty=true | ok 25022 keys in 26 batches, per-key errors=0, left after batches=0, prefix empty=true | ok 25022 keys in 26 batches, per-key errors=0, left after batches=0, prefix empty=true | ok 25022 keys in 26 batches, per-key errors=0, left after batches=0, prefix empty=true | not run (no account yet) | not run (no account yet) |

Details (the raw files hold every anomaly; samples are listed by walk):

- TOK-REPLAY token sizes (level-1 page-1 token): garage 41 characters, seaweedfs 29, aws 77, r2 134. The garage and seaweedfs tokens contain the last key (in plain, base64 or hex) in 151 and 165 of the checked tokens; aws and r2 tokens do not.
- aws token strings: in run 1 the comparison also required the next-token string to match, and only 104 of 382 replays passed; the page content was identical. So AWS returns a different `NextContinuationToken` string for an identical request, but every token was accepted and gave the same page (run 3: 382 of 382 by content). The other three targets did not need that distinction in the data recorded here.
- TOK-PREFIX: a token from one prefix was accepted under another prefix on all four targets (returned 0 entries, no error). Tokens do not bind the prefix, so the Rumbu cursor must carry its own binding.
- TOK-MAXKEYS: accepted on all four. On r2 the entry returned was not the 8th expected one, which follows from r2's order (below), not from the token.
- SA+TOK-late: StartAfter later than the token position was ignored (token wins) on garage, seaweedfs and aws, and won over the token on r2. Do not send both.
- MUT: on all four targets the replay returned all 3 added-after entries, none of the 3 added-before entries, missed no original entry and repeated none, for both the token and the StartAfter cursor.
- SA-CP: garage returns the StartAfter CommonPrefix itself again (50 of 50); seaweedfs and aws never do (0 of 50, `gap=50`). SA-CPMAX (CommonPrefix + U+10FFFF) is identical on garage and aws (`ok`, 0 of 50 returned again) and has the right content on seaweedfs. I did not find a statement in the AWS documentation that explains why a CommonPrefix passed as `StartAfter` is skipped, so I report it as observed AWS behaviour and treat "StartAfter = CommonPrefix" as store-specific; garage differs from it.

## Per-target anomalies

- **garage**: none in any case. CommonPrefixes and Contents come back in byte order inside the response.
- **seaweedfs**: no duplicate, gap or error in any case, but the CommonPrefixes inside one response are not in byte order: `a/` is returned before `a-/` (it sorts by folder name without the delimiter), seen at every level that has CommonPrefixes (LV1, LV2, MIX-7). Contents are in byte order (LV3 all `ok`). Paging still covers every entry exactly once in the merged order, and the StartAfter and token walks matched, but the walks here continued from the last entry after byte-sorting each page, not from the last entry in response order. SA-CP: the CommonPrefix passed as StartAfter is not returned again.
- **aws**: no anomaly in listing, paging or the StartAfter cursor. Only SA-CP differs from garage (CommonPrefix not returned again) and the token string changes per request (see Details).
- **r2**: not byte order and not stable under the StartAfter cursor, so the cursor walks loop or repeat:
  - A key that is a proper prefix of its siblings is listed after them. In one subfolder the response order was `A`, `Z`, `a-`, `a0`, `a`, `b`, `s p`, `t~`, then the e-acute key (`r2-diagnosis.txt`, "raw flat a/a/"). StartAfter compares bytes, so a StartAfter walk with MaxKeys 1 went `a0` -> `a` -> `a-` ... and the repeated-cursor guard stopped it (`CUR-L3-1`: `error repeated cursor`; the walk of the NFC e-acute subfolder also stopped on a repeated CommonPrefix cursor). Run 1 had no guard and stalled in this case.
  - A token walk looped once too: `LV2-1` (token, MaxKeys 1, level 2) made 75,458 pages for 50 listings (`dup=73001`) in run 1. Run 1 recorded neither the prefix nor the tokens, so I could not tell which listing looped or why; I did not reproduce it with the guarded code (the diagnosis walked level 1 only).
  - The two e-acute forms (NFC and NFD) are not kept as two keys in every listing. At level 1 only one e-acute CommonPrefix (NFD bytes `65cc812f`) is returned instead of two; a flat list under either form returns 441 keys instead of 500 (49 unique subfolders x 9 unique files); the mixed folder `a/` returns both CommonPrefix forms but one e-acute file. I did not establish whether R2 normalizes at PUT or at list time. That is the "missing e-acute entry" in the gap counts. Whether both forms can be PUT as separate keys on R2 was not tested separately.
  - A listing with an NFC e-acute prefix and `MaxKeys=5` timed out at 30 s on three tries in a row, while `MaxKeys` 1, 7 and 1000 on the same prefix returned in under 400 ms (`r2-diagnosis.txt`). I did not find the cause. The status-0 failures in run 1 (`err=85 ... 541`, no response, `status=0`) are consistent with such hangs, but run 1 did not record the error text, so this is not proven; a burst of 2,400 list calls at 16 workers against one e-acute prefix at `MaxKeys` 1000 had no failure and no retry, so rate limiting is not the explanation I can support.
  - `IsTruncated=true` followed by an empty page: level-1 `MaxKeys` 7 returned a full seventh page with `IsTruncated=true` and then an empty page (49 CommonPrefixes = 7 x 7). EMPTY counted 2 such cases in 779 pages. No truncated empty page was seen anywhere, and none of the three other targets ever returned `IsTruncated=true` before an empty page in 29,899 pages.
  - Tokens replayed identically (275 of 275). Token walks at MaxKeys 7 and 1000 and LV1-1, LV3-10, FLAT had `dup=0` in run 1; the gaps there are the missing e-acute entries and failed jobs, except LV2-1 above.
  - Token and StartAfter behave differently when both are sent (SA+TOK-late).
- **b2, gcs**: not run.

## Conclusion

Provisional only for b2 and gcs. Garage, SeaweedFS, AWS and R2 were run, and AWS and R2 are the providers Rumbu ships against first.

1. **Order is not portable.** Only garage and aws return entries in Go byte order. SeaweedFS returns the CommonPrefixes of a page in a different order (the page still has the right entries), and R2 lists a key that is a prefix of its siblings last and does not keep NFC and NFD forms apart. Rumbu must not promise byte-order listing across stores; it should promise "each entry exactly once, in the provider's order within a cursor chain".
2. **Wrapping the provider token is portable.** On all four targets tokens are opaque, are accepted again when replayed, return the same page every time, and tolerate keys added before and after the position (added-after seen, added-before not, nothing lost or repeated). No duplicate or gap came from a token walk on garage, seaweedfs or aws (all `ok`). On r2 token walks had `dup=0` apart from the one looping LV2-1 listing, so the token is safer than StartAfter there but not clean; Rumbu needs its own loop guard (repeated token, page limit) on every store.
3. **A cursor made of the last key as `StartAfter` is not portable.** It works with identical results on garage and aws and on seaweedfs apart from the in-page CommonPrefix order, but loops or duplicates on R2, whose order is not the byte order that StartAfter compares in. For a CommonPrefix the cursor must be the prefix plus U+10FFFF, because passing the CommonPrefix itself gives different results (garage returns it again, aws and seaweedfs skip it).
4. **For Task 15: wrap the provider token portably (a Rumbu cursor around the provider token), not a StartAfter cursor.** The cursor must contain: a format version; the provider continuation token, as an opaque string never interpreted (it may embed the last key on garage and seaweedfs, and is 29 to 134 characters here); a binding to the request it belongs to (bucket or target, prefix, delimiter), because every target accepted a token under a different prefix; and the page size used when it was issued, if Rumbu wants to detect a change (all four accepted a different `MaxKeys`). Rules for the code: never send `StartAfter` together with a token (r2 lets StartAfter win, the others let the token win); treat `IsTruncated=true` followed by an empty page as end of listing; stop a walk when a token repeats or the page count exceeds a limit (r2 looped); sort each page's entries by byte order before returning it if a stable in-page order is wanted (this fixes seaweedfs but not r2); sign or encrypt the cursor if it must not be forged. The `StartAfter` cursor stays a possible fallback for a provider with no token, and is portable only if `StartAfter` and order are byte-consistent, which r2 is not.
5. **Not covered:** `MaxKeys` above 1,000; Unicode normalization on aws, garage and seaweedfs beyond the NFC/NFD pair used here (they kept both forms, as every case was `ok`); behaviour of tokens across hours or days (replays were seconds to minutes apart); b2 and gcs; versioned buckets; `EncodingType=url`; key names that need XML escaping beyond a space, `~` and the e-acute forms.

## Compat-test cases for Phase 2 (`test/compat`)

Fixture: prefix with sibling folders `a`, `a-`, `a0`, `A`, e-acute NFC and NFD, `s p`, `t~`, each holding the same sibling-named subfolders and files; plus `f00`.. filler folders so a level has more than 1,000 entries where noted.

| ID | Steps | Expected |
| --- | --- | --- |
| LC1 | List level 1 with `Delimiter "/"` at MaxKeys 1000, 7 and 1 | Every CommonPrefix exactly once; garage and aws in byte order (`a-/`, `a/`, `a0/`); seaweedfs same set with `a/` before `a-/` in a page; r2 set without the second e-acute form |
| LC2 | List one level with CommonPrefixes and Contents mixed at MaxKeys 7 | Pages hold at most 7 entries counting both kinds together (`KeyCount` 7) |
| LC3 | Walk a listing with the provider token to the end; re-issue each token twice | Same entries, IsTruncated and next-token presence every time (compare content, not the token string: aws changes it) |
| LC4 | Use a token from prefix A under prefix B | Accepted by all targets seen (0 entries); Rumbu's own binding must reject it |
| LC5 | Token plus `StartAfter` before and after the token position | garage, seaweedfs, aws: token wins; r2: StartAfter wins at the later position; Rumbu never sends both |
| LC6 | Fetch page 1 (3 entries), add 3 keys before and 3 after the position, replay the token | Added-after returned, added-before not, no repeat, nothing lost |
| LC7 | Walk with `StartAfter` = last key (CommonPrefix: prefix + U+10FFFF) at MaxKeys 7 and 1 | garage, aws: identical to the generated listing; r2: loops or repeats (documents why this cursor is not used) |
| LC8 | `StartAfter` = a CommonPrefix of level 1 | garage returns that CommonPrefix again; aws and seaweedfs do not |
| LC9 | List exactly N entries at MaxKeys N and at MaxKeys N-1 | IsTruncated false on the exact fit (r2 returns true then an empty page) |
| LC10 | List a prefix whose name has the NFC e-acute at MaxKeys 5 | r2 timed out here; other targets return the page (case to keep as a known-bad r2 case) |
