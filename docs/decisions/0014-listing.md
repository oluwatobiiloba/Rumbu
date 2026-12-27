# ADR 0014: Listing, cursors and ordering

- **Status:** Accepted, 2026-12-09.
- **Amended 2026-12-09 (fix round 1):** reserved and invalid keys in listings (new section 4, R31); the cursor key is a ring (R30).
- **Amended 2026-12-12 (alpha.2 compat run, Task 16):** open question 1 answered from `LC-BADTOKEN` on all four stores (R149); open question 5 gains the `LC-CTRLKEY` evidence; the r2 deviation is confirmed by `LC-MUT` and `S4-NFC`; replay is compared by entries, not token bytes (R148). Evidence: the [compat matrix](../compat/matrix.md).
- **Amended 2026-12-12 (Phase 2, C9 to C12, C14):** the page cap, hop limit and timeout are set (R92, open question 3 answered); the cursor payload gains `order`, sorted-mode `pt` becomes `[group, value, key]`, and there is no `exp` (R93, open question 4 answered); folders sort first (R94); `include=access` is `400 invalid_request` until alpha.3 (R95); no `EncodingType=url`, with a known limitation on Garage, AWS and R2 (R97, new section 5). Open question 1 waits for the alpha.2 compat run.
- **Amended 2026-12-12 (R170; Phase 3, C11):** `include=access` is served: R95's `400 invalid_request` is replaced (see below). The visibility filter is unchanged and still `requires_index`.
- **Amended 2026-12-24 (R224, R225):** open question 2 answered; open question 5 gains the `LC-URLENC` evidence.
- **Amended 2026-12-25 (R235, owner):** listings send `EncodingType=url`, for files and for open uploads (section 5, open question 5 answered).
- **Amended 2026-12-26 (R236, owner):** the key grammar refuses U+FFFE and U+FFFF, which closes the point that section 5 had left open.
- **Related:** [Delivery plan](../delivery-plan.md) (Phase 0 decisions, "Listing") · [S6 list cursors](../spikes/S6-list-cursors.md) · [ADR 0017](0017-state-rule-and-errors.md) (`cursor_invalid`, `sort_requires_index`, `requires_index`) · [ADR 0015](0015-config-health-capabilities.md) (the cursor key) · [ADR 0008](0008-key-grammar.md) (key and prefix grammar)

## Context

RumbuFS lists a folder-style view (`Delimiter "/"`) and hands the client its own cursor. The plan proposed a cursor of base64url JSON `{v:1, store, prefix, delim, sort, pt}`, a promise of "name order is byte order (UTF-8 binary)", CommonPrefixes merged into that order, a sorted-mode cap of 10,000 keys per folder, and `400 requires_index` for `q`.

S6 ran 25,008 nested keys on garage, seaweedfs, aws and r2 (b2 and gcs not run, so every conclusion below is provisional for them). It contradicts the byte-order promise and shows the cursor needs more than a provider token.

## What S6 shows

- **Order is not portable.** Garage and aws returned byte order in every case (S6 LV1-LV3, FLAT, MIX-7: `ok`). Seaweedfs returned CommonPrefixes inside one response out of byte order, `a/` before `a-/` (S6 per-target anomalies, LV1, LV2, MIX-7 `order=`). R2 returned `a` after `a-` and `a0` in one subfolder (S6 r2 anomalies, `r2-diagnosis.txt`; one subfolder inspected, cause not established), and did not keep the NFC and NFD e-acute forms apart in every listing (S6 r2 anomalies; whether R2 normalises at PUT or at list time was not established).
- **A token wraps portably on garage, seaweedfs and aws** (LV*, FLAT, CUR: `ok`; TOK-REPLAY identical; MUT-TOK: keys added after the position appear, keys added before do not, none lost or repeated). On r2 tokens replay (TOK-REPLAY 275/275) and tolerate mutation (MUT-TOK), but walks had failures and one unexplained loop (LV2-1, 75,458 pages for 50 listings; run 1 recorded no error text).
- **No provider binds a token to its prefix.** A token from one prefix was accepted under another and returned 0 entries, on all four (TOK-PREFIX).
- **Token plus `StartAfter`:** the token wins on garage, seaweedfs and aws; `StartAfter` wins on r2 at a later position (SA+TOK-late).
- **A `StartAfter` cursor loops on r2** (CUR-L3-1: repeated cursor, `a-` returned twice). For a CommonPrefix, passing it as `StartAfter` gives different results (SA-CP: garage returns it again, aws and seaweedfs skip it; SA-CPMAX with prefix plus U+10FFFF is consistent).
- **R2 returned `IsTruncated=true` followed by an empty page** (EMPTY: 2 in 779 pages; the located case is a full final page, then an empty page). A truncated page with zero entries itself was never seen on any target. The other three never produced either (0 of 29,899 pages).
- Not shown: a provider's response to a malformed or expired token (S6 never sent one), `MaxKeys` above 1,000, tokens older than minutes, versioned buckets, `EncodingType=url` (S6 conclusion 5).

## Decision

### 1. What order RumbuFS promises

**RumbuFS does not promise global byte order from the default listing.** This replaces the plan's "name order is byte order".

Promised for the default (unsorted) listing:
1. Each entry appears at most once per cursor chain, and none is skipped, **for a store whose compat run (LC cases, S6 "Compat-test cases") is green**. S6 shows this holds on garage, seaweedfs and aws and does not hold on r2 (gaps and loops in LV2, LV3, FLAT).
2. Order is the provider's, and the same cursor replayed returns the same page (TOK-REPLAY, all four).
3. Within one page, files and folders are merged into one list sorted by UTF-8 byte order (design call). It is cheap (at most 1,000 entries), it makes seaweedfs's in-page CommonPrefix order deterministic, and the provider returns CommonPrefixes and Contents as two separate arrays anyway. It does not fix r2 and says nothing about order between pages.
4. Under concurrent writes: keys added after the cursor position may appear, keys added before it do not (MUT-TOK, MUT-SA, all four; tested with 3 added keys each side only).

**Global byte order is available as `sort=name`** (design call), because RumbuFS then sorts the folder itself (section 3). It is the only mode that promises order.

R2 listings carry a documented deviation, not a flag (design call): the [compat matrix](../compat/matrix.md) shows it, and the docs state that R2 listings may be incomplete or out of order for keys that differ only by Unicode normalisation or are in the `a-`/`a0`/`a` class of names. Keys must now be NFC (the key grammar ADRs, 0006 to 0008), which removes the NFC/NFD collision for keys written through RumbuFS but not the ordering anomaly. Whether to add a capability flag instead is an open question.

**Amended 2026-12-12 (alpha.2 compat run).** `LC-MUT` fails on r2 and passes on the other three, which is this deviation, not a regression. `S4-NFC` shows r2 storing the NFC and NFD spellings of a key as one object, while garage, seaweedfs and aws store two ([compat matrix](../compat/matrix.md)).

### 2. The cursor

Wire form (design call, replaces the plan's bare base64url JSON):

`base64url(payload) "." base64url(mac)`

- `payload` is JSON `{"v":1,"store":…,"prefix":…,"delim":…,"sort":…,"order":…,"pt":…}`, in that member order (`order` added 2026-12-12, C10).
- `mac` is HMAC-SHA256 over `"rumbufs-cursor-v1\0" || payload bytes`, with the server's cursor key ring (`RUMBUFS_CURSOR_KEY`, ADR 0015). The ring has the same format as `RUMBUFS_SIGNING_KEYS` ([ADR 0012](0012-tokens-and-key-ring.md)): comma-separated `kid:base64(32 bytes)`. The first key signs; the MAC check tries each listed key, so any listed key verifies (design call, R30). The wire form carries no `kid`: the verifier tries each key, which fits checking the MAC before parsing the JSON. The `kid` namespace is separate from `RUMBUFS_SIGNING_KEYS`. A duplicate `kid` or a malformed entry refuses startup. All replicas must share the ring.
- Maximum length 4 KiB (design call; S6 saw provider tokens of 29 to 134 characters); longer is rejected before decoding.
- In default mode `pt` is the provider continuation token, never interpreted. In sorted mode `pt` is the keyset position of the last entry returned (section 3).
- **Amended 2026-12-12 (Phase 2, C10):** `order` (`asc` or `desc`) is bound to the request like `sort`, so a cursor made for one direction cannot be replayed in the other and skip entries. In sorted mode `pt` is `[group, value, key]`. `group` is `"folder"` or `"file"`. `value` is the key for `sort=name`, the size for `sort=size`, and the last-modified time in Unix nanoseconds for `sort=modified`. **The cursor has no `exp` and no lifetime:** a cursor stays valid as long as its signing key is in the ring (open question 4, answered).

**Checking order (design call):** length, then split, then MAC with `hmac.Equal`, then JSON parse, then `v == 1`, then field binding: `store`, `prefix`, `delim`, `sort` and `order` must equal the request's values. The request, not the cursor, is what the API key's scope and prefix limits are checked against, on every page.

**Why authenticate rather than only compare fields (design call).** Comparing fields is enough for authorisation: RumbuFS re-checks the request's store and prefix on each call, and the provider enforces `Prefix` itself. It is not enough for integrity:
- A forged `pt` makes RumbuFS send arbitrary client-chosen bytes to the provider as a `ContinuationToken`. S6 never tested how any provider answers a malformed token, so the error shape (4xx or 5xx, or a silent restart from the top) is unknown.
- Garage and seaweedfs tokens embed the last key in plain, base64 or hex (S6 TOK-REPLAY details), so `pt` is not opaque in practice. A client can already read it; with a MAC it can no longer edit it.
- A MAC rejects tampering locally, before any backend call, with one uniform error.

The MAC signs but does not encrypt. The contents are key names under a prefix the caller was already allowed to list, so confidentiality is not needed (design call). The cursor is not bound to the API key: a second key with the same scope may continue it, which is harmless because each request is authorised alone. RumbuFS never logs a raw cursor, since it can carry key names (ADR 0001, section 5 redacts keys in logs).

**Forged, tampered, stale or mismatched cursors** all give one response, `400 cursor_invalid` ([ADR 0017](0017-state-rule-and-errors.md)), with the same body whatever the reason (bad length, bad MAC, bad JSON, unknown `v`, wrong store, prefix, delimiter or sort), so the response does not tell an attacker which check failed. The reason goes to the log as a code, not the cursor. Removing the key that signed a cursor invalidates it, and clients restart the listing. Rotation is to prepend a new key and keep the old one for a few minutes, because cursors are short-lived (design call, R30).

If a validly signed `pt` is refused by the provider (for example an expired token), RumbuFS maps a provider 4xx invalid-token error to `400 cursor_invalid` and anything else to the standard backend-failure response. Which errors providers send for this was not tested (S6 did not send an expired token).

**Amended 2026-12-25 (R228).** Two cases at the edges:
- Only the token the client brought can be `cursor_invalid`. When one request needs several provider calls and the provider refuses a token it gave in that same request, the store has failed: `503 backend_unavailable`.
- A next cursor over 4 KiB cannot be issued, because it would be refused when it came back. The page is `400 invalid_request` and asks for a shorter prefix or another limit. Only a very long name or provider token reaches the limit.

### 3. Provider calls, sorted mode and folders

- **Never send `StartAfter` together with a token** (SA+TOK-late: r2 and the others disagree about which wins).
- **Loop guards are mandatory:** stop a walk on a repeated token and on a page cap, and every list call has a per-request timeout (r2 looped in LV2-1 and one prefix hung at `MaxKeys=5`, `r2-diagnosis.txt`; S6 conclusion 2). Values are Phase 2 settings. On a trip the request fails with the standard backend-failure response, never a silent end of listing.
- **Amended 2026-12-12 (Phase 2, C9; open question 3, answered).** The default-mode walk makes at most **10 provider calls** per request. A sorted-mode walk makes at most **20**. The list route timeout is **30 s**. A repeated token (including the cursor's own), a truncated page that carries no token, or a tripped limit answers `503 backend_unavailable`. Each trip logs at WARN and counts in `rumbufs_list_guard_trips_total{store,guard}`; no key, prefix or cursor is logged.
- **Amended 2026-12-26 (R246).** A `200` without `IsTruncated` is no listing: `503 backend_unavailable`. The SDK reads an empty body, or the page of another service, as a listing without entries, so a broken store looked like an empty one.
- **Empty pages:** RumbuFS tolerates a full truncated page followed by an empty page (EMPTY, r2), by returning the full page with a cursor and then an empty final page with none. If a truncated page has zero entries, RumbuFS follows the token inside the same request up to a small hop limit; past it, the standard backend-failure response (design call). RumbuFS never returns an empty page that carries a cursor.
- **`limit` above the provider page size (1,000) is capped.** A cursor does not bind `limit`; all four accepted a changed `MaxKeys` (TOK-MAXKEYS).
- **Folders:** CommonPrefixes and Contents are one list, counted together against `limit` (S6 MIX-7: pages held at most 7 entries counting both).
- **Sorted mode** (`sort=name|size|modified`, either direction; default is the provider's order): RumbuFS lists the whole folder, sorts, and pages by keyset on `[value, key]` with the byte-order key as tie-break. Folders sort first, by name, then files (design call; a folder has no size or date). **Amended 2026-12-12 (Phase 2, C11):** this holds for every `sort` value, and `order=desc` reverses the order within each group, never the groups. The cap is **10,000 entries per folder level**; RumbuFS stops collecting at 10,001 and returns `400 sort_requires_index`. This means each page of a sorted listing costs up to 20 provider list calls (C9; ten is the hop limit of default mode; design call; stateless, no server-side session). `sort=name` is capped too, because it is the same collect-and-sort path.
- **`StartAfter` cursor:** not used in v0.2. It stays a fallback for a provider with no continuation token. If ever used, a CommonPrefix is sent as prefix plus U+10FFFF, not the prefix itself (SA-CP, SA-CPMAX), and it is not an option on r2 (CUR-L3-1).
- **Search:** `q` without an index returns `400 requires_index` (ADR 0017).
- **Amended 2026-12-12 (Phase 2, C12):** `include=access` answers `400 invalid_request` until alpha.3, which owns it. A `visibility` filter is `400 requires_index`, like `q`.
- **Amended 2026-12-12 (R170; Phase 3, C11):** `include=access` is now served and R95 no longer applies. Each file entry gains `access` (`visibility`, `classification`, `classification_source`), computed with the store's policy from a HEAD per file, 8 at a time. `limit` defaults to 100 and a larger value is capped at 100, before the listing call so the cursor stays consistent. A file whose HEAD finds nothing is dropped; any other HEAD failure is `503 backend_unavailable`. **Amended 2026-12-13:** a page whose files all vanished between the list and the HEADs is returned empty but keeps its cursor. That is an exception to section 3's "never an empty page with a cursor"; the cursor still leads on, so a client keeps following `next_cursor` until it is absent. Folders get no `access`. `include` takes only `access`, once. The visibility filter is unchanged: still `400 requires_index`.

### 4. Reserved and invalid keys in listings (R31)

- **The store-root `.rumbufs/` is never listed.** Neither keys nor CommonPrefixes under it are returned. Only the root `.rumbufs/` is reserved ([ADR 0008](0008-key-grammar.md)); a key such as `docs/.rumbufs/x` is an ordinary key and is listed.
- **A `prefix` under `.rumbufs/` is `403 reserved_prefix`** ([ADR 0008](0008-key-grammar.md)).
- **The `prefix` parameter must pass the 0008 grammar in prefix form** (a trailing `/` is allowed, and empty is allowed). Otherwise `400 invalid_key`.
- **Keys that already break the grammar are omitted** and counted in a metric (design call; the name is a Phase 1 setting), because RumbuFS cannot address them ([ADR 0008](0008-key-grammar.md), existing buckets).
- **Omitting can leave a page shorter than `limit` while still truncated.** The empty and short page rules in section 3 already cover this, so a client must follow the cursor until it is absent. Omitted entries do not count toward the sorted-mode cap.
- **Amended 2026-12-26 (R248).** A name that the store does not keep apart from another ([ADR 0008](0008-key-grammar.md#names-a-store-reads-as-another)) counts as invalid: no request could use it.

### 5. Names that XML cannot carry (Phase 2, C14; R235)

**Amended 2026-12-25 (R235, owner).** ListObjectsV2 and ListMultipartUploads send `EncodingType=url`, and the driver decodes the names, the folders and the next key marker. This replaces C14 and ends the known limitation below.

- **Why it could not wait.** RumbuFS's own grammar accepted U+FFFE and U+FFFF until R236, which XML 1.0 excludes. So the limitation did not need another program: a caller with a write scope could break the listing of a folder, and one upload in parts with such a name stopped the sweeper for the whole bucket. Both were reproduced with the old driver on garage, aws and r2 on 2026-12-25.
- **Form decoding:** a space comes as `+` on aws and seaweedfs and as `%20` on garage and r2, and a plus sign always as `%2B`. Only form decoding gives every name back on all four.
- **Decoded only when the answer says `EncodingType` is `url`.** A store that ignores the request sends names as they are, and decoding those would change them.
- **A name that cannot be decoded fails the page** (`backend_error`), because a guess would name another object. The error does not hold the name.
- **Keys that break the grammar** are omitted and counted, as in section 4. The sweeper skips their uploads.
- **Encoding does not help every call.** Starting an upload in parts with U+FFFE or U+FFFF in its name failed on aws, r2 and garage, because the store's answer repeats the name in XML and has no encoded form. RumbuFS refuses such names since R236 ([ADR 0008](0008-key-grammar.md) rule 2).

What follows is the history.

**Amended 2026-12-12 (Phase 2, C14).** Listings do not send `EncodingType=url`, because S6 ran without it. A compat observation (`LC-CTRLKEY`) records how each provider lists a key that holds a control byte (0x1f or 0x7f), written outside RumbuFS.

**Known limitation on Garage, AWS and R2.** **Amended 2026-12-12 (alpha.2 compat run, `LC-CTRLKEY`):** one such key makes ListObjectsV2 fail on Garage, AWS and R2, so the folder that holds it answers an error through RumbuFS. SeaweedFS lists these keys, and RumbuFS omits them (section 4). The fix is to send `EncodingType=url` and decode the keys. That reverses C14. **Owner decision 2026-12-12:** not adopted in alpha.2; the limitation stays and is revisited in Phase 5 (R151, open question 5). Until then, operators who share a bucket with other writers should keep control bytes out of keys.

## Consequences

- The plan's headline promise is gone. Clients that need byte order ask for `sort=name` and accept the 10,000 cap; everyone else gets "complete and once, in the provider's order".
- Sorted pages cost up to 20 backend calls (C9). Acceptable below 10,000 entries; the cap is the safeguard, and the index replaces it later.
- A new secret (`RUMBUFS_CURSOR_KEY`) is required at startup outside dev mode (ADR 0015).
- R2 listings are known-imperfect and say so in the [compat matrix](../compat/matrix.md). This is S6's finding, not something RumbuFS fixes.
- b2 and gcs listing behaviour is untested; the preset must not claim it until run.

## Alternatives

- **Promise byte order everywhere and re-sort across pages:** rejected. Impossible with a provider token (the next page is the provider's), and r2's anomalies are not just in-page.
- **Field comparison only, no MAC:** the plan's position. Rejected for the reasons in section 2, mainly that malformed tokens reach the provider untested. It would be acceptable if the open question below shows providers reject garbage tokens cleanly.
- **Encrypt the cursor:** rejected. Nothing in it is secret from a caller who can list the prefix.
- **`StartAfter` cursor as the default:** rejected. It loops on r2 (CUR-L3-1) and CommonPrefix handling differs by provider (SA-CP).

## Open questions

1. ~~How do aws, r2, garage and seaweedfs respond to a malformed or expired continuation token?~~ Answered 2026-12-12 (alpha.2 compat run, `LC-BADTOKEN`, [compat matrix](../compat/matrix.md)). Garage, aws and r2 reject a junk or truncated provider token, so the driver maps the rejection to `ErrInvalidToken` and RumbuFS answers `cursor_invalid`. Garage answers 400 `InvalidRequest`; r2 answers the S3 code `InvalidContinuation`, mapped for any 4xx status since Task 16 (R149). SeaweedFS accepts a junk or truncated token and returns a page (known observation). That can only happen for a provider token that RumbuFS itself signed, because an unsigned or truncated cursor is refused with `cursor_invalid` before any provider call (also recorded by `LC-BADTOKEN`). AWS mints a fresh token string for each response for the same position, so replay equality is about page entries, not token bytes (R148).
2. ~~Add an `ordered_listing` capability flag for r2 instead of a documented deviation?~~ Answered 2026-12-24 (R224): no. RumbuFS promises no order across pages on any store (section 1), so the flag would switch nothing; `sort=name` gives order everywhere. A flag can still be added later without breaking a config.
3. ~~Phase 2 values for the page cap, hop limit and per-request timeout.~~ Answered 2026-12-12 (C9, section 3): hop limit 10, sorted-mode limit 20 calls, timeout 30 s.
4. ~~Is a cursor lifetime (an `exp` field) wanted?~~ Answered 2026-12-12 (C10, section 2): no. S6 only replayed tokens seconds to minutes apart, and a cursor holds nothing secret.
5. ~~Send `EncodingType=url` so a control-byte key cannot break a Garage listing (section 5)?~~ Evidence from the alpha.2 compat run (`LC-CTRLKEY`, [compat matrix](../compat/matrix.md)): ListObjectsV2 fails despite status 200 (RumbuFS `backend_error`) on garage, aws and r2 when a key holds a control byte, so the limitation is not Garage-only. Only seaweedfs lists such keys, and RumbuFS omits them there. RumbuFS never writes such keys (key grammar), so only objects written outside RumbuFS trigger it. **Owner decision 2026-12-12:** `EncodingType=url` is not adopted in alpha.2; the control-byte listing failure stays a documented limitation; revisit in Phase 5 with a compat run on all four stores (R151). **Evidence 2026-12-24 (R225, `LC-URLENC`):** with `EncodingType=url`, garage and seaweedfs list every name, control bytes included. SeaweedFS writes a space as `+` and garage does not, so only form decoding gives every name back on both. AWS and R2 have not run the case; the owner decides once they have (Phase 5, Task 7). It changes no name or format of the contract. **Run on AWS and R2 on 2026-12-25:** `LC-URLENC` lists all eight names on both with form decoding, as on Garage and SeaweedFS. So one decoder works on all four stores. **Answered 2026-12-25 (R235, owner):** yes, for open uploads too (section 5).
