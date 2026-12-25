# ADR 0007: URL shape

- **Status:** Accepted, 2026-12-09.
- **Amended 2026-12-09 (fix round 1):** item 1 adds the generated-key create route.
- **Related:** [Spike S4](../spikes/S4-key-round-trip.md) · [ADR 0008](0008-key-grammar.md) (what a valid key is) · [ADR 0017](0017-state-rule-and-errors.md) (`invalid_key`) · [Delivery plan](../delivery-plan.md) (change 2) · [Architecture overview](../architecture/overview.md)

## Context

Keys contain slashes and arbitrary bytes. The plan (change 2) put the sub-resource before the key and left open whether the key travels in the path or in `?key=`. Spike S4 sent a 31-key corpus through chi, nginx (three variants), Caddy and a generated `openapi-fetch` client (S4, Results; conclusion 1 to 3).

What S4 showed:

- Direct to chi and through Caddy, every valid key arrived byte-identical in both the literal-slash form (E1) and the `%2F` form (E2) (S4, conclusion 1).
- nginx with no URI on `proxy_pass` (variant A) and with `$request_uri` (variant C) passed every row. nginx with a URI (variant B) rewrote 16 cells and moved 6 out of the route (S4, conclusion 2).
- The generated client always encodes with `encodeURIComponent`, so it can only send E2. It silently turned the key `.` into `/objects/` and `..` into `/v1/stores/s/` before any proxy saw it (S4, conclusion 3).
- chi gives the same wildcard text for key `a/b` sent as `a%2Fb` and for the literal key `a%2Fb` sent as `a%252Fb`; the handler must branch on `RawPath` (S4, "chi note").

## Decision

1. **API base is `/v1`.** The sub-resource comes before the key:
   - `/v1/stores/{store}/objects/{key}`
   - `/v1/stores/{store}/access/{key}`

   The `/access/*` route behaved identically to `/objects/*` over the corpus (S4, "Other facts"; case S4-K10). Only GET was exercised there. The access path also takes `GET`, which returns one object's access state (R36).

   **Generated-key create (design call, fix round 1):** `POST /v1/stores/{store}/objects` with the target prefix in the `prefix` query parameter (for example `?prefix=avatars/`; empty or absent means the store root). RumbuFS stores the body under `<prefix><UUIDv7>` and returns the key ([ADR 0001](0001-classification-defaults-and-public-pii.md) section 6). The route has no key portion, so there is no trailing-slash key; `prefix` is a prefix-form value ([ADR 0008](0008-key-grammar.md)), and a `prefix` under `.rumbufs/` is `403 reserved_prefix`.
2. **The key travels in the path.** `?key=` is **not** part of the v1 API (design call). S4 recommended `?key=` only for the exact keys `.` and `..` (S4, conclusion 5). Under [ADR 0008](0008-key-grammar.md) those keys, and the empty key, are invalid on every provider, so the only damage S4 found outside nginx variant B no longer has a valid key to carry. Dropping `?key=` leaves one way to address an object. If a later client or proxy is found to mangle a valid key, add `?key=` then. S4 shows the query form survived every target for the whole corpus (S4, TS client table), which is why it is a cheap fallback.
3. **Public route is `/p/{store}/{key}`** (design call). It uses the same key rules as the API.
4. **Signed download is `/v1/d/{token}`** (design call). The key never appears in the URL; the token is the encrypted token specified in the signed-URL work (Task 14).
5. **Encoded-slash policy (S4, conclusion 4).** `%2F` inside the key portion means the byte `/`; `a%2Fb` and `a/b` are one key. It is never a separator and never rejected. The server routes on the raw path, then decodes percent-escapes **exactly once**, branching on `RawPath` as the spike server does. There is no path cleaning, no slash merging or trimming, and no Unicode normalisation in the router.
6. **Repeated slashes are preserved.** `a//b`, a leading `/a` and a trailing `a/b/` reach the key grammar exactly as sent (S4 direct, Caddy and nginx A/C cells; case S4-K1, K2).
7. **A bad path gives `400 invalid_key`, never a redirect** (S4-K7 expects no redirect; code per [ADR 0017](0017-state-rule-and-errors.md)). The router must not use `RedirectSlashes`, `StripSlashes` or `http.ServeMux` (the spike server used none; S4 Setup).
8. **Dot segments after one decode are rejected.** A request whose key, after the single decode, contains a `.` or `..` segment is `400 invalid_key`. That includes raw `%2E`, `%2e` and `%2E%2E`. A request with `%252E` decodes once to the literal text `%2E`, which is a valid key, so it succeeds. The behaviour follows from items 5 and the key grammar; S4 did not run these exact raw-wire cases (see Phase 1 tests below).

The remaining v0.1 route families (copy, move, batch delete, presign, multipart, upload tokens, download URLs and `/v1/u/{token}`) are defined in [`api/openapi.yaml`](../../api/openapi.yaml), approved by the owner through [`api/README.md`](../../api/README.md) (R35).

## Deployment requirements

- nginx: `proxy_pass http://upstream;` **with no URI part**, and no `rewrite` of the path (S4, conclusions 2 and 6). A URI on `proxy_pass` rewrites `a//b`, `/a`, `a/./b` and `a/../b` into different objects (S4, "Exact observed values"; case S4-K3 as negative control).
- The nginx documentation (fetched 2026-12-09, nginx.org `ngx_http_proxy_module`) says that without a URI "the request URI is passed to the server in the same form as sent by a client when the original request is processed", and that with a URI the matched part of the normalized request URI is replaced. This replaces the spike's "cited from memory" note.
- Caddy: default `reverse_proxy`, which passed every row (S4, conclusion 1).
- nginx rejects `%00` in the path with its own 400 (S4, "Exact observed values"; case S4-K5). The result is still 400.
- Not covered: cloud load balancers, CDNs, other nginx versions, `merge_slashes off`, HTTP/2 or TLS, methods other than GET (S4, conclusion 7).

## Phase 1 test cases

Raw-wire (`--path-as-is` or socket) requests against the real router:

| Request key portion | Expected |
| --- | --- |
| `%2E`, `%2e`, `%2E%2E` | 400 `invalid_key` |
| `%252E` | 200 (the key is the literal `%2E`) |
| `a%2Fb` and `a%252Fb` | different keys (S4-K6) |
| empty key (`/objects/`) | 400, never a listing or a 200 (S4-K12) |
| keys `.` and `..` | 400 (supersedes S4-K11, which expected a `?key=` hint, and S4-K13's query form) |

Also: the generated TypeScript client run (S4-K9, K14) must exclude `.` and `..` from its "no REWRITE" assertion, because the client rewrites them before sending. The server answers 400 or hits a different route, and S4-K14 must show that no object operation runs on the wrong target. Note that the key `..` makes the client request `/v1/stores/{store}/`, which is the store resource, not the objects route (S4, conclusion 3).

S4's cells labelled "404 (left route)" and "400 (nginx)" are relabels of raw ERR404 and 400 in the run output (Task 9 note).

## Consequences

- One addressing form keeps the OpenAPI document and generated clients simple. The client always sends E2, which the server accepts.
- RumbuFS cannot protect a deployment that puts a path-rewriting proxy in front of it. The docs must carry the nginx rule, and a deployment test should fail on any rewriting proxy.
- `/p/` and `/v1/d/` are new permanent routes. Issues with the signed token format belong to Task 14's records, not here.

## Alternatives

- **`?key=` for every object.** Safe through every proxy in S4 (every row `ok` on all five targets), but it gives up readable URLs and CDN-friendly paths. Not needed once `.`/`..` are invalid.
- **Reject `%2F` entirely.** Considered because some proxies reject it. S4 found none that did among those tested, and the generated client can only send E2, so rejecting it would break the client.
