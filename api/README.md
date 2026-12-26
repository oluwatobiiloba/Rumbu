# RumbuFS API contract (v0.1)

`openapi.yaml` is the single OpenAPI 3.1 contract. Every handler and integration test is validated against it.
It describes what ADRs 0007 to 0015 and 0017 decide and nothing they do not; every detail the ADRs leave open is a
design call, listed below.

## Checks

| Check | Command |
| --- | --- |
| Contract tests (parse, error catalogue vs ADR 0017, public route, scopes, paths) | `go test ./api/...` |
| Lint (0 errors; 4 operator routes are ignored for `operation-4xx-response`, see `.redocly.lint-ignore.yaml`) | `npm --prefix api/ts-check ci`, then `api/ts-check/node_modules/.bin/redocly lint --config .redocly.yaml api/openapi.yaml` |
| No breaking change since the last release (lists them until `rc.1`, fails from then on) | `go run ./test/specdiff` |
| Generated TypeScript client compiles | `cd api/ts-check && npm ci && npm run check` |

`TestErrorCodesMatchCatalogue` parses the table in ADR 0017 section 3 and compares codes, statuses and titles with
`Problem.code` and the `x-rumbufs-codes` extension, in both directions.

## What is frozen

From `v0.1.0-rc.1` a client written against this contract keeps working through every 0.1 release (R223).

- **Not breaking:** a new operation, an optional request field, a new response field, a new problem `code`. A client
  ignores fields it does not know and goes by the HTTP status for a `code` it does not know.
- **Breaking:** everything `test/specdiff` reports, and a problem code that goes or changes its status or title. oasdiff
  does not see a removed code; `internal/httpapi/testdata/frozen/problems.txt` holds those.

## Operations for owner review

Scopes are the v0.1 set in the spec's `info.description` (design call 1). "token" means authenticated by the signed
token in the path; "none" means no credential. Paths use `{key}` as a greedy parameter (design call 2).

| operationId | method | path | auth / scopes | success codes | error codes |
| --- | --- | --- | --- | --- | --- |
| `putObject` | PUT | `/v1/stores/{store}/objects/{key}` | apiKey: objects:write | 201 | 400, 401, 403, 404, 408, 409, 413, 415, 429, 500, 501, 503 |
| `getObject` | GET | `/v1/stores/{store}/objects/{key}` | apiKey: objects:read | 200, 206, 304 | 400, 401, 403, 404, 412, 416, 429, 500, 503 |
| `headObject` | HEAD | `/v1/stores/{store}/objects/{key}` | apiKey: objects:read | 200, 304 | 400, 401, 403, 404, 412, 429, 500, 503 |
| `deleteObject` | DELETE | `/v1/stores/{store}/objects/{key}` | apiKey: objects:delete | 204 | 400, 401, 403, 404, 429, 500, 503 |
| `patchObjectMetadata` | PATCH | `/v1/stores/{store}/objects/{key}` | apiKey: objects:write | 200 | 400, 401, 403, 404, 408, 409, 413, 415, 429, 500, 501, 503 |
| `listObjects` | GET | `/v1/stores/{store}/objects` | apiKey: objects:read | 200 | 400, 401, 403, 404, 429, 500, 501, 503 |
| `createObject` | POST | `/v1/stores/{store}/objects` | apiKey: objects:write | 201 | 400, 401, 403, 404, 408, 409, 413, 415, 429, 500, 501, 503 |
| `copyObject` | POST | `/v1/stores/{store}/copy` | apiKey: objects:read + objects:write | 201 | 400, 401, 403, 404, 408, 409, 413, 415, 429, 500, 501, 503 |
| `moveObject` | POST | `/v1/stores/{store}/move` | apiKey: objects:read + objects:write + objects:delete | 200 | 400, 401, 403, 404, 408, 409, 413, 415, 429, 500, 501, 503 |
| `batchDeleteObjects` | POST | `/v1/stores/{store}/batch-delete` | apiKey: objects:delete | 200 | 400, 401, 403, 404, 408, 413, 415, 429, 500, 503 |
| `getObjectAccess` | GET | `/v1/stores/{store}/access/{key}` | apiKey: objects:read | 200 | 400, 401, 403, 404, 429, 500, 503 |
| `patchObjectAccess` | PATCH | `/v1/stores/{store}/access/{key}` | apiKey: access:write | 200 | 400, 401, 403, 404, 408, 409, 413, 415, 429, 500, 501, 503 |
| `presignPut` | POST | `/v1/stores/{store}/presign/put` | apiKey: objects:write | 200 | 400, 401, 403, 404, 408, 409, 413, 415, 429, 500, 501, 503 |
| `presignGet` | POST | `/v1/stores/{store}/presign/get` | apiKey: objects:read | 200 | 400, 401, 403, 404, 408, 409, 413, 415, 429, 500, 501, 503 |
| `createMultipart` | POST | `/v1/stores/{store}/multipart` | apiKey: objects:write | 201 | 400, 401, 403, 404, 408, 409, 413, 415, 429, 500, 501, 503 |
| `mintUploadToken` | POST | `/v1/stores/{store}/upload-tokens` | apiKey: objects:write | 200 | 400, 401, 403, 404, 408, 409, 413, 415, 429, 500, 503 |
| `mintDownloadUrl` | POST | `/v1/stores/{store}/download-urls` | apiKey: objects:read | 200 | 400, 401, 403, 404, 408, 413, 415, 429, 500, 503 |
| `intakeUpload` | POST | `/v1/u/{token}` | token | 201 | 400, 401, 408, 413, 415, 429, 500, 503 |
| `abortMultipart` | DELETE | `/v1/u/{token}` | token | 204 | 401, 404, 429, 500, 503 |
| `getMultipartPartUrls` | POST | `/v1/u/{token}/parts` | token | 200 | 400, 401, 408, 413, 415, 429, 500, 503 |
| `completeUpload` | POST | `/v1/u/{token}/complete` | token | 200 | 400, 401, 404, 408, 409, 413, 415, 422, 429, 500, 503 |
| `getSignedDownload` | GET | `/v1/d/{token}` | token | 200, 206 | 401, 404, 416, 429, 500, 503 |
| `getPublicObject` | GET | `/p/{store}/{key}` | none | 200, 206, 302, 304 | 404, 412, 416, 429, 503 |
| `getHealth` | GET | `/health` | none | 200 | - |
| `getReady` | GET | `/ready` | none | 200 | 503 |
| `getVersion` | GET | `/version` | none | 200 | - |
| `getMetrics` | GET | `/metrics` | none | 200 | - |

Notes on the table:

- How `putObject`, `createObject`, `getObject` and `headObject` move bytes, with the deadlines and failure answers, is in [Uploads and downloads](../docs/uploads-and-downloads.md).
- `putObject` and `createObject` also need `access:write` when they ask for `public` above the rule default (ADR 0010
  section 6, R26). A security requirement cannot express a condition, so the operation text states it.
- `getPublicObject` answers exactly 200, 206, 302, 304, 404, 412, 416, 429, 503 and has no `default` (ADR 0017 section 4). The 302 is new in v0.2 and appears only under a rule with `public_redirect` (ADR 0018 section 2).
  Its 404, 429 and 503 have fixed bodies (`PublicProblem`, byte-identical to the ADR); 412 and 416 are empty.
- `getHealth`, `getReady`, `getVersion` and `getMetrics` declare no 4xx, because ADR 0017's catalogue gives them no
  error. `getReady` answers 503 only while starting or draining (ADR 0015 section 5).
- `headObject` declares problem bodies for documentation only; a HEAD response has no body.

## Design calls

All design calls below were accepted by the owner on 2026-12-09 (R35).

Where the ADRs are silent, the simplest option was chosen. These are the choices to veto.

1. **Scopes.** The ADRs name `objects:read`, `objects:write` and `access:write`. `objects:delete` is added and the
   split is the controller's: read covers GET, HEAD, list, `include=access`, the object access GET (R36), presign GET, download-URL mint, and the source of copy and move; write
   covers PUT, POST, copy and move destination, metadata PATCH, presign PUT, multipart create and intake upload-token mint;
   delete covers DELETE, batch delete and move source. Copy and move need `objects:read` on the source (owner decision,
   2026-12-09), so a write-only key cannot copy a private object it cannot read into a public prefix.
2. **Greedy key parameter.** `{key}` carries `x-rumbufs-greedy: true` and the `Key` parameter description gives the
   grammar of ADR 0008 (a JSON Schema pattern cannot express it). `openapi-fetch` sends `a/b` as `a%2Fb`, which ADR
   0007 section 5 accepts.
3. **Paths the ADRs do not give.** ADR 0007 gives only the object, access, generated-key, public and signed-download
   paths. The rest are chosen to be key-free siblings so that no key can collide with them:
   `/v1/stores/{store}/copy`, `/move`, `/batch-delete`, `/presign/put`, `/presign/get`, `/multipart`,
   `/upload-tokens`, `/download-urls`, and `/v1/u/{token}`, `/v1/u/{token}/parts`, `/v1/u/{token}/complete` for
   token-authenticated uploads (the mirror of `/v1/d/{token}`).
4. **Token-authenticated steps.** Part URLs, `complete`, abort and the intake POST carry the token in the path with
   `security: []`. ADR 0012 puts `upload_id` on part and `complete` tokens and the overview has the browser call
   `complete` with the token, so this follows the ADRs rather than the controller's scope list (which put them under
   `objects:write`). Only multipart create and upload-token mint need the API key. Abort is token-authenticated too
   (ADR silent), so a failed browser can clean up.
5. **Upload-token mint and presign.** `presignPut` and `createMultipart` return their own upload token. `mintUploadToken`
   mints `intake` tokens only (owner ruling R37, 2026-12-09), redeemed on `POST /v1/u/{token}`. Direct-upload tokens
   come only from `presignPut` and `createMultipart`; the mint has no `mode`, `key` or `visibility`.
6. **Refused presign (owner ruling R33).** A rule or class that refuses a provider presign (`sensitive`, `presign_direct: false`, or a presign GET of any class but `none`, R199) is `409 presign_not_allowed`, a new code appended to ADR 0017 section 3. `501 capability_not_supported` stays for a store that lacks presign, and for a `public` direct upload on a store that lacks the conditional copy `complete` needs (R201). The owner decided this; it is not an implementer's design call.
7. **Metadata PATCH.** ADR 0009 says RumbuFS does not forward client metadata in v0.1, so `PATCH
   /v1/stores/{store}/objects/{key}` rewrites only the six content headers, as a merge patch (`null` clears). A rewrite
   over the 2 KB metadata limit is `413 payload_too_large`.
8. **Request and response bodies.** The ADRs give field lists only for the intake receipt, the problem, the token
   claims and the listing. All other bodies (`ObjectInfo`, `AccessInfo`, `ListPage`, `CopyRequest`,
   `BatchDeleteRequest/Result`, presign, multipart and complete bodies, `ReadyStatus`) are the simplest shape that
   carries what the ADRs say. `ObjectInfo` is the "object info" of overview 3.1.
9. **Success codes.** PUT, generated-key and intake POST, copy and multipart create are `201`; move, metadata PATCH,
   access PATCH, mints, presigns and `complete` are `200`; DELETE and abort are `204`. A PUT over an existing key is
   `201` too. Deleting a missing key is `204` (S3 semantics).
10. **Listing parameters.** `delimiter` is a single character with no default (absent means flat); `order` is `asc` or
    `desc`; `limit` defaults to and is capped at 1,000. `next_cursor` is absent on the last page. Folder entries have
    `kind: folder`. `include=access` is offered on list only (alpha.3 serves it, C11); one object's access state is read with `GET /v1/stores/{store}/access/{key}` (R36). The result is a nested `access` object ({`visibility`, `classification`, `classification_source`}); ADR 0001 lists only the last two, so the nesting and `visibility` are design calls. A `visibility` list filter and `max_downloads` are declared only to answer `400 requires_index` (ADR 0017 section 1).
11. **Copy semantics.** An existing destination is replaced. The ADRs are silent on this. The destination's visibility was first proposed as its rule default; alpha.2 fixes it as `private` (R98, ADR 0011 section 7). The same source and destination key is `400 invalid_request`, for copy and for move.
12. **Batch delete.** Up to 1,000 keys (the S3 limit); partial failures are reported per key and the request still
    returns 200.
13. **Public route.** `GET` only (no `HEAD`; every other method gets the fixed `404`, C12). The `412` and `416` bodies are empty (the ADRs give none).
14. **`/metrics`** has no authentication (owner decision R38, 2026-12-09); restrict it at the network.
15. **Operator routes** have no 4xx response, and the Go test and a Redocly ignore entry exempt them. `/health` is
    `{"status":"ok"}`, `/ready` is `{"status":"ok|starting|draining","degraded":[...]}`, `/version` is `{"version":...}`.
16. **Bodies.** `bound_meta` is a string of at most 1 KB; `ttl_seconds` is the requested lifetime in seconds.
17. **Problem examples** are illustrative; the contract is the schema and the `x-rumbufs-codes` map.
18. **`BatchDeleteResult.errors[].code`** is limited to the codes a single-key delete can give (`ProblemCode`).

19. **Request-side visibility and class (owner ruling R34).** On `putObject` and the generated-key `createObject` they travel as the headers `Rumbufs-Visibility` and `Rumbufs-Classification`, not query parameters, so they stay out of URLs and access logs. A form upload keeps form fields named `visibility` and `classification`. In the JSON bodies of the mints, presigns, multipart create and access PATCH the members keep the names `visibility` and `classification` (design call), with `ttl_seconds`, `types`, `max_bytes`, `disposition` and `bound_meta` also chosen here.
20. **`Idempotency-Key`.** An optional request header, best effort, in memory, per replica in v0.1 (ADR 0017 section 1), durable with an index. **In alpha.2 it has no effect (R82):** RumbuFS accepts the header on these routes and ignores it, so a retried request runs again. A later phase owns the cache. Accepted on the API-key POSTs: `createObject`, `copyObject`, `moveObject`, `batchDeleteObjects`, `presignPut`, `presignGet`, `createMultipart`, `mintUploadToken`, `mintDownloadUrl`. The ADRs do not say which routes accept it.
21. **One object's access state (owner ruling R36).** `GET /v1/stores/{store}/access/{key}` (`getObjectAccess`) needs `objects:read` and returns the same `access` object as `include=access`, without listing the folder. It obeys the key grammar and prefix limits of `getObject`. This decides what was an open item.
22. **Other points the owner settled or left:** `/metrics` has no authentication (owner decision R38, 2026-12-09; call 14); abort, parts and `complete` share one upload token where ADR 0012 may mean separate part and `complete` tokens (call 4); `mintUploadToken` issues intake tokens only (R37; call 5). The overview names the presign scope "presign"; the contract maps it to `objects:write`.
23. **Problem responses** declare `Cache-Control: no-store` (ADR 0017 section 2); `getObject` declares `Content-Type` and `Content-Length`.
24. **`@redocly/cli`** and everything it needs are pinned with checksums in `api/ts-check/package-lock.json` (2026-12-25). Before, only the top level was pinned, which was an accepted risk.

## alpha.2 contract additions

The owner approved these with the Phase 2 plan. Without them the handlers would answer statuses the contract does not declare.

- `listObjects` gains `501` (`capability_not_supported`, when the store's `list_continuation` flag is false).
- `copyObject` and `moveObject` gain `413` (user metadata over 2,048 bytes, or a body over 16 KiB) and `415` (a body that is not JSON).
- `patchObjectMetadata` and `batchDeleteObjects` gain `415`.
- `copyObject` and `moveObject` answer `400 invalid_request` when the source and destination key are the same.
- `include=access` on `listObjects` answered `400 invalid_request` in alpha.2; alpha.3 serves it (see below).
- `Idempotency-Key` is accepted and ignored on every route that lists it (R82; call 20).

## alpha.3 contract additions

These are the Phase 3 calls (`calls.md`) that change the wire. Each is described in `openapi.yaml`.

- **C7, public serving headers.** Every public `200`, `206` and `304` carries `X-Content-Type-Options: nosniff` and `Content-Security-Policy: sandbox`; a `200` and a `206` also carry `Content-Type` and `Content-Length`. A public object of class `pii` adds `X-Robots-Tag: noindex, nofollow` and `Referrer-Policy: no-referrer`. `Cache-Control` is `no-store` unless a rule sets `public_cache_ttl` (class `none`: `public, max-age=<s>`; `internal` and `pii`: `private, max-age=<s>`).
- **C12, public route flow.** `304` carries `ETag`, `Last-Modified` and `Cache-Control`. `412` and `416` have empty bodies, `Content-Length: 0`, `Cache-Control: no-store` and `X-Content-Type-Options`; the `416` adds `Content-Range: bytes */<size>`. Any method other than GET, an unknown store, an invalid key and a reserved key are the same fixed `404` as a private or missing object. A mid-stream failure closes the connection.
- **Fixed bodies.** The `404`, `429` and `503` carry `Content-Type: application/problem+json`, `Cache-Control: no-store` and `Content-Length`, and nothing else from a middleware (no request-id header). The `429` adds `Retry-After: 1`.
- **C11, `include=access`.** `listObjects` serves it: `limit` defaults to and is capped at 100, and each file entry has an `access` member.
- **C9, access routes.** `getObjectAccess` (`objects:read`, not audited) and `patchObjectAccess` (`access:write`) are served; an unchanged state is still `200`.
- **getObject and headObject.** Their `200`, `206` and `304` header lists now match what the code sends: `X-Content-Type-Options` and `Content-Security-Policy` on `200` and `206`, `Accept-Ranges` on `206`, and `Last-Modified` and `Cache-Control` on `304`; `headObject` also lists `Content-Type`, `Content-Disposition` and `Cache-Control`.
- **C16.** Keys stay hashed in every log and audit line; the public route's access line carries the route pattern `/p/*` and no key.

## Where the ADRs overrode the plan

- Error catalogue: 33 codes (the plan's 26 plus `copy_conflict`, `client_timeout`, `multiple_files`,
  `bound_meta_too_large`, `visibility_above_ceiling`, and owner-ruled `presign_not_allowed` and `invalid_request` (R41)), read from ADR 0017 rather than hard-coded.
- Public route: 8 responses and three fixed problem bodies (ADR 0017 section 4), not "only 404 and 429".
- `?key=` is dropped; the key is in the path (ADR 0007). The generated-key and form upload is
  `POST /v1/stores/{store}/objects?prefix=`.
- Store names use `^[a-z][a-z0-9]*(-[a-z0-9]+)*$` (ADR 0015).
- Contract tests use `libopenapi-validator` (tests only, C4): every handler-test response is validated against this spec.
