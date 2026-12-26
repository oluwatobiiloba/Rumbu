# ADR 0018: Report of public files, and redirects on the public route

- **Status:** Accepted, 2026-12-26 (R239 to R243, R245). Lands in v0.2.
- **Related:** [ADR 0001](0001-classification-defaults-and-public-pii.md) (what may be public) · [ADR 0009](0009-metadata-format.md) (access state on the object) · [ADR 0010](0010-rule-semantics.md) (rules) · [ADR 0011](0011-overwrite-and-copy.md) (the public route) · [ADR 0017](0017-state-rule-and-errors.md) section 4 (its answers) · [Threat model](../security/threat-model.md) (U5, U12)

## Context

- **Nobody can list what is public.** The access state is stored with each object. Anyone with write credentials to the bucket can stamp `rumbufs-visibility: public`, and RumbuFS serves the object without noticing the change (U5).
- **Every public download passes through RumbuFS.** For large files the operator pays for the traffic twice: from the store to RumbuFS, and from RumbuFS to the visitor.

## Decision

### 1. `rumbufs audit-public`

`rumbufs audit-public [--config <path>] [--json] <store> [<prefix>]` lists every object that is stamped public, and says whether the public route serves it now. It only reads.

- **One HEAD per object.** A listing does not return the metadata, so the command lists the store and reads each object's metadata, 16 at a time. It judges the metadata with the same code as the public route.
- **State:** `public` when the public route serves the object now, `blocked` when it is stamped public but not served. A blocked object has a reason, named like the API code: `visibility_above_ceiling`, `sensitive_cannot_be_public` or `public_pii_needs_opaque_key`.
- **Key type:** `generated`, `chosen`, or `forged`. A forged key carries the mark `rumbufs-key: generated`, but does not end in a UUIDv7 in the form RumbuFS writes. RumbuFS never stamps that, so another program did.
- **Needs a look:** a blocked object and a forged key. Neither comes from a normal use of RumbuFS, except that a rule made stricter blocks the objects it covers.
- **Skipped:** names that the public route never serves, whatever their metadata says: invalid keys, the reserved prefix, and names that end in `/`. They are counted.
- **Never quietly incomplete.** Any store failure ends the run, and so does an answer to a listing that is no listing. What was read before is still printed. An object that is gone since the listing is left out and counted.
- **Names are printed** (R241). The report is for the operator, who has to find the object. Logs, metrics and errors still never carry a name. The text form puts a name in quotes when it holds a character that a terminal would act on or not show.

| Exit code | Meaning |
| --- | --- |
| 0 | The run is complete and nothing needs a look |
| 1 | The run failed or is incomplete |
| 2 | Wrong usage |
| 3 | The run is complete and something needs a look |

**`--json`** writes one JSON object per line: one for each reported object, then one summary. Its fields and values are permanent; a new field may be added. The text form may change between releases, as for `policy explain`.

| Field | In | Value |
| --- | --- | --- |
| `v` | both | `1` |
| `type` | both | `object` or `summary` |
| `key` | object | The object's name |
| `state` | object | `public` or `blocked` |
| `reason` | object, when blocked | One of the three codes above |
| `classification`, `classification_source` | object | As in the API. For a blocked object, the class it would have if it were public |
| `key_type` | object | `generated`, `chosen` or `forged` |
| `needs_review` | object | `true` or `false` |
| `size`, `last_modified` | object | Bytes, and RFC 3339 in UTC |
| `checked` | summary | Objects whose metadata was read |
| `public`, `public_pii`, `blocked`, `forged` | summary | Counts. `public_pii` is part of `public` |
| `needs_review` | summary | Objects that need a look; one can be both blocked and forged |
| `skipped` | summary | Names that the public route never serves |
| `gone` | summary | Objects that were listed, but no longer there when read |
| `complete` | summary | `false` when the run failed. A report without a summary line is incomplete too |

### 2. Redirects on the public route

A rule can set `public_redirect: true` (R239). A visitor of a public object under such a rule gets a `302` to a presigned GET at the store.

- **Off by default.** With several matching rules, one `false` turns it off, as for `presign_direct` ([ADR 0010](0010-rule-semantics.md) section 4).
- **Needs the capability `presign`.** Without it the setting refuses startup.
- **Only for class `none`.** The object must be effectively public now, its class `none`, and a presigned download allowed (`presign_direct`). Every other public object under the rule is streamed as before, so reads of `internal` and `pii` stay audited and `pii` keeps its hardened headers.
- **Not for metadata of other programs** (R245). The store sends an object's metadata to whoever follows the link, and a presigned URL cannot hide it. An object with entries that RumbuFS did not write is streamed.
- **Order of checks:** as in [ADR 0011](0011-overwrite-and-copy.md) section 6. Under a redirect rule the store sees one HEAD first, whatever the object's state, so a missing and a private object still cost the same and get the same 404. RumbuFS answers `304` and `412` itself. It does not judge a `Range`: the store does, after the redirect.
- **The link** lives 5 minutes (R240), or less where `signed_url_max_ttl` or `tokens.ttl_cap.none` says so. The content type, the disposition and the cache header are signed in, with the values the public route would send.
- **The `302`** carries `Location`, `Cache-Control: no-store`, `Referrer-Policy: no-referrer` and `X-Content-Type-Options: nosniff`, and no body. The link is a secret: it appears in no log line, metric or error.
- **The host in `Location`** comes from the store's configuration only (`presign_endpoint`, else `endpoint`).
- `rumbufs_public_redirects_total` counts the redirects.

**Accepted (R242), and stated in the deployment notes:**
- The store's answer has no `Content-Security-Policy: sandbox` and no `nosniff`. It comes from the store's own host, not from the host of RumbuFS, and only the four raster image types are shown inside the browser.
- A link outlives a change to its object by up to 5 minutes, as U12 says for presigned GETs. Whoever got it can read the key until then, also after the object became private or was replaced.
- The limit per visitor counts redirects, not downloads from the store.
- The link shows the bucket's address and the ID of the access key, never its secret.
- The store's answer shows RumbuFS's own entries: the object ID, the visibility, the class, how the key was made, and the file name.

## Consequences

- **Positive:** U5 is detected, though not prevented. Large public downloads no longer cost the operator's bandwidth.
- **Negative:** the report costs one request per object. Under a redirect rule, caches gain little, because each redirect has a new link: small images are better streamed.

## Alternatives considered

- **An HTTP endpoint for the report:** not now. It would run for minutes and give one key the names in the whole store. The index (v0.3) can answer it.
- **Only hashed names in the report:** rejected (R241), because the operator could not find the object.
- **Redirect per store:** rejected by the owner (R239). Large downloads and small images need different handling.
- **A setting for the link's lifetime:** rejected (R240). `signed_url_max_ttl` can already shorten it.
- **A redirect for `internal`:** rejected. The store answers without the audit record that [ADR 0016](0016-audit-record.md) promises.
- **`307` in place of `302`:** no difference for GET, and `302` is understood by every client.

## Verification (v0.2 exit gate)

1. In a store of 10,000 objects with a known mix, the report names exactly the public ones, on Garage, SeaweedFS, AWS and R2.
2. Over every combination of stamp, class, key type, `presign_direct` and `max_visibility` under a redirect rule, a `302` appears only for an effectively public object of class `none`.
3. A private, an unstamped and a missing object under a redirect rule give the same 404 bytes for the same store calls.
4. An object with metadata of another program is never redirected.
