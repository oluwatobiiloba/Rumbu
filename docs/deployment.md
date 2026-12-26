# Deployment notes

For release 0.1.0-rc.1. RumbuFS is a single static binary, usually run as a container. See the [README](../README.md) for a first run, the [store guides](stores/README.md) for your provider, and the [upgrade note](upgrade/0.1.0-rc.1.md) if you run an older release.

## Before you go live

1. **Three secrets of your own,** the same on every replica ([secrets](#secrets-and-replicas)), and no `RUMBUFS_DEV`.
2. **TLS in front** ([TLS](#tls)), with the path passed on unchanged ([reverse proxies](#reverse-proxies)).
3. **The proxy in `trusted_proxies`,** or all visitors share one rate limit ([client address](#client-address-and-trusted-proxies)).
4. **A rate limit for the API routes in the proxy,** because RumbuFS has none there ([known limits](#known-limits)).
5. **`/metrics` closed to the outside,** and tokens kept out of the proxy's log ([metrics](#metrics), [access logs](#keep-tokens-out-of-access-logs)).
6. **A credential for one bucket only,** and `rumbufs probe` run with it ([permissions](stores/README.md#the-smallest-permissions)).
7. **The sweeper checked** if another tool uploads to the same bucket ([warning](#orphaned-multipart-uploads)).
8. **Enough memory and time to stop** ([memory](#memory), [shutdown](#shutdown-sizing)).

## Known limits

The risks that RumbuFS ships with, in one place. The labels are those of the [threat model](security/threat-model.md).

| | What can happen | What to do |
| --- | --- | --- |
| U2 | **Nothing limits requests made with an API key.** A faulty or stolen key can keep RumbuFS and the store busy | Limit requests in the reverse proxy. A built-in limit comes in v0.5 |
| U3 | **A presigned upload that is never finished stays in the bucket,** up to 5 GiB each. It is private, and nobody is told | Use [uploads in parts](uploads-and-downloads.md#in-parts), which the sweeper removes. Give upload tokens only to people you know, and look for old files that your app does not know |
| U5 | **Whoever can write to the bucket can make files public.** RumbuFS serves them, and tells you only when you ask | [Give the credential to RumbuFS only](#bucket-write-access-equals-access-admin-u5), and run [`rumbufs audit-public`](#finding-public-files-rumbufs-audit-public) regularly |
| U6 | **Changing access copies the file onto itself.** In our tests AWS kept the storage class, encryption, tags and checksum. On the other stores some of these could not be tested | If you depend on them, try it with one file first ([matrix](compat/matrix.md)) |
| U7 | **The public route can show whether a private file exists,** to someone who guesses its exact key and measures the time of many requests | Use generated keys where a name alone tells something |
| U8 | **Versioned buckets are not supported.** Old versions keep their old access state, and deleting a file leaves them | Turn versioning off |
| U11 | **Whoever holds a presigned upload's token can publish the file again** after you made it private, until the token expires. Only if the token was made for a public file | Delete the file, or use a short `ttl_seconds` |
| U12 | **A presigned download keeps working** until it expires, up to 24 hours, also after the file is replaced or its class is raised | Use [signed links](uploads-and-downloads.md#signed-links), which are checked on every use. Or set `presign_direct: false` for the prefix. With [`public_redirect`](#redirecting-large-downloads) every visitor gets such a link, for 5 minutes |
| U14 | **Two changes of access to one file at the same moment: the last one wins.** A class that was raised in that moment can be lost | After you raise a class while uploads are running, read it back |

Also:

- **`Idempotency-Key` has no effect yet** (R82). RumbuFS accepts the header on the POST routes and ignores it, so a repeated request runs again. A repeated `createObject` makes a second object under a new key. A repeated batch delete is safe, and so is a move whose delete failed. A move that had finished answers `404 not_found`, because the source is gone.
- **There is no locking.** On aws, r2 and seaweedfs a write that lost a race is `409 write_conflict`. On the other stores the last writer wins ([conditional writes](#conditional-writes)).
- **Files over 5 GiB** can be stored and read, but not copied or moved, and their access and headers cannot be changed afterwards (`501 requires_index`).
- **Listings:** see [Listing](#listing) for R2 and for files that RumbuFS leaves out.

## Configuration

RumbuFS reads its settings from `RUMBUFS_*` environment variables, from a YAML file, or both. The file comes from `rumbufs serve --config <path>` or from `RUMBUFS_CONFIG`; the flag wins. Environment variables override the file field by field, and an environment list replaces the file's list. A YAML field name is the environment name lowercased, so `RUMBUFS_STORES__DOCS__BUCKET` is `stores.docs.bucket`.

The file is strict. It is at most 1 MiB, holds one document, and has no anchors, aliases, merge keys or duplicate keys. An unknown key refuses startup, and the error names the YAML path and line. Secrets accept a `_file` form, and `${VAR}` is expanded in values (not in keys).

Every setting, with its default, is in the [configuration reference](configuration.md).

Example with two stores. The names and values are made up:

```yaml
log_hmac_key_file: /run/secrets/rumbufs_log_hmac_key
signing_keys_file: /run/secrets/rumbufs_signing_keys
cursor_key_file: /run/secrets/rumbufs_cursor_key

stores:
  docs:
    preset: garage
    endpoint: https://garage.example.internal:3900
    region: garage
    bucket: example-docs
    path_style: true
    access_key_id: ${DOCS_ACCESS_KEY_ID}
    secret_access_key: ${DOCS_SECRET_ACCESS_KEY}
  media:
    preset: aws
    region: us-east-1
    bucket: example-media
    access_key_id: ${MEDIA_ACCESS_KEY_ID}
    secret_access_key: ${MEDIA_SECRET_ACCESS_KEY}
    checksums: when_required
    max_connections: 64

api_keys:
  app:
    hash: <the hash that `rumbufs apikey new` prints>
    scopes: [objects:read, objects:write, objects:delete]
    prefixes: ["tenant1/"]
    stores: [docs]
```

- `stores` on an API key is `*` or a list of store names. It is required once more than one store exists; with one store, absent means that store. A store the key may not use answers the same `404 not_found` as a store that does not exist, and writes no audit line.
- Start with `rumbufs serve --config /etc/rumbufs/rumbufs.yaml`.

### Environment variables and child processes

RumbuFS refuses to start when it sees a `RUMBUFS_*` variable it does not know, including one meant for another tool. Do not export unrelated `RUMBUFS_*` variables into RumbuFS's environment. This includes a RumbuFS started as a child process by a script or a test harness, because it inherits its parent's environment: filter the environment first. Name your own variables without the `RUMBUFS_` prefix and refer to them with `${VAR}`, as the example does. Variables without the prefix are ignored.

## Presets and `rumbufs probe`

Every store names a preset: `aws`, `b2`, `custom`, `garage`, `gcs`, `r2` or `seaweedfs` (`RUMBUFS_STORES__<NAME>__PRESET`). A store without one refuses startup. A preset sets six capability flags, which say what the store can do:

| Flag | garage | seaweedfs | aws | r2 | b2, gcs, custom |
| --- | --- | --- | --- | --- | --- |
| `list_continuation` | true | true | true | true | false |
| `server_side_copy` | true | true | true | true | false |
| `copy_replace_metadata` | true | true | true | true | false |
| `conditional_copy` | true | true | true | true | false |
| `conditional_put` | false | true | true | true | false |
| `presign` | true | true | true | true | false |

b2 and gcs were never run, so they claim nothing. Override one flag with `RUMBUFS_STORES__<NAME>__CAPABILITIES__<FLAG>` (`capabilities.<flag>` in YAML). An operation that needs a false flag answers `501 capability_not_supported`. Two flags are exceptions:

- `conditional_copy`: with it false, copy, move and metadata PATCH compare the object's ETag before and after the copy, retry once, then answer `409 copy_conflict`. The last writer wins.
- `conditional_put`: with it false, a content PUT is not conditional, and the last writer wins. It is not a 501. See [Conditional writes](#conditional-writes). A presigned PUT is a 501, because its URL would take more than one upload ([below](#presigned-urls)).

Copy and move need `copy_replace_metadata` as well as `server_side_copy`, because they stamp the destination's access state. The access PATCH needs both too.

`presign` says that presigned URLs work and that the store refuses a presigned upload whose signed headers were changed. Set it to true for a store of your own only after `rumbufs probe` agrees: on a store that ignores the signature, a client could make its own upload public.

### Presigned URLs

A presigned URL starts with the store's `endpoint`, and the host name is part of the signature. When RumbuFS reaches the store under an internal name, such as `https://garage:3900`, set the address that browsers use as well:

```yaml
stores:
  docs:
    endpoint: https://garage.example.internal:3900   # what RumbuFS calls
    presign_endpoint: https://files.example.com      # what presigned URLs start with
```

- As an environment variable it is `RUMBUFS_STORES__<NAME>__PRESIGN_ENDPOINT`. It has the form of `endpoint`: `https://host[:port]`, without a path. Plain HTTP needs dev mode. `path_style` applies to both.
- It must lead to the same store. A proxy in between must pass on the `Host` header and the path unchanged, or the store refuses the signature.
- RumbuFS calls it only in `rumbufs probe`, whose `presign` check acts as a client. Run the probe where that address can be reached.
- Clients send their files to it, so point it only at a host you control.

Intake uploads and signed download URLs go through RumbuFS and need none of this.

**Garage and presigned uploads.** Garage ignores `If-None-Match`, so one presigned PUT URL would take a second upload and replace whatever is at the key by then. RumbuFS therefore answers `501 capability_not_supported` to `presign/put` on a store without `conditional_put`. Use a [multipart upload](uploads-and-downloads.md#presigned-uploads) there; it works for small files too, with one part. If you accept the risk, set `allow_reusable_upload_urls: true` for the store (`RUMBUFS_STORES__<NAME>__ALLOW_REUSABLE_UPLOAD_URLS`).

A direct upload must be finished within the life of its token: every part and the `complete` call. Without a class, a private upload counts as `pii` and has at most 15 minutes. For a large file on a slow line, set `classification` to `none` or `internal`, where that is true of the file, and ask for a longer `ttl_seconds` (at most 24 hours).

`rumbufs probe [--config <path>] <store>` checks the flags against the real store. It writes only under `.rumbufs/probe/` and removes what it wrote. Run it with credentials that can write, and run it before you trust a preset or an override.

- Stdout has one row per flag: `flag preset probed`. A flag that probes false also prints a reason word on stderr. Probe never prints a key, an endpoint or a credential.
- Exit 0: every flag matches. Exit 3: at least one differs. Exit 1: no verdict, or the cleanup did not finish. Exit 2: usage error.
- Probe does not edit your config. Fix the preset or the override yourself.

The compat suite runs the same checks and more against real stores. See [the compat suite](compat/README.md) for its cases, reports and matrix.

## Access rules and default classification

A store's rules and `default_classification` decide each object's class, its default visibility and its limits. Rules are YAML only; the environment name `RUMBUFS_STORES__<NAME>__RULES` refuses startup with `rules can only be set in the config file`. Example, with made-up names:

```yaml
stores:
  media:
    preset: aws
    region: us-east-1
    bucket: example-media
    access_key_id: ${MEDIA_ACCESS_KEY_ID}
    secret_access_key: ${MEDIA_SECRET_ACCESS_KEY}
    default_classification: auto      # auto | none | internal | pii | sensitive
    rules:
      - match: "public/**"
        visibility: public            # a default, not a ceiling
      - match: "avatars/**"
        classification: pii
        public_cache_ttl: 10m         # 0 to 1h; absent or 0 means no-store
      - match: "kyc/**"
        classification: sensitive
        max_bytes: 10MiB
        allowed_types: [image/*, application/pdf]
```

- **`default_classification`** defaults to `auto`: a private object reads as `pii` and a public one as `none`, and a derived class is never written to the object. `none`, `internal`, `pii` or `sensitive` replaces that for every object that no rule classifies. **The one-line opt-out is `default_classification: none`**, which restores the plain behaviour where only your rules classify. It also removes the PII handling of private files, for example the audit line on each read. Check the result with `rumbufs policy explain`.
- **Rule fields** (`stores.<name>.rules[N]`, numbered from 1 in messages and in `explain`): `match` (required), `visibility`, `classification`, `max_visibility`, `presign_direct`, `signed_url_max_ttl`, `public_cache_ttl`, `max_bytes` (an integer, or a `KiB`, `MiB`, `GiB` or `TiB` suffix, above 0), `allowed_types` (a non-empty list of lowercase `type/subtype` or `type/*`) and `public_redirect`. An unknown field, or a rule that sets nothing beyond `match`, refuses startup.
- **Matching.** `*` matches one segment. A trailing `**` matches one or more segments, so `public/**` matches `public/` and `public/a/b` but not `public`. Any other `**` matches zero or more. Rule order never matters.
- **Combining.** `visibility` comes from the most specific matching rule. `classification` is the highest of all matching rules and never goes down. The other settings are ceilings: the strictest matching rule wins. Two equally specific rules that disagree on `visibility` refuse startup and the message names both. [ADR 0010](decisions/0010-rule-semantics.md) has the rules and worked examples.
- **`allowed_types`** compares the media type without parameters, lowercased. A type is allowed when every matching rule's list allows it. Two overlapping rules whose lists share no type log a startup warning (only pairs are checked).
- **Where the ceilings apply:** `max_visibility` (writes, flips, `complete` and the public route), `public_cache_ttl` (the public route), `presign_direct` (presigned uploads and downloads, and redirects), `public_redirect` (the public route), `signed_url_max_ttl` (every link, token and presigned URL, at least `1s`), and `max_bytes` and `allowed_types` (the proxy PUT, `createObject`, the destination of a copy or move, the `content_type` of a metadata PATCH, and every upload through a token). A stricter `signed_url_max_ttl`, `max_bytes` or `allowed_types` also ends the links and tokens that no longer fit it (`401 token_invalid`, audited as `auth.fail`). `presign_direct: false` stops new presigned URLs, part URLs included; one that was already issued works until it expires, and its upload can still be completed. Every other refusal by a rule writes a `policy.deny` audit line.
- **Who may publish.** Asking for `public` above the rule default needs the `access:write` scope; a rule whose default is `public` lets `objects:write` alone store public objects. The access PATCH always needs `access:write`. A `pii` object can be public only under a key RumbuFS generated, and a `sensitive` object never.

### Bucket write access equals access-admin (U5)

RumbuFS keeps access state in each object's metadata. Anyone who holds write credentials to the bucket outside RumbuFS can stamp `rumbufs-visibility: public` on an object, or change its class, and RumbuFS will serve it. RumbuFS does not notice this by itself; [`rumbufs audit-public`](#finding-public-files-rumbufs-audit-public) shows you what is public now. Treat write access to the bucket as the same privilege as `access:write`, give RumbuFS's credential to nothing else, and keep other writers out of buckets RumbuFS serves. An object whose metadata was damaged fails closed: an unknown visibility reads as `private`, and an unknown class as `sensitive`.

## Conditional writes

A content PUT over a key sends `If-Match` with the ETag of the HEAD RumbuFS just made, or `If-None-Match: *` when the key did not exist. A multipart upload sends the same condition when it completes. If another writer got in between, nothing is stored and the answer is `409 write_conflict`; the caller can retry. This needs `conditional_put`, which is true for aws, r2 and seaweedfs. On garage, b2, gcs and custom the flag is false, there is no condition, and the last writer wins (not a 501). The compat case `CPUT-OBS` and `rumbufs probe` check the flag against the real store; the probe agrees only when the store refuses both conditions.

## The public route

`GET /p/{store}/{key}` has no credential. It serves an object only when it is effectively public: stamped `rumbufs-visibility: public`, and public is still legal for it now (the current `max_visibility` allows it, its class is not `sensitive`, and a `pii` object is under a generated key). Everything else is the same fixed `404`: a missing, private or unstamped object, an unknown store, an invalid or reserved key, and every method other than GET (HEAD included). A backend failure is a fixed `503`, and a client over its rate limit gets a fixed `429` with `Retry-After: 1`.

- **Terminate TLS in front of it,** like the rest of RumbuFS, and pass `/p/` through the proxy with the path unchanged ([Reverse proxies](#reverse-proxies)).
- **Headers on every `200`, `206` and `304`:** `X-Content-Type-Options: nosniff` and `Content-Security-Policy: sandbox`. Inline display is only for `image/png`, `image/jpeg`, `image/webp` and `image/gif`; every other type, and never SVG or HTML, downloads as an attachment. A public `pii` object adds `X-Robots-Tag: noindex, nofollow` and `Referrer-Policy: no-referrer`.
- **`Cache-Control`.** `no-store` unless a rule sets `public_cache_ttl` (at most `1h`; a value under one second is `no-store`). With a TTL, class `none` gets `public, max-age=<s>` and classes `internal` and `pii` get `private, max-age=<s>`, so a shared cache or CDN never stores a classified object. A CDN copy of a public object outlives a flip to private by up to the TTL; keep the TTL short for anything you may take down.
- **Revocation and the negative cache.** A private or missing object is remembered as "not found" for `public.negative_cache.ttl` (5 s by default), keyed by a hash of the key, never by the key. The replica that performed the write, create or flip forgets the entry at once. Another replica can keep answering `404` for up to the TTL after an object becomes public. A flip to private takes effect on the next request, because RumbuFS never remembers a public object. `0s` turns the cache off. `rumbufs_public_negative_cache_hits_total` counts hits.
- **Rate limit.** Per client address: 50 requests per second, burst 100, remembered for at most 10,000 clients (an LRU per replica; IPv6 is keyed by its `/64`). The limiter bounds RumbuFS's memory. It is not a defence against an attacker who controls more than 10,000 `/64` prefixes, because an evicted bucket refills; put a CDN or the proxy's own limits in front of a route that must withstand that.
- **Audit.** A public read that returns a body (`200` or `206`) of an `internal` or `pii` object writes `object.read` with actor `{"type":"public"}`, no actor `id`, and the hashed `client_ip`. Answers of `304`, `412`, `416`, `404`, `429` and `503` are not audited; the HTTP metrics count them under the route pattern `/p/*`, never the path.
- **Conditions and ranges** are evaluated in RumbuFS, never forwarded (after a [redirect](#redirecting-large-downloads) the store judges `Range` and `If-Range`): `If-Match`, `If-None-Match`, `If-Modified-Since` (a date in the future is ignored), `If-Unmodified-Since` and `If-Range`. A multi-range or malformed `Range` is served as a full `200`. `412` and `416` have empty bodies, and `416` carries `Content-Range: bytes */<size>`. A failure part-way through a body closes the connection.

### Redirecting large downloads

Normally every byte of a public file goes from the store to RumbuFS and from there to the visitor. For large files you can send the visitor to the store instead:

```yaml
    rules:
      - match: "downloads/**"
        visibility: public
        public_redirect: true
```

A visitor of `/p/{store}/downloads/app.zip` then gets a `302` with a presigned URL, and downloads from the store. The URL works for 5 minutes. A download that has started goes on after that, but a later request with the same URL is refused, for example to resume. `signed_url_max_ttl` on the prefix and `tokens.ttl_cap.none` can make it shorter.

- **Only files of class `none` are redirected.** A public file of class `internal` or `pii` under the rule goes through RumbuFS as before, with its audit line. A private file is the same `404` as always.
- **Files with metadata of another program are not redirected.** The store would show it to every visitor, for example `x-amz-meta-uploaded-by`. They go through RumbuFS, which never shows it. Files written through RumbuFS have no such metadata. Visitors who are redirected can see the entries of RumbuFS: the file's ID, visibility, class and name.
- **Use it for** installers, archives and other large files that are downloaded in one go. **Do not use it for videos that play in a page:** the browser may ask the same URL for later parts, and that fails once the URL has expired. **Do not use it for small images** either. Each request gets a new URL, so browsers and CDNs cannot keep the file, and two round trips are slower than one. If a CDN stands in front of RumbuFS, `public_cache_ttl` is usually the better way.
- **Visitors must reach the store's address.** If `endpoint` is an internal host name, set [`presign_endpoint`](#presigned-urls). The store needs the capability `presign`; without it RumbuFS refuses to start with this rule.
- **The URL shows** the name of the bucket, the file's key and the ID of the access key. It never shows the secret key.
- **Whoever has the URL can use it** until it expires, also when the file has become private or was replaced in the meantime.
- **The store answers, not RumbuFS.** The media type, the file name, "download, do not show" and `Cache-Control` are signed into the URL, so the visitor cannot change them. `X-Content-Type-Options` and `Content-Security-Policy` are missing from the store's answer. An error page of the store, for an expired URL, is its own XML.
- **The rate limit** counts requests to RumbuFS, not downloads from the store. The store bills you for its traffic.
- **A web page that reads the file with a script** (`fetch`) must be on the same origin as `/p/`, and the bucket needs a [CORS rule](#browsers-on-another-origin) for that origin. Links and `<img>` need nothing.

`rumbufs_public_redirects_total` counts the redirects. `rumbufs policy explain` shows whether a name can be redirected.

### Client address and trusted proxies

The rate limiter and the audit `client_ip` need the visitor's address. By default RumbuFS uses the socket address. Behind a proxy or CDN that is the proxy's address, so **every visitor shares one bucket of 50 requests per second** until you set `server.trusted_proxies`.

- `RUMBUFS_SERVER__TRUSTED_PROXIES` (`server.trusted_proxies`) lists CIDRs, or bare addresses meaning one host: a comma list in the environment, a sequence in YAML. It is unset by default, which means none. **Leave the variable unset for "none"; setting it to an empty value refuses startup.**
- `RUMBUFS_SERVER__CLIENT_IP_HEADER` (`server.client_ip_header`) is `X-Forwarded-For` by default. `Forwarded` (RFC 7239) is refused.
- RumbuFS reads the header only when the socket peer is in `trusted_proxies`. It reads every line of the header, splits on commas, and walks from the right, skipping entries that are themselves trusted. The first untrusted entry (with or without a port) is the client. If no entry qualifies, or one does not parse, it uses the socket address. List every proxy that sits between the visitor and RumbuFS, and no others: a proxy you list that does not append the visitor's address lets a client choose its own. Behind a proxy that does not append the client address, a malformed or empty entry makes RumbuFS use the proxy's own address, which is one shared rate-limit bucket.

## Checking a policy: `rumbufs policy explain`

`rumbufs policy explain [--config <path>] [--generated] [--] <store> <key>` prints the policy RumbuFS would apply to a write of that key that states no visibility, with the rule behind each value. It loads the config the way `probe` does and makes no backend call. Exit 0 on success, 1 when the config is refused, 2 for a usage error, an unknown store, an invalid key or a reserved key. `--generated` asks as if RumbuFS had generated the key. The output is human text and may change between releases. It echoes the key you typed, so do not paste its output where the key must stay secret. For the example above:

```
$ rumbufs policy explain --config rumbufs.yaml media avatars/ada.png
key             avatars/ada.png
rules matched   2  avatars/**           prefix "avatars/"
visibility      private      store default
classification  pii          rule 2; stamped on write
public_cache_ttl 10m         rule 2 (applies only while public)
public          refused      pii needs a generated key
```

## Finding public files: `rumbufs audit-public`

`rumbufs audit-public [--config <path>] [--json] [--] <store> [<prefix>]` lists every file that is marked public in the store, and says whether RumbuFS serves it now. It loads the config the way `probe` does, and it only reads.

```
$ rumbufs audit-public --config rumbufs.yaml media
public   pii        object   generated  -                            avatars/0190f3a2-7c1b-7d2e-9a4f-3b5c6d7e8f90
blocked  pii        rule     chosen     public_pii_needs_opaque_key  avatars/ada.png
public   none       default  chosen     -                            public/logo.png
checked 5210 files: 2 public (1 of class pii), 1 blocked, 0 with a forged key mark; 0 names skipped, 0 files gone since the listing
1 files need a look
```

The columns are the state, the class and where it comes from, how the name was made, the reason, and the name. Compare the public files with what you expect. Two kinds need a look, because normal use of RumbuFS does not lead to them:

| What it says | What it means | What to do |
| --- | --- | --- |
| `blocked` | The file is marked public, but a rule or its class forbids it, so visitors get a `404`. You made a rule stricter, or another program wrote the mark. It would be public again if the rule went away | Set it to `private` with a `PATCH` on `/v1/stores/{store}/access/{key}` |
| `forged` | The mark says that RumbuFS made up the name, but the name is not of that kind. RumbuFS never writes this. With it, a `pii` file under a name that can be guessed is served | Find out who else can write to the bucket, and [change that credential](#bucket-write-access-equals-access-admin-u5). Then make the file private or delete it |

- **Run it on a schedule,** once a day for example, and raise an alarm on every exit code other than 0. Exit 0: complete, nothing needs a look. Exit 3: complete, something does. Exit 1: the run failed or is incomplete. Exit 2: usage error, an unknown store or an invalid prefix.
- **Do not ignore exit 1.** One file that the store refuses to read stops the run, for example a file that another program encrypted with a key of its own (SSE-C). Whoever can write to the bucket can hide the rest of the report that way. The files read before it are listed. Run it again with a prefix to find the file.
- **`--json`** writes one JSON object per line and a summary as the last line. Use it for scripts: its fields do not change ([ADR 0018](decisions/0018-public-report-and-redirect.md) lists them), while the text may. To notice new public files, compare the lines with those of the day before.
- **It costs one request per file,** because a listing does not say what is public. It makes 16 at a time. When the store answers in 50 ms, that is about 320 files a second, so a million files take about 50 minutes. A prefix makes it shorter.
- **It prints the names of files.** Keep its output where only people who may see them can read it.
- **It shows one moment.** A file that is written while it runs may be missing. On a versioned bucket it sees current versions only. It needs the permissions to list and to read.

## Checksums and connections

- `checksums` is per store: `when_required` (the default for every preset) or `when_supported`. It sets request checksum calculation and response validation together. Keep `when_required` unless a provider's weekly run shows `when_supported` works.
- `max_connections` is per store (default 64). It caps the connections RumbuFS opens to that store.

## Listing

- The default listing returns each key once, in the provider's order, not global byte order. Follow `next_cursor` until it is absent, because a page can be short and still have more. `sort=name` gives byte order, and is capped at 10,000 entries per folder.
- **R2 listings may be incomplete or out of order** for keys that differ only by Unicode normalisation, or that are in the `a-`, `a0`, `a` class of names (ADR 0014 section 1). Do not rely on an R2 listing to find every key, for example in a cleanup.
- A listing that hits a guard (a repeated provider token, a truncated page with no token, more than 10 provider calls, or 20 in sorted mode) answers `503 backend_unavailable` and logs a WARN. So does a store that answers with something that is no listing, for example an empty page of a proxy; that logs an ERROR. A listing never ends silently.
- **Files that RumbuFS cannot address are left out.** Another program can write names that RumbuFS does not accept, for example with a control character in them. A listing leaves them out and counts them in `rumbufs_list_omitted_keys_total`; the other files of the folder are listed. RumbuFS asks the store for encoded names (`encoding-type=url`), because XML cannot carry every name. All four stores do this (`LC-CTRLKEY`, `LC-URLENC`).

## TLS

Terminate TLS in front of RumbuFS, with a reverse proxy or a load balancer. RumbuFS serves plain HTTP. The setting `server.allow_plain_http` (`RUMBUFS_SERVER__ALLOW_PLAIN_HTTP`) defaults to `false`; leave it that way unless the plain-HTTP listener is only reachable from the proxy.

## Reverse proxies

RumbuFS puts the object key in the URL path, so the proxy must hand RumbuFS the encoded path exactly as the client sent it. A proxy that decodes, merges slashes or rewrites the path can change which key a request names.

### nginx

Use `proxy_pass` with no URI part, and no `rewrite`:

```nginx
location / {
    proxy_pass http://upstream;
}
```

Why: with a URI part (`proxy_pass http://upstream/;`), nginx replaces the matching part of a normalised request URI. Without one, it passes the request URI as the client sent it.

Verified on 2026-12-12 against https://nginx.org/en/docs/http/ngx_http_proxy_module.html#proxy_pass. The sentences relied on:

> If `proxy_pass` is specified without a URI, the request URI is passed to the server in the same form as sent by a client when the original request is processed, or the full normalized request URI is passed when processing the changed URI

> If the `proxy_pass` directive is specified with a URI, then when a request is passed to the server, the part of a normalized request URI matching the location is replaced by a URI specified in the directive

The page does not use the word "unchanged"; "in the same form as sent by a client" is the wording. The second clause above is why `rewrite` must not be used: after a rewrite changes the URI, nginx passes the normalised URI. Also, use a prefix `location`, not a regular expression one; for regular-expression and named locations nginx documents that `proxy_pass` must have no URI.

### Caddy

The default `reverse_proxy` passes the path through. Do not add `rewrite`, `uri` or `handle_path` directives in front of it:

```
example.com {
    reverse_proxy rumbufs:8080
}
```

### Keep tokens out of access logs

The path of `/v1/d/{token}` and `/v1/u/{token}` holds a secret, and the path of `/p/{store}/{key}` holds an object key. RumbuFS logs neither. nginx, and most load balancers and CDNs, log every path by default. Leave these routes out. In nginx, in the `http` block:

```nginx
map $request_uri $log_request {
    ~^/(v1/[du]|p)/ 0;
    default         1;
}
access_log /var/log/nginx/access.log combined if=$log_request;
```

An error log can hold a path too, so keep both logs where you keep other secrets.

## Memory

- Give the container at least the transfer buffer budget plus 64 MiB. The budget defaults to 64 MiB (`RUMBUFS_TRANSFER__BUFFER_BUDGET_MIB`), so the default floor is 128 MiB.
- The budget cannot be set below 16 MiB: the largest part is 16 MiB, and a part larger than the budget could never be acquired. RumbuFS refuses to start with a smaller value.
- Set `GOMEMLIMIT` to about 80% of the container limit, for example `GOMEMLIMIT=100MiB` for a 128 MiB limit.
- Kernel socket buffers count against the container limit too (cgroup v2 charges them). RumbuFS sets every client and backend connection's send and receive buffer to 256 KiB, so Linux cannot grow them to several MiB each. The cost is throughput on high-latency links: a 256 KiB window moves about 250 MB/s per connection at 1 ms round-trip time, but only about 12 MB/s at 20 ms. Run RumbuFS close to its reverse proxy and its backend.

## Orphaned multipart uploads

A hard kill (SIGKILL or the out-of-memory killer) or a failed abort can leave incomplete multipart uploads in the bucket. So can a direct upload whose client never calls `complete`. They hold storage and are billed until removed.

RumbuFS removes them itself: the sweeper lists the open multipart uploads of every store and aborts those older than 48 hours.

> **Warning: the sweeper aborts every old multipart upload in the bucket, also those of other tools.** The listing does not say who started an upload. If a backup job, a sync tool or another service writes to the same bucket and keeps an upload open for more than 48 hours, that upload is lost. Raise the age or turn the sweeper off for that store **before** you start RumbuFS.

| Setting | Default | Meaning |
| --- | --- | --- |
| `RUMBUFS_STORES__<NAME>__SWEEP_MULTIPART` (`stores.<name>.sweep_multipart`) | `true` | `false` turns the sweeper off for the store |
| `RUMBUFS_SWEEPER__MAX_AGE` (`sweeper.max_age`) | `48h` | The age an upload may reach; at least `25h` |
| `RUMBUFS_SWEEPER__INTERVAL` (`sweeper.interval`) | `1h` | The pause between two sweeps of a store |

- **At startup** RumbuFS logs an INFO line `sweeping old multipart uploads, whoever started them` with the stores and the age. The first sweep starts within 5 minutes.
- **What it leaves alone:** finished objects, uploads younger than the age, uploads the store lists without a date, and uploads whose key RumbuFS does not accept. A single presigned PUT that was never completed is a finished object, `private`, and stays (R178).
- **What you see:** each abort is an `upload.abort` audit line by `system`/`sweeper`. The metric `rumbufs_sweeper_uploads_total` counts by store and result (`aborted`, `failed`, `skipped`). A sweep that fails logs a WARN `multipart sweep did not finish cleanly`. After 5 failed aborts in a row it stops, and the next sweep passes over those uploads and goes on behind them, up to 5 more at a time. When a sweep has reached the end, all of them are tried again (R210).
- **Permissions:** on AWS the credential needs `s3:ListBucketMultipartUploads` on the bucket and `s3:AbortMultipartUpload` on its objects. Without them every sweep logs that WARN.
- **Uploads with a name that RumbuFS does not accept,** for example with a control character in it, started by another tool: the sweeper passes over them and counts them as `skipped`. They do not hold up the others. Keep a lifecycle rule as well if other tools write such names.
- **Replicas** each sweep on their own. An upload that another replica aborted first is not an error.
- With the sweeper off, add a bucket lifecycle rule with `AbortIncompleteMultipartUpload` set to 2 to 7 days. A shorter rule can end a direct upload whose token is still valid.

## API key prefixes

`PREFIXES` entries are byte prefixes. `tenant1` also matches `tenant10/...`. End each prefix with `/`, for example `tenant1/`. An entry without a trailing `/` logs a startup warning that names the entry and the element.

A list request's `prefix` must lie inside one of the key's prefixes (unless the key has `*`). Otherwise it is `403 prefix_not_allowed`. RumbuFS never filters a listing silently.

## Route timeouts

Each route has a deadline. A route that runs past it answers `503 backend_unavailable`, logs a WARN and counts in `rumbufs_route_timeouts_total`. Set them under `server.timeouts` (`RUMBUFS_SERVER__TIMEOUTS__<NAME>`); each must be above 0.

| Name | Default | Applies to |
| --- | --- | --- |
| `LIST` | `30s` | `listObjects` |
| `OBJECT` | `30s` | HEAD, DELETE, metadata PATCH and the access GET; minting a link, token or presigned URL; starting and aborting a presigned multipart upload, and its part URLs |
| `COPY` | `5m` | copy, move, the access PATCH and `complete` of a presigned upload |
| `BATCH_DELETE` | `2m` | batch delete |
| `WRITE_IDLE` | `60s` | GET: the longest one write to the client may wait |

How uploads and downloads use these settings is in [Uploads and downloads](uploads-and-downloads.md).

**R78 closed.** A GET has no total deadline, so a large download is not cut off. A client that stops reading is: each write to it must finish within `WRITE_IDLE`. You no longer need proxy idle or send timeouts to cover slow readers. PUT and the form `createObject` keep the per-part read deadline (`RUMBUFS_TRANSFER__PART_READ_TIMEOUT`, 60 s by default).

## Secrets and replicas

- Every replica shares all three secrets: `RUMBUFS_LOG_HMAC_KEY`, `RUMBUFS_SIGNING_KEYS` and `RUMBUFS_CURSOR_KEY`. Replicas with different values will disagree on log hashes and cursors, and refuse each other's links and tokens.
- Each secret, and a store's `ACCESS_KEY_ID` and `SECRET_ACCESS_KEY`, can come from a file with the `_FILE` form of the variable, which suits Docker and Kubernetes secrets.

## Tokens and signing keys

A signed download link (`/v1/d/{token}`), an intake token and the token of a presigned upload (`/v1/u/{token}`) all work without an API key: whoever holds one can use it until it expires. RumbuFS stores none of them, so a single one cannot be taken back. Their contents are encrypted, so a link shows neither the key nor the class of the file.

**Lifetime.** 15 minutes unless the caller asks for another, and never above the cap for the file's class: 24 hours for `none` and `internal`, 15 minutes for `pii`, 5 minutes for `sensitive`. A private file with no class counts as `pii`. `RUMBUFS_TOKENS__TTL_CAP__<CLASS>` lowers a cap for all stores and `signed_url_max_ttl` lowers it for a prefix. RumbuFS checks the class and the rules again on every use, so raising a file's class or tightening a rule ends the links that no longer fit.

**The keys.** `RUMBUFS_SIGNING_KEYS` is a list of `<id>:<key>`, separated by commas. The key is 32 random bytes in standard base64, and the ID is 1 to 32 characters of `A-Z a-z 0-9 _ -`. The first key signs. All of them are accepted.

```sh
echo "k1:$(openssl rand -base64 32)"
```

**To replace a key** without breaking links in use:

1. Add the new key at the end of the list on every replica, and restart them.
2. Move it to the front on every replica, and restart them. New links use it.
3. After 24 hours, the longest a link can live, remove the old key.

**To end every link at once,** for example after a leak, put a new key in the list, remove the old one and restart every replica. Each link the old key signed answers `401 token_revoked`. This does not end presigned URLs, which the store answers by itself: they stop when they expire, or when the file is deleted.

**Rate limits.** Per client address, 50 requests per second on `/v1/d` and `/v1/u` together. Per upload token, 5 requests per second on top. Behind a proxy, set `RUMBUFS_SERVER__TRUSTED_PROXIES`, or all visitors share one limit ([client address](#client-address-and-trusted-proxies)).

## Browsers on another origin

A page on `https://app.example.com` that talks to RumbuFS or to the bucket on another host needs permission from that host (CORS). There are two separate settings, because there are two hosts.

**RumbuFS's own routes** (`/v1/d` and `/v1/u`): list the origins of your pages. Nothing else in RumbuFS answers cross-origin requests, so keep API keys on your server.

```sh
RUMBUFS_TOKENS__CORS_ORIGINS=https://app.example.com,https://admin.example.com
```

**The bucket**, only when pages use presigned URLs. RumbuFS cannot set this for you. The rule must allow the headers that are signed into the upload and must expose `ETag`, which a multipart upload has to report back:

```json
[
  {
    "AllowedOrigins": ["https://app.example.com"],
    "AllowedMethods": ["PUT", "GET"],
    "AllowedHeaders": [
      "content-type",
      "if-none-match",
      "x-amz-meta-rumbufs-id",
      "x-amz-meta-rumbufs-v",
      "x-amz-meta-rumbufs-visibility",
      "x-amz-meta-rumbufs-classification"
    ],
    "ExposeHeaders": ["ETag"],
    "MaxAgeSeconds": 600
  }
]
```

This is the form that the R2 dashboard and the S3 console take. With the AWS CLI, wrap it as `{"CORSRules": [...]}` and run `aws s3api put-bucket-cors --bucket <bucket> --cors-configuration file://cors.json`, with `--endpoint-url` for another provider. The headers are written out because not every provider documents wildcards there. RumbuFS's tests do not cover the CORS setup of a real bucket, so try one upload from your page.

- **On garage use multipart uploads.** A single presigned PUT is off there ([why](#presigned-urls)).
- **A CORS rule is not access control.** It only tells browsers which pages may read the answers. The signature decides what a request may do.
- **The browser must reach the bucket's address.** If the store's `endpoint` is an internal host name, set [`presign_endpoint`](#presigned-urls), or use intake tokens and signed links: they go through RumbuFS.
- **A page that reads `/p/` with a script** must be on the same origin as `/p/`, because `/p/` sends no CORS headers. If the file is [redirected](#redirecting-large-downloads), the script reads from the bucket, so the bucket needs a rule with that origin and `GET`.
- **A strict `Content-Security-Policy` on your page** needs both hosts in `connect-src`.

## Metrics

`/metrics` is unauthenticated. Restrict it to your monitoring network, and do not expose it through the public proxy. For example, block it at the proxy:

```nginx
location = /metrics { return 404; }
```

## Shutdown sizing

On SIGTERM RumbuFS waits `RUMBUFS_SERVER__DRAIN_DELAY` (default `0s`), then drains requests for up to `RUMBUFS_SERVER__SHUTDOWN_TIMEOUT` (default `20s`). Aborted uploads then get a fixed 5 s to clean up. The worst case is

    DRAIN_DELAY + SHUTDOWN_TIMEOUT + 5 s

so `docker stop -t`, or Kubernetes `terminationGracePeriodSeconds`, must be at least that. With the defaults that is 25 s, and Docker's own default of 10 s is too short. A second signal ends the process at once.

## Backend key-length limits

RumbuFS accepts keys up to 1,024 bytes, which is the AWS S3 and Cloudflare R2 limit (R68). Some backends store less. In Phase 1 compatibility runs:

- Garage refused keys of about 512 bytes or more, answering 503.
- SeaweedFS refuses any path segment over 255 bytes.
- In the alpha.2 compat run (`KEYLIM`, [compat matrix](compat/matrix.md)), AWS and R2 accepted 1,024-byte keys, with a longest single segment of 985 bytes under a 39-byte base. Garage stored up to 463 bytes in one segment under a 16-byte base (479 in all), and SeaweedFS 255 per segment.

Keep keys within your backend's limit. RumbuFS does not know it in advance, and does not assert it: the compat suite's `KEYLIM` case only records each provider's limit (see [the compat suite](compat/README.md)). A generated key (`<prefix><UUIDv7>`) adds 36 bytes to its prefix, and a prefix over 988 bytes is `400 invalid_key`.
