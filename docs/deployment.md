# Deployment notes

For release 0.1.0-alpha.2. Rumbu is a single static binary, usually run as a container. See the [quickstart](quickstart.md) for a first run.

## Scope of alpha.2

- Several stores in one process. Every store names a preset (see [Presets](#presets-and-rumbu-probe)).
- A PUT over an existing key is last-writer-wins. There is no locking, and no version check.
- `Idempotency-Key` has no effect in alpha.2 (R82). Rumbu accepts the header on the POST routes and ignores it, so a retried request runs again. A retried `createObject` makes a second object under a new generated key. A retried batch delete is safe: a key that is already gone counts as deleted. A move retried after its delete failed is safe. A move retried after it completed answers `404 not_found`, because the source is gone.
- Upgrading from alpha.1? See the [upgrade note](upgrade/0.1.0-alpha.2.md).

## Configuration

Rumbu reads its settings from `RUMBU_*` environment variables, from a YAML file, or both. The file comes from `rumbu serve --config <path>` or from `RUMBU_CONFIG`; the flag wins. Environment variables override the file field by field, and an environment list replaces the file's list. A YAML field name is the environment name lowercased, so `RUMBU_STORES__DOCS__BUCKET` is `stores.docs.bucket`.

The file is strict. It is at most 1 MiB, holds one document, and has no anchors, aliases, merge keys or duplicate keys. An unknown key refuses startup, and the error names the YAML path and line. Secrets accept a `_file` form, and `${VAR}` is expanded in values (not in keys).

Example with two stores. The names and values are made up:

```yaml
log_hmac_key_file: /run/secrets/rumbu_log_hmac_key
signing_keys_file: /run/secrets/rumbu_signing_keys
cursor_key_file: /run/secrets/rumbu_cursor_key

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
    hash: <the hash that `rumbu apikey new` prints>
    scopes: [objects:read, objects:write, objects:delete]
    prefixes: ["tenant1/"]
    stores: [docs]
```

- `stores` on an API key is `*` or a list of store names. It is required once more than one store exists; with one store, absent means that store. A store the key may not use answers the same `404 not_found` as a store that does not exist, and writes no audit line.
- Start with `rumbu serve --config /etc/rumbu/rumbu.yaml`.

### Environment variables and child processes

Rumbu refuses to start when it sees a `RUMBU_*` variable it does not know, including one meant for another tool. Do not export unrelated `RUMBU_*` variables into Rumbu's environment. This includes a Rumbu started as a child process by a script or a test harness, because it inherits its parent's environment: filter the environment first. Name your own variables without the `RUMBU_` prefix and refer to them with `${VAR}`, as the example does. Variables without the prefix are ignored.

## Presets and `rumbu probe`

Every store names a preset: `aws`, `b2`, `custom`, `garage`, `gcs`, `r2` or `seaweedfs` (`RUMBU_STORES__<NAME>__PRESET`). A store without one refuses startup. A preset sets four capability flags, which say what the store can do:

| Flag | garage, seaweedfs, aws, r2 | b2, gcs, custom |
| --- | --- | --- |
| `list_continuation` | true | false |
| `server_side_copy` | true | false |
| `copy_replace_metadata` | true | false |
| `conditional_copy` | true | false |

b2 and gcs were never run, so they claim nothing. Override one flag with `RUMBU_STORES__<NAME>__CAPABILITIES__<FLAG>` (`capabilities.<flag>` in YAML). An operation that needs a false flag answers `501 capability_not_supported`. The exception is `conditional_copy`: with it false, copy, move and metadata PATCH compare the object's ETag before and after the copy, retry once, then answer `409 copy_conflict`. The last writer wins.

`rumbu probe [--config <path>] <store>` checks the flags against the real store. It writes only under `.rumbu/probe/` and removes what it wrote. Run it with credentials that can write, and run it before you trust a preset or an override.

- Stdout has one row per flag: `flag preset probed`. A flag that probes false also prints a reason word on stderr. Probe never prints a key, an endpoint or a credential.
- Exit 0: every flag matches. Exit 3: at least one differs. Exit 1: no verdict, or the cleanup did not finish. Exit 2: usage error.
- Probe does not edit your config. Fix the preset or the override yourself.

The compat suite runs the same checks and more against real stores. See [the compat suite](compat/README.md) for its cases, reports and matrix.

## Checksums and connections

- `checksums` is per store: `when_required` (the default for every preset) or `when_supported`. It sets request checksum calculation and response validation together. Keep `when_required` unless a provider's weekly run shows `when_supported` works.
- `max_connections` is per store (default 64). It caps the connections Rumbu opens to that store.

## Listing

- The default listing returns each key once, in the provider's order, not global byte order. Follow `next_cursor` until it is absent, because a page can be short and still have more. `sort=name` gives byte order, and is capped at 10,000 entries per folder.
- **R2 listings may be incomplete or out of order** for keys that differ only by Unicode normalisation, or that are in the `a-`, `a0`, `a` class of names (ADR 0014 section 1). Do not rely on an R2 listing to find every key, for example in a cleanup.
- A listing that hits a guard (a repeated provider token, a truncated page with no token, more than 10 provider calls, or 20 in sorted mode) answers `503 backend_unavailable` and logs a WARN. It never ends silently.
- **Control bytes on Garage, AWS and R2 (known limitation).** On Garage, AWS and R2 (`LC-CTRLKEY`), one key that holds the byte 0x1f or 0x7f, written outside Rumbu, makes the listing XML unparseable, so that folder answers an error through Rumbu. SeaweedFS lists such keys, and Rumbu omits them. The fix needs the owner's decision (ADR 0014 section 5). Until then, keep control bytes out of keys written to a shared Garage, AWS or R2 bucket.

## TLS

Terminate TLS in front of Rumbu, with a reverse proxy or a load balancer. Rumbu serves plain HTTP. The setting `server.allow_plain_http` (`RUMBU_SERVER__ALLOW_PLAIN_HTTP`) defaults to `false`; leave it that way unless the plain-HTTP listener is only reachable from the proxy.

## Reverse proxies

Rumbu puts the object key in the URL path, so the proxy must hand Rumbu the encoded path exactly as the client sent it. A proxy that decodes, merges slashes or rewrites the path can change which key a request names.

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
    reverse_proxy rumbu:8080
}
```

## Memory

- Give the container at least the transfer buffer budget plus 64 MiB. The budget defaults to 64 MiB (`RUMBU_TRANSFER__BUFFER_BUDGET_MIB`), so the default floor is 128 MiB.
- The budget cannot be set below 16 MiB: the largest part is 16 MiB, and a part larger than the budget could never be acquired. Rumbu refuses to start with a smaller value.
- Set `GOMEMLIMIT` to about 80% of the container limit, for example `GOMEMLIMIT=100MiB` for a 128 MiB limit.
- Kernel socket buffers count against the container limit too (cgroup v2 charges them). Rumbu sets every client and backend connection's send and receive buffer to 256 KiB, so Linux cannot grow them to several MiB each. The cost is throughput on high-latency links: a 256 KiB window moves about 250 MB/s per connection at 1 ms round-trip time, but only about 12 MB/s at 20 ms. Run Rumbu close to its reverse proxy and its backend.

## Orphaned multipart uploads

A hard kill (SIGKILL or the out-of-memory killer) or a failed abort can leave incomplete multipart uploads in the bucket. They hold storage and are billed until removed. Add a bucket lifecycle rule with `AbortIncompleteMultipartUpload` set to 1 to 7 days.

## API key prefixes

`PREFIXES` entries are byte prefixes. `tenant1` also matches `tenant10/...`. End each prefix with `/`, for example `tenant1/`. An entry without a trailing `/` logs a startup warning that names the entry and the element.

A list request's `prefix` must lie inside one of the key's prefixes (unless the key has `*`). Otherwise it is `403 prefix_not_allowed`. Rumbu never filters a listing silently.

## Route timeouts

Each route has a deadline. A route that runs past it answers `503 backend_unavailable`, logs a WARN and counts in `rumbu_route_timeouts_total`. Set them under `server.timeouts` (`RUMBU_SERVER__TIMEOUTS__<NAME>`); each must be above 0.

| Name | Default | Applies to |
| --- | --- | --- |
| `LIST` | `30s` | `listObjects` |
| `OBJECT` | `30s` | HEAD, DELETE and metadata PATCH |
| `COPY` | `5m` | copy and move |
| `BATCH_DELETE` | `2m` | batch delete |
| `WRITE_IDLE` | `60s` | GET: the longest one write to the client may wait |

How uploads and downloads use these settings is in [Uploads and downloads](uploads-and-downloads.md).

**R78 closed.** A GET has no total deadline, so a large download is not cut off. A client that stops reading is: each write to it must finish within `WRITE_IDLE`. You no longer need proxy idle or send timeouts to cover slow readers. PUT and the form `createObject` keep the per-part read deadline (`RUMBU_TRANSFER__PART_READ_TIMEOUT`, 60 s by default).

## Secrets and replicas

- Every replica shares all three secrets: `RUMBU_LOG_HMAC_KEY`, `RUMBU_SIGNING_KEYS` and `RUMBU_CURSOR_KEY`. Replicas with different values will disagree on log hashes and cursors.
- Each secret, and a store's `ACCESS_KEY_ID` and `SECRET_ACCESS_KEY`, can come from a file with the `_FILE` form of the variable, which suits Docker and Kubernetes secrets.

## Metrics

`/metrics` is unauthenticated. Restrict it to your monitoring network, and do not expose it through the public proxy. For example, block it at the proxy:

```nginx
location = /metrics { return 404; }
```

## Shutdown sizing

On SIGTERM Rumbu waits `RUMBU_SERVER__DRAIN_DELAY` (default `0s`), then drains requests for up to `RUMBU_SERVER__SHUTDOWN_TIMEOUT` (default `20s`). Aborted uploads then get a fixed 5 s to clean up. The worst case is

    DRAIN_DELAY + SHUTDOWN_TIMEOUT + 5 s

so `docker stop -t`, or Kubernetes `terminationGracePeriodSeconds`, must be at least that. With the defaults that is 25 s, and Docker's own default of 10 s is too short. A second signal ends the process at once.

## Backend key-length limits

Rumbu accepts keys up to 1,024 bytes, which is the AWS S3 and Cloudflare R2 limit (R68). Some backends store less. In Phase 1 compatibility runs:

- Garage refused keys of about 512 bytes or more, answering 503.
- SeaweedFS refuses any path segment over 255 bytes.
- In the alpha.2 compat run (`KEYLIM`, [compat matrix](compat/matrix.md)), AWS and R2 accepted 1,024-byte keys, with a longest single segment of 985 bytes under a 39-byte base. Garage stored up to 463 bytes in one segment under a 16-byte base (479 in all), and SeaweedFS 255 per segment.

Keep keys within your backend's limit. Rumbu does not know it in advance, and does not assert it: the compat suite's `KEYLIM` case only records each provider's limit (see [the compat suite](compat/README.md)). A generated key (`<prefix><UUIDv7>`) adds 36 bytes to its prefix, and a prefix over 988 bytes is `400 invalid_key`.
