# Deployment notes

For release 0.1.0-alpha.1. Rumbu is a single static binary, usually run as a container. See the [quickstart](quickstart.md) for a first run.

## Scope of alpha.1

- One store only. A config with more than one store is refused; multiple stores arrive in alpha.2.
- A PUT over an existing key is last-writer-wins. There is no locking, and no version check.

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

`PREFIXES` entries are byte prefixes. `tenant1` also matches `tenant10/...`. End each prefix with `/`, for example `tenant1/`.

## Slow readers

In alpha.1 GET has no write deadline. A client that stops reading holds its connection until it disconnects. Set idle and send timeouts on the reverse proxy. Per-route timeouts arrive in alpha.2.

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

Rumbu accepts keys up to 1,024 bytes, which is the AWS S3 and Cloudflare R2 limit. Some backends store less. In Phase 1 compatibility runs:

- Garage refused keys of about 512 bytes or more, answering 503.
- SeaweedFS refuses any path segment over 255 bytes.

Keep keys within your backend's limit. Rumbu does not know it in advance.
