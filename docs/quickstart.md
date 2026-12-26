# Quickstart

This runs RumbuFS 0.1.0-rc.1 in front of a bucket of yours, then stores, shares, publishes and deletes a file through it. You need Docker, `curl`, and a bucket with its endpoint and an access key. No bucket at hand? The [README](../README.md#first-upload) starts one for you.

Set these first. They describe your bucket:

```sh
export S3_ENDPOINT=https://s3.example.com
export S3_REGION=us-east-1
export S3_BUCKET=my-bucket
export S3_ACCESS_KEY_ID=...
export S3_SECRET_ACCESS_KEY=...
```

## 1. Start RumbuFS

`rumbufs apikey new` prints a key and its stored hash. The key is shown once; RumbuFS only ever holds the hash.

Every store names a preset with `RUMBUFS_STORES__<NAME>__PRESET` (`aws`, `b2`, `custom`, `garage`, `gcs`, `r2` or `seaweedfs`). A store without one refuses startup. This guide uses `garage`. For another provider, change that line; the [store guides](stores/README.md) say what else differs.

<!-- quickstart:start -->
```sh
eval "$(docker run --rm ghcr.io/oluwatobiiloba/rumbufs:0.1.0-rc.1 apikey new)"

docker run -d --name rumbufs -p 127.0.0.1:8080:8080 \
  -e RUMBUFS_DEV=true \
  -e RUMBUFS_STORES__FILES__PRESET=garage \
  -e RUMBUFS_STORES__FILES__ENDPOINT="$S3_ENDPOINT" \
  -e RUMBUFS_STORES__FILES__REGION="$S3_REGION" \
  -e RUMBUFS_STORES__FILES__BUCKET="$S3_BUCKET" \
  -e RUMBUFS_STORES__FILES__PATH_STYLE=true \
  -e RUMBUFS_STORES__FILES__ACCESS_KEY_ID="$S3_ACCESS_KEY_ID" \
  -e RUMBUFS_STORES__FILES__SECRET_ACCESS_KEY="$S3_SECRET_ACCESS_KEY" \
  -e RUMBUFS_API_KEYS__QUICKSTART__HASH="$API_KEY_HASH" \
  -e RUMBUFS_API_KEYS__QUICKSTART__SCOPES=objects:read,objects:write,objects:delete,access:write \
  -e RUMBUFS_API_KEYS__QUICKSTART__PREFIXES='*' \
  ghcr.io/oluwatobiiloba/rumbufs:0.1.0-rc.1
```
<!-- quickstart:use -->

## 2. Store, publish, read and delete a file

Wait until `/ready` answers 200 with no degraded store (it re-checks the bucket every 15 seconds), then PUT a file, GET it back and compare, share it with a link, publish it, fetch it from the public route with no credential, and DELETE it. The last step takes a file from someone who has no API key.

A signed link opens a private file without the API key, for 15 minutes unless you ask for less. An upload token does the reverse: whoever holds it can put files under one prefix and can read nothing.

A new file is private, so the public route answers `404` until you publish it. Publishing is a `PATCH` on the access route and needs the `access:write` scope, which the key above has. The public URL is `/p/{store}/{key}`.

```sh
for _ in $(seq 1 60); do
  curl -fs http://127.0.0.1:8080/ready | grep -q '"degraded":\[\]' && break
  sleep 1
done

printf 'hello from rumbufs\n' > hello.txt
URL=http://127.0.0.1:8080/v1/stores/files/objects/hello.txt

curl -fsS -X PUT --data-binary @hello.txt -H 'Content-Type: text/plain' -H "Authorization: Bearer $API_KEY" "$URL"
curl -fsS -H "Authorization: Bearer $API_KEY" "$URL" -o back.txt
cmp hello.txt back.txt && echo "round trip ok"

# A signed link: no API key, and it stops working after 15 minutes.
LINK=$(curl -fsS -H 'Content-Type: application/json' -d '{"key":"hello.txt"}' -H "Authorization: Bearer $API_KEY" http://127.0.0.1:8080/v1/stores/files/download-urls | sed 's/.*"url":"\([^"]*\)".*/\1/')
curl -fsS "http://127.0.0.1:8080$LINK" -o linked.txt
cmp hello.txt linked.txt && echo "signed link ok"

# Private until published: the public route answers 404.
test "$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:8080/p/files/hello.txt")" = 404
curl -fsS -X PATCH -H 'Content-Type: application/json' -d '{"visibility":"public"}' -H "Authorization: Bearer $API_KEY" "http://127.0.0.1:8080/v1/stores/files/access/hello.txt"
curl -fsS "http://127.0.0.1:8080/p/files/hello.txt" -o public.txt
cmp hello.txt public.txt && echo "public read ok"
curl -fsS -X DELETE -H "Authorization: Bearer $API_KEY" "$URL"

# An upload token: the sender needs no API key and gets a receipt, not the file's key.
TOKEN=$(curl -fsS -H 'Content-Type: application/json' -d '{"prefix":"inbox/"}' -H "Authorization: Bearer $API_KEY" http://127.0.0.1:8080/v1/stores/files/upload-tokens | sed 's/.*"token":"\([^"]*\)".*/\1/')
curl -fsS -F file=@hello.txt "http://127.0.0.1:8080/v1/u/$TOKEN"
curl -fsS -H "Authorization: Bearer $API_KEY" "http://127.0.0.1:8080/v1/stores/files/objects?prefix=inbox/"
```
<!-- quickstart:end -->

The uploaded file stays in your bucket under `inbox/`. Clean up with `docker rm -f rumbufs`.

To use links and tokens from a web page on another host, set `RUMBUFS_TOKENS__CORS_ORIGINS` ([deployment notes](deployment.md#browsers-on-another-origin)).

## What dev mode is

`RUMBUFS_DEV=true` is for local testing only. It invents the three secrets (the log HMAC key, the signing keys and the cursor key) at each start, accepts a plain-HTTP bucket endpoint, and prints a warning. Tokens and log hashes do not survive a restart. Never use it in production.

## How production differs

- Set the three secrets yourself: `RUMBUFS_LOG_HMAC_KEY`, `RUMBUFS_SIGNING_KEYS` and `RUMBUFS_CURSOR_KEY`. Each also accepts a `_FILE` form. Every replica must share the same three.
- Use an HTTPS bucket endpoint. A plain-HTTP endpoint is refused outside dev mode.
- Put TLS in front of RumbuFS. See [deployment notes](deployment.md). The public route `/p/` goes through the same proxy; list the proxy in `RUMBUFS_SERVER__TRUSTED_PROXIES` so its rate limit sees each visitor's address ([deployment notes](deployment.md#client-address-and-trusted-proxies)).
- Do not leave `RUMBUFS_DEV` set.

## Classes and the opt-out

Every object RumbuFS writes is private unless you publish it (or a rule you add makes its prefix public), and a private object is classified as PII by default: it is served as a download and its reads are audited. Once you publish an object with no class of its own, it is treated as class `none` and served normally, as `hello.txt` was above. To turn the PII default off for a store, set one line in its config, `default_classification: none` (in the environment, `RUMBUFS_STORES__FILES__DEFAULT_CLASSIFICATION=none`); then only your own rules classify. Per-prefix rules, ceilings and `rumbufs policy explain` are in the [deployment notes](deployment.md#access-rules-and-default-classification).
