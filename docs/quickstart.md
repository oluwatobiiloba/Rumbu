# Quickstart

This runs Rumbu 0.1.0-alpha.2 in front of one S3-compatible bucket, then stores, reads and deletes a file through it. You need Docker, `curl`, and a bucket with its endpoint and an access key.

Set these first. They describe your bucket:

```sh
export S3_ENDPOINT=https://s3.example.com
export S3_REGION=us-east-1
export S3_BUCKET=my-bucket
export S3_ACCESS_KEY_ID=...
export S3_SECRET_ACCESS_KEY=...
```

## 1. Start Rumbu

`rumbu apikey new` prints a key and its stored hash. The key is shown once; Rumbu only ever holds the hash.

Every store names a preset with `RUMBU_STORES__<NAME>__PRESET` (`aws`, `b2`, `custom`, `garage`, `gcs`, `r2` or `seaweedfs`). A store without one refuses startup. This guide uses `garage`.

<!-- quickstart:start -->
```sh
eval "$(docker run --rm ghcr.io/oluwatobiiloba/rumbu:0.1.0-alpha.2 apikey new)"

docker run -d --name rumbu -p 127.0.0.1:8080:8080 \
  -e RUMBU_DEV=true \
  -e RUMBU_STORES__FILES__PRESET=garage \
  -e RUMBU_STORES__FILES__ENDPOINT="$S3_ENDPOINT" \
  -e RUMBU_STORES__FILES__REGION="$S3_REGION" \
  -e RUMBU_STORES__FILES__BUCKET="$S3_BUCKET" \
  -e RUMBU_STORES__FILES__PATH_STYLE=true \
  -e RUMBU_STORES__FILES__ACCESS_KEY_ID="$S3_ACCESS_KEY_ID" \
  -e RUMBU_STORES__FILES__SECRET_ACCESS_KEY="$S3_SECRET_ACCESS_KEY" \
  -e RUMBU_API_KEYS__QUICKSTART__HASH="$API_KEY_HASH" \
  -e RUMBU_API_KEYS__QUICKSTART__SCOPES=objects:read,objects:write,objects:delete \
  -e RUMBU_API_KEYS__QUICKSTART__PREFIXES='*' \
  ghcr.io/oluwatobiiloba/rumbu:0.1.0-alpha.2
```
<!-- quickstart:use -->

## 2. Store, read and delete a file

Wait until `/ready` answers 200 with no degraded store (it re-checks the bucket every 15 seconds), then PUT a file, GET it back and compare, and DELETE it.

```sh
for _ in $(seq 1 60); do
  curl -fs http://127.0.0.1:8080/ready | grep -q '"degraded":\[\]' && break
  sleep 1
done

printf 'hello from rumbu\n' > hello.txt
URL=http://127.0.0.1:8080/v1/stores/files/objects/hello.txt

curl -fsS -X PUT --data-binary @hello.txt -H 'Content-Type: text/plain' -H "Authorization: Bearer $API_KEY" "$URL"
curl -fsS -H "Authorization: Bearer $API_KEY" "$URL" -o back.txt
cmp hello.txt back.txt && echo "round trip ok"
curl -fsS -X DELETE -H "Authorization: Bearer $API_KEY" "$URL"
```
<!-- quickstart:end -->

Clean up with `docker rm -f rumbu`.

## What dev mode is

`RUMBU_DEV=true` is for local testing only. It invents the three secrets (the log HMAC key, the signing keys and the cursor key) at each start, accepts a plain-HTTP bucket endpoint, and prints a warning. Tokens and log hashes do not survive a restart. Never use it in production.

## How production differs

- Set the three secrets yourself: `RUMBU_LOG_HMAC_KEY`, `RUMBU_SIGNING_KEYS` and `RUMBU_CURSOR_KEY`. Each also accepts a `_FILE` form. Every replica must share the same three.
- Use an HTTPS bucket endpoint. A plain-HTTP endpoint is refused outside dev mode.
- Put TLS in front of Rumbu. See [deployment notes](deployment.md).
- Do not leave `RUMBU_DEV` set.

## Later

Every object this alpha writes is private and classified as PII by default. A one-line opt-out, `default_classification: none`, arrives with the rules in alpha.3.
