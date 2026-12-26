# RumbuFS

RumbuFS is a file service that you run in front of your own S3-compatible bucket. Your apps talk to a small REST API. RumbuFS decides who may read what, hands out links that expire, takes uploads from people without an account, and writes an audit line for each change and for each read of personal data.

It is one static binary or a small container, and it needs no database: everything it must remember about a file is stored with the file.

- **Private by default.** A file has a public URL only after someone with the right scope published it. Pointing RumbuFS at an existing bucket makes nothing public.
- **Classes.** A file is `none`, `internal`, `pii` or `sensitive`, by rule or by upload. A class decides how long links live, what is audited and what can never be public. A private file without a class is treated as `pii`.
- **Links and upload tokens.** Give a browser a download link, or a token that can only add files and read nothing. Your API key stays on your server.
- **Direct transfers.** Large files can go straight to the bucket with presigned URLs, and are checked before they count.
- **Several stores.** AWS S3, Cloudflare R2, Garage and SeaweedFS are [tested](docs/compat/matrix.md).

> **Status: before 1.0.** The API and the settings of v0.1 are frozen, so an upgrade within v0.1 does not break your client. Minor versions may still change them, with a note. Read [what it does not do](#what-it-does-not-do) before you rely on it.

## First upload

You need Docker and `curl`. This starts a throwaway bucket (SeaweedFS) and RumbuFS next to it, on your machine only.

<!-- readme:start -->
```sh
docker network create rumbufs

# 1. A bucket to play with.
docker run -d --name rumbufs-s3 --network rumbufs \
  -e AWS_ACCESS_KEY_ID=demo -e AWS_SECRET_ACCESS_KEY=demo-secret-key \
  chrislusf/seaweedfs:4.58 server -s3
until docker exec rumbufs-s3 sh -c 'echo "s3.bucket.create -name files" | weed shell' 2>&1 | grep -q 'created bucket'; do sleep 1; done

# 2. An API key. RumbuFS gets only the hash.
eval "$(docker run --rm ghcr.io/oluwatobiiloba/rumbufs:0.1.0-rc.1 apikey new)"

# 3. RumbuFS. RUMBUFS_DEV is for trying it out, never for production.
docker run -d --name rumbufs --network rumbufs -p 127.0.0.1:8080:8080 \
  -e RUMBUFS_DEV=true \
  -e RUMBUFS_STORES__FILES__PRESET=seaweedfs \
  -e RUMBUFS_STORES__FILES__ENDPOINT=http://rumbufs-s3:8333 \
  -e RUMBUFS_STORES__FILES__REGION=us-east-1 \
  -e RUMBUFS_STORES__FILES__BUCKET=files \
  -e RUMBUFS_STORES__FILES__PATH_STYLE=true \
  -e RUMBUFS_STORES__FILES__ACCESS_KEY_ID=demo \
  -e RUMBUFS_STORES__FILES__SECRET_ACCESS_KEY=demo-secret-key \
  -e RUMBUFS_API_KEYS__DEMO__HASH="$API_KEY_HASH" \
  -e RUMBUFS_API_KEYS__DEMO__SCOPES=objects:read,objects:write,objects:delete,access:write \
  -e RUMBUFS_API_KEYS__DEMO__PREFIXES='*' \
  ghcr.io/oluwatobiiloba/rumbufs:0.1.0-rc.1
until curl -fs http://127.0.0.1:8080/ready | grep -q '"degraded":\[\]'; do sleep 1; done

# 4. Store a file and read it back.
echo 'hello from rumbufs' > hello.txt
curl -fsS -T hello.txt -H 'Content-Type: text/plain' -H "Authorization: Bearer $API_KEY" \
  http://127.0.0.1:8080/v1/stores/files/objects/hello.txt; echo
curl -fsS -H "Authorization: Bearer $API_KEY" http://127.0.0.1:8080/v1/stores/files/objects/hello.txt

# 5. A link that opens the private file without the key, for 15 minutes.
LINK=$(curl -fsS -H 'Content-Type: application/json' -d '{"key":"hello.txt"}' -H "Authorization: Bearer $API_KEY" \
  http://127.0.0.1:8080/v1/stores/files/download-urls | sed 's/.*"url":"\([^"]*\)".*/\1/')
curl -fsS "http://127.0.0.1:8080$LINK"
```
<!-- readme:end -->

Remove it all with `docker rm -f rumbufs rumbufs-s3 && docker network rm rumbufs`.

The official image is only on GitHub's registry, `ghcr.io/oluwatobiiloba/rumbufs`. There is no official image on Docker Hub.

**Next:** the [quickstart](docs/quickstart.md) does the same with your own bucket and also publishes a file and takes an upload from someone without a key. The [store guides](docs/stores/README.md) say how to set up AWS, R2, Garage and SeaweedFS, with the smallest permissions.

## What it does not do

- **It does not encrypt files.** Turn on encryption at your storage provider.
- **It does not log people in.** It knows API keys, not users. Your app decides which person may have which link.
- **It does not limit requests made with an API key.** Do that in your reverse proxy. The routes that work without a key have limits.
- **It does not search.** You can list and sort a folder. There is no index, so there is no full-text or metadata search.
- **It does not make you compliant.** It gives you controls for private data. See [what exists today](docs/compliance.md).
- **It is not tested on Backblaze B2 or Google Cloud Storage.** Presets exist, with every feature off.

The [known limits](docs/deployment.md#known-limits) list the rest, including the risks we accepted for v0.1.

## Documentation

| | |
| --- | --- |
| [Quickstart](docs/quickstart.md) | Your own bucket: store, share, publish, take an upload |
| [Uploads and downloads](docs/uploads-and-downloads.md) | Every way to move a file, for server and browser |
| [Access model](docs/access-model.md) | Visibility, classes, rules, API keys |
| [Deployment](docs/deployment.md) | TLS, proxies, secrets, memory, known limits |
| [Configuration](docs/configuration.md) | Every setting |
| [API contract](api/openapi.yaml) | OpenAPI 3.1, with [notes](api/README.md) |
| [Verify a release](docs/verify-a-release.md) | Signatures and SBOM |

All documents, with the design decisions and the threat model, are in the [docs index](docs/README.md).

## Help and contributing

Report a security problem [in private](SECURITY.md), never in an issue. For anything else, open an issue. [CONTRIBUTING.md](CONTRIBUTING.md) says how to send a change. RumbuFS is licensed under [Apache-2.0](LICENSE).
