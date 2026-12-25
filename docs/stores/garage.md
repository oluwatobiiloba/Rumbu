# Garage

Tested with Garage 2.6.0.

## 1. The bucket and the key

```sh
garage bucket create files
garage key create rumbufs
garage bucket allow --read --write files --key rumbufs
```

`--read --write` is all that RumbuFS needs; do not add `--owner`. Checked on 2026-12-25 with `rumbufs probe`, large uploads, copying, publishing, presigned uploads and the clean-up of old uploads. With only one of the two, `rumbufs probe` fails.

`garage key info rumbufs --show-secret` prints the key ID and the secret.

## 2. The configuration

```yaml
stores:
  files:
    preset: garage
    endpoint: https://garage.example.internal:3900
    region: garage            # s3_region in garage.toml
    bucket: files
    path_style: true
    access_key_id: ${GARAGE_KEY_ID}
    secret_access_key: ${GARAGE_SECRET}
```

Garage serves plain HTTP. Put TLS in front of its S3 port: outside dev mode RumbuFS refuses an `http://` endpoint.

## Good to know

- **The last writer wins.** Garage ignores the conditions that RumbuFS sends with a write. If two clients write the same key at the same moment, one of them loses without an error.
- **Presigned uploads go in parts.** A single presigned upload is `501 capability_not_supported`, because its URL would take a second upload as well. Use the [upload in parts](../uploads-and-downloads.md#in-parts); one part is enough for a small file.
- **Shorter keys.** In our runs Garage stored keys of up to 479 bytes.
- **A key with a control character in it,** written by another tool, breaks the listing of its folder ([details](../deployment.md#listing)).
- **An internal address.** If browsers use presigned URLs and reach Garage under another name, set [`presign_endpoint`](../deployment.md#presigned-urls).
