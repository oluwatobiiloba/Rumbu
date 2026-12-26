# SeaweedFS

Tested with SeaweedFS 4.56.

## 1. The bucket and the identity

Give RumbuFS an identity of its own in the file that `-s3.config` names. Replace `files` with your bucket:

```json
{
  "identities": [
    {
      "name": "rumbufs",
      "credentials": [{ "accessKey": "rumbufs", "secretKey": "<a long random secret>" }],
      "actions": ["Read:files", "Write:files", "List:files"]
    }
  ]
}
```

These three actions are all that RumbuFS needs. Checked on 2026-12-25 with `rumbufs probe`, large uploads, copying, publishing, presigned uploads and the clean-up of old uploads. Without `List` or without `Write`, `rumbufs probe` fails.

Create the bucket with an admin identity:

```sh
echo "s3.bucket.create -name files" | weed shell
```

## 2. The configuration

```yaml
stores:
  files:
    preset: seaweedfs
    endpoint: https://seaweedfs.example.internal:8333
    region: us-east-1
    bucket: files
    path_style: true
    access_key_id: ${SEAWEEDFS_KEY_ID}
    secret_access_key: ${SEAWEEDFS_SECRET}
```

Outside dev mode RumbuFS refuses an `http://` endpoint, so serve the S3 port with TLS.

## Good to know

- **Protect the other ports.** The filer and the master of SeaweedFS have interfaces of their own, which do not ask for this identity. Whoever reaches them can change files and access. Keep them on a private network.
- **Names:** at most 255 bytes between two slashes. SeaweedFS reads `//` and `\` as `/` and drops a `/` at the start, so RumbuFS [refuses such names](../deployment.md#names-a-store-reads-as-another).
- **An internal address.** If browsers use presigned URLs and reach SeaweedFS under another name, set [`presign_endpoint`](../deployment.md#presigned-urls).
