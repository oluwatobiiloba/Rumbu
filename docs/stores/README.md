# Stores

RumbuFS keeps your files in a bucket that speaks the S3 protocol. Each store in its configuration is one bucket and names a preset, which says what the provider can do.

| Provider | Preset | Tested | Good to know |
| --- | --- | --- | --- |
| [AWS S3](aws.md) | `aws` | Yes | |
| [Cloudflare R2](r2.md) | `r2` | Yes | A listing can miss a key in rare cases |
| [Garage](garage.md) | `garage` | Yes | The last writer wins. Presigned uploads go in parts |
| [SeaweedFS](seaweedfs.md) | `seaweedfs` | Yes | At most 255 bytes between two slashes |
| Backblaze B2, Google Cloud Storage | `b2`, `gcs` | **No** | Every optional feature is off |
| Anything else | `custom` | No | The same |

"Tested" means that the [compat suite](../compat/README.md) ran against the real thing. The [matrix](../compat/matrix.md) has the results and their dates.

**Not tested means not supported yet.** With `b2`, `gcs` and `custom`, storing, reading and deleting files is all that is switched on. Listing, copying, changing access and presigned URLs answer `501 capability_not_supported`. If you want to try more, run `rumbufs probe <store>`: it checks each feature against your bucket, and you can then switch on what passed ([capabilities](../configuration.md#store-capabilities)).

## The smallest permissions

Give RumbuFS a credential of its own, for one bucket, that can do no more than this:

| RumbuFS needs to | S3 operations |
| --- | --- |
| Check the bucket and list it | `HeadBucket`, `ListObjectsV2` |
| Read, store and delete files | `GetObject`, `HeadObject`, `PutObject`, `DeleteObject` |
| Copy, move, and change access | `CopyObject` |
| Take large files | `CreateMultipartUpload`, `UploadPart`, `CompleteMultipartUpload`, `AbortMultipartUpload`, `ListParts` |
| Clean up after broken uploads | `ListMultipartUploads` |

It never creates or changes a bucket, a policy, a user or an ACL. Each guide shows how to say this to that provider.

## Check a new store

```sh
rumbufs probe --config rumbufs.yaml <store>
```

It writes a few small files under `.rumbufs/probe/`, tests each feature and removes them. Exit code 0 means that the store does what its preset says.

## Rules for the bucket

- **Keep other writers out.** Whoever can write to the bucket can make a file public ([why](../deployment.md#bucket-write-access-equals-access-admin-u5)).
- **Do not make the bucket public** at the provider. Public files are served by RumbuFS.
- **Do not turn on versioning.** RumbuFS has not been tested with it. Old versions keep their old access state, and deleting a file does not remove them.
- **Encryption at rest** is the provider's job. Turn it on there.
