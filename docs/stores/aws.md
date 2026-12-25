# AWS S3

## 1. The bucket

Create a bucket. Leave "Block all public access" on and versioning off. New buckets are encrypted by default.

## 2. The permissions

Create an IAM user or role for RumbuFS with this policy. Replace `example-files`:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": ["s3:ListBucket", "s3:ListBucketMultipartUploads"],
      "Resource": "arn:aws:s3:::example-files"
    },
    {
      "Effect": "Allow",
      "Action": [
        "s3:GetObject",
        "s3:PutObject",
        "s3:DeleteObject",
        "s3:AbortMultipartUpload",
        "s3:ListMultipartUploadParts"
      ],
      "Resource": "arn:aws:s3:::example-files/*"
    }
  ]
}
```

> This list is made from the calls that RumbuFS makes. It has not been run against AWS as it stands yet. Run `rumbufs probe` after you set it up.

- **Encryption with your own KMS key** also needs `kms:Decrypt` and `kms:GenerateDataKey` on that key.
- **Files with tags,** set by another tool, also need `s3:GetObjectTagging` and `s3:PutObjectTagging`, because changing the access of a file copies it.

## 3. The configuration

```yaml
stores:
  files:
    preset: aws
    region: eu-west-1
    bucket: example-files
    access_key_id: ${AWS_FILES_KEY_ID}
    secret_access_key: ${AWS_FILES_SECRET}
```

- **No `endpoint`:** RumbuFS uses the one of the region.
- **Only fixed credentials work.** RumbuFS does not read instance roles, profiles or `AWS_*` variables by itself, and does not take a session token.
- **A bucket name with dots** needs `path_style: true`, because the certificate of AWS does not cover it.

## Good to know

- Keys can be up to 1,024 bytes.
- **A key with a control character in it,** written by another tool, breaks the listing of its folder ([details](../deployment.md#listing)).
- For uploads and downloads straight from a web page, the bucket needs a [CORS rule](../deployment.md#browsers-on-another-origin).
