# Access model

RumbuFS answers two questions about every file: **who can reach it** (visibility) and **how it must be handled** (class). This page explains both, and what an API key may do. How it was decided is in [ADR 0001](decisions/0001-classification-defaults-and-public-pii.md) and [ADR 0010](decisions/0010-rule-semantics.md).

## Visibility

| Visibility | Who can read it |
| --- | --- |
| `private` (the default) | An API key with `objects:read` for its prefix, or whoever holds a link made with such a key |
| `public` | Anyone, at `/p/{store}/{key}` |

A file becomes public in one of three ways: the upload asks for it, a rule makes it the default for a prefix, or someone changes it later with a `PATCH` on `/v1/stores/{store}/access/{key}`. Asking for it needs the scope `access:write`; where a rule makes files public, `objects:write` is enough.

RumbuFS writes the visibility on the file itself. A file without that mark is private, so an existing bucket stays closed, whatever its folders are called. For a visitor, a private file and a missing one look the same: the same `404`.

Under a rule with `public_redirect: true`, a visitor of a public file of class `none` is [sent to the store](deployment.md#redirecting-large-downloads) for it. This saves bandwidth for large files. To see everything that is public in a store, run [`rumbufs audit-public`](deployment.md#finding-public-files-rumbufs-audit-public).

## Class

| Class | Meant for | Links live at most | Reads audited | Can be public |
| --- | --- | --- | --- | --- |
| `none` | Things anyone may see | 24 hours | No | Yes |
| `internal` | Things for your own people | 24 hours | Yes | Yes |
| `pii` | Personal data | 15 minutes | Yes | Only under a key that RumbuFS generated |
| `sensitive` | The worst to lose: identity papers, health data | 5 minutes | Yes | Never |

- **Without a class,** a private file counts as `pii` and a public one as `none`. This is the setting `default_classification: auto`. To have only your own rules classify, set it to `none`.
- **A class only goes up.** Overwriting, copying or moving a file never lowers the class it was given. A request that tries is `409 class_cannot_be_lowered`.
- **The class is checked on every use.** If you raise the class of a file, a link that would now live too long stops working. Presigned URLs are the exception, because the store answers them by itself: they are given out for class `none` only, and so are redirects.
- **Files are sent as a download,** not shown inside the browser. The exceptions are PNG, JPEG, WebP and GIF pictures that are class `none`, or public. HTML and SVG are never shown. A shared cache may never keep a classified file.

## Rules

Rules set defaults and limits for a prefix, in the [YAML file](configuration.md#rules):

```yaml
rules:
  - match: "public/**"
    visibility: public          # new files here are public unless the upload says otherwise
  - match: "kyc/**"
    classification: sensitive   # always, whatever the upload says
    max_visibility: private     # nobody can publish here
    max_bytes: 10MiB
    allowed_types: [image/*, application/pdf]
```

`visibility` is a default, and the most specific rule wins. Everything else is a limit, and the strictest rule wins. The order of rules never matters. `rumbufs policy explain <store> <key>` prints what applies to a key and which rule said so. The [deployment notes](deployment.md#access-rules-and-default-classification) have the details.

## API keys

An API key is for a server, never for a browser or a phone. It has a list of scopes, prefixes and stores. RumbuFS keeps only its hash.

| Scope | Allows |
| --- | --- |
| `objects:read` | Read, list, see the access state, make download links |
| `objects:write` | Upload, copy or move to a place, change headers, make upload tokens |
| `objects:delete` | Delete, and move away from a place |
| `access:write` | Publish, unpublish and classify |

Give each app its own key, with the prefix it needs and nothing more. A key that asks for something outside its prefixes gets `403`. A store it may not use looks like a store that does not exist.

## People without a key

Your server asks RumbuFS for one of these and passes it on. Each is for one purpose and ends by itself. Links and tokens are encrypted, so they show neither the name of the file nor its class. A presigned URL is the address of the file in the store, so it shows the bucket and the key.

- **Signed link:** reads one file.
- **Intake token:** adds files under one prefix, always private, under names that RumbuFS makes up. It cannot read, list or overwrite anything, and the receipt does not say where the file went.
- **Presigned upload or download:** moves one file directly to or from the store.

[Uploads and downloads](uploads-and-downloads.md#without-an-api-key-links-tokens-and-presigned-urls) says when to use which.

## The audit trail

Each change, each read of a classified file, each refusal by a rule and each failed sign-in writes one JSON line to standard output. A line names the API key, link or token that acted, the ID of the file and a hash of its key. It holds no file name, no key, no token, and no address in the clear unless you turn on `audit.raw_ip`. Keep these lines where the app that is being watched cannot change them. The format is in [ADR 0016](decisions/0016-audit-record.md).

## What this does not protect against

- **Whoever can write to the bucket can change all of this.** Visibility and class are stored on the file. Give the bucket's credentials to RumbuFS only, and let `rumbufs audit-public` look for public files that you do not expect.
- **Whoever holds a link can use it.** RumbuFS cannot tell who opens it, and cannot take a single link back.
- **RumbuFS does not look into files.** It checks that the first bytes agree with the declared type. It finds no viruses and no personal data.
