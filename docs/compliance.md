# Compliance: what exists today

**RumbuFS gives you controls. It does not make you compliant, and it is not certified for anything.** Whether you meet HIPAA, GDPR, the Nigerian NDPA or SOC 2 depends on your contracts, your people and the rest of your systems. This page says what v0.1 has and what it lacks, so that you can judge. It is not legal advice.

## In v0.1

| Need | What there is | Where to read more |
| --- | --- | --- |
| Access control | Files are private by default. API keys are limited by scope, prefix and store. A class can only go up | [Access model](access-model.md) |
| Protection of personal data by default | A private file without a class is handled as personal data | [Access model](access-model.md#class) |
| Limited sharing | Links and tokens end by themselves, sooner for higher classes | [Tokens](deployment.md#tokens-and-signing-keys) |
| Record of access | A JSON line for each change, each read of a classified file and each refusal, without personal data in it | [The audit trail](access-model.md#the-audit-trail) |
| Little personal data in logs | File names, keys and addresses are hashed with your own secret. Tests search the logs for planted secrets | [Threat model](security/threat-model.md) |
| Protection on the way to the store | A store on plain HTTP is refused | [Deployment](deployment.md#tls) |
| Origin of the software | Signed builds with a list of components | [Verify a release](verify-a-release.md) |

## Not in v0.1

- **Encryption of files by RumbuFS.** Use the encryption of your storage provider. RumbuFS does not check that it is on.
- **TLS for clients.** RumbuFS serves plain HTTP. You put TLS in front.
- **A tamper-proof audit log.** Audit lines go to standard output. RumbuFS cannot tell if someone changed or deleted them later. Send them to storage that only allows adding.
- **Personal accounts.** RumbuFS knows API keys, not people. Your app must record which person asked for a link.
- **Erasure with proof.** Deleting a file removes it from the bucket. Old versions in a versioned bucket, backups and copies stay, and RumbuFS does not look for them.
- **Rules about countries.** RumbuFS does not know where a store is and does not stop a copy between regions.
- **Retention and legal hold.** Use the features of your store.

Most of these are planned for v0.7. The [mapping to the paragraphs of the law](architecture/compliance-and-hipaa.md) is a plan too: its column "Lands in" says which release will have what.

## Your part

1. Sign the contracts that the law asks for (a BAA or a data processing agreement) with your storage and hosting providers.
2. Turn on encryption at rest at the provider.
3. Put TLS in front of RumbuFS and between it and everything else.
4. Classify the prefixes that hold personal data, and check them with `rumbufs policy explain`.
5. Send the audit lines to storage where they cannot be changed, and keep them as long as you must.
6. Give the credentials of the bucket to RumbuFS only.
7. Decide how you will find and delete everything about one person. Generated keys and the `bound_meta` of an intake token help you to link files to a case.
