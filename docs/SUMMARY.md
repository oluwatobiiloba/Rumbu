# Summary

[About these docs](README.md)

# Use it

- [Quickstart](quickstart.md)
- [Uploads and downloads](uploads-and-downloads.md)
- [Access model](access-model.md)

# Run it

- [Deployment](deployment.md)
- [Configuration](configuration.md)
- [Stores](stores/README.md)
  - [AWS S3](stores/aws.md)
  - [Cloudflare R2](stores/r2.md)
  - [Garage](stores/garage.md)
  - [SeaweedFS](stores/seaweedfs.md)
  - [Compatibility suite](compat/README.md)
  - [Compatibility matrix](compat/matrix.md)
- [Compliance: what exists today](compliance.md)
- [Verify a release](verify-a-release.md)
- [Upgrading to 0.2.0](upgrade/0.2.0.md)
  - [To 0.1.0](upgrade/0.1.0.md)
  - [To 0.1.0-rc.1](upgrade/0.1.0-rc.1.md)
  - [To 0.1.0-beta.1](upgrade/0.1.0-beta.1.md)
  - [To 0.1.0-alpha.3](upgrade/0.1.0-alpha.3.md)
  - [To 0.1.0-alpha.2](upgrade/0.1.0-alpha.2.md)

# How it works

- [Architecture](architecture/overview.md)
- [PII and visibility](architecture/pii-and-visibility.md)
- [Threat model](security/threat-model.md)
- [Compliance plan](architecture/compliance-and-hipaa.md)

# Decisions

- [0001 Classes and public PII](decisions/0001-classification-defaults-and-public-pii.md)
- [0002 Envelope encryption](decisions/0002-envelope-encryption-and-key-management.md)
- [0003 Write-only intake](decisions/0003-write-only-intake-and-redacted-copies.md)
- [0004 Compliance and audit integrity](decisions/0004-compliance-readiness-and-audit-integrity.md)
- [0005 Language](decisions/0005-implementation-language.md)
- [0006 Name](decisions/0006-project-name.md)
- [0007 URLs](decisions/0007-url-shape.md)
- [0008 Keys](decisions/0008-key-grammar.md)
- [0009 Metadata](decisions/0009-metadata-format.md)
- [0010 Rules](decisions/0010-rule-semantics.md)
- [0011 Overwrite and copy](decisions/0011-overwrite-and-copy.md)
- [0012 Tokens and keys](decisions/0012-tokens-and-key-ring.md)
- [0013 Streaming](decisions/0013-streaming.md)
- [0014 Listing](decisions/0014-listing.md)
- [0015 Configuration, health, capabilities](decisions/0015-config-health-capabilities.md)
- [0016 Audit record](decisions/0016-audit-record.md)
- [0017 State and errors](decisions/0017-state-rule-and-errors.md)
- [0018 Public report and redirects](decisions/0018-public-report-and-redirect.md)
