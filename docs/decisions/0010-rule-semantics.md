# ADR 0010: Rule semantics

- **Status:** Accepted, 2026-12-09.
- **Amended 2026-12-09 (fix round 1):** section 6 split into the access-change API and the content PUT (R26); example 2 names its generated-key route (ADR 0007).
- **Amended 2026-12-13 (R161, R163, R164, R165; C2, C4, C5, C6):** a trailing `**` matches one or more segments (section 1); `classification_source` (section 5); rule config in YAML only, with `allowed_types` matching (section 2); which ceilings alpha.3 enforces (section 4).
- **Amended 2026-12-13 (R158; Task 13):** section 7, `rumbufs policy explain`, is settled.
- **Amended 2026-12-26 (R239):** the ceiling `public_redirect` (sections 2 and 4), from v0.2.
- **Related:** [ADR 0001](0001-classification-defaults-and-public-pii.md) (classes) · [ADR 0009](0009-metadata-format.md) (metadata) · [PII and visibility](../architecture/pii-and-visibility.md) (example config) · [Architecture overview, section 8](../architecture/overview.md#8-safety-design) (fail-closed parsing) · [Delivery plan](../delivery-plan.md)

## Context

A store's `rules` list gives prefix patterns settings. Rules overlap, and the source spec's `public/**: visibility: public` is a starting value, not a limit. Without a written order, two operators would read the same file two ways, and in this product a wrong reading serves a private file. This record fixes how patterns match, how overlapping rules combine, and which scope may change access.

## Decision

### 1. Matching

- A pattern is split on `/` into segments. Each segment is a literal, `*` or `**`. A wildcard must be a whole segment, so `img*` and `a**` are refused at startup (design call: keeps specificity unambiguous).
- `*` matches exactly one segment, including an empty one, because keys may contain `//`.
- `**` matches zero or more segments. A trailing `p/**` matches every key that begins with `p/`, including `p/` itself, but not `p` (design call). `a/**/c` matches `a/c`, `a/x/c` and `a/x/y/c`.
- A pattern with no wildcard matches exactly that key.
- **Amended 2026-12-13 (R163, C4):** a trailing `**` matches one or more segments, and any other `**` matches zero or more. That is how "`p/**` matches `p/` but not `p`" holds: `p/` is the segments `p` and an empty one.
- Literals are compared byte for byte. Keys are already Unicode NFC (ADRs 0006 to 0008, key grammar), so a pattern literal that is not NFC is refused at startup (design call).
- Refused at startup: an empty pattern, a leading `/`, a `.` or `..` segment, and `**` next to `**` (design call).
- **Rule order never matters.** The result is the same for any ordering of the list.
- Pattern matching and the overlap check below are fuzzed (overview, section 8).

### 2. Three kinds of setting

Every setting in a rule falls into exactly one kind, and each kind combines overlapping rules its own way.

| Kind | Settings | Overlap result |
| --- | --- | --- |
| Default | `visibility` | The most specific rule that sets it (section 3) |
| Class | `classification` | The highest class (section 5) |
| Ceiling | `max_visibility`, `presign_direct`, `signed_url_max_ttl`, `public_cache_ttl`, `max_bytes`, `allowed_types`, `public_redirect` | Every matching rule applies; the strictest wins (section 4) |

A rule that does not set a field says nothing about it. It never counts as zero, `false` or empty for that field.

**Amended 2026-12-13 (R164, C5).** Rules are set only in YAML (`stores.<name>.rules`); the environment name `RUMBUFS_STORES__<NAME>__RULES` refuses startup, saying so. A rule that sets nothing beyond `match`, and an unknown field, refuse startup. `allowed_types` entries are lowercase `type/subtype` or `type/*`, and a request's type is compared as the media type without parameters, lowercased. A type is allowed when every matching rule's list allows it, `type/*` matching any subtype. A pair of overlapping rules whose lists share no type logs a startup warning; only pairs are checked. Rule numbers, in messages and in `explain`, and the numbers in YAML paths such as `stores.media.rules[1]`, count from 1.

### 3. Defaults: most specific wins

- **Specificity** is the length in bytes of the literal prefix before the first wildcard segment. `public/**` has prefix `public/` (7). `a/*/c` has prefix `a/` (2). `a/b/**` has prefix `a/b/` (4).
- **Only the prefix counts.** The part of the pattern after the first wildcard is ignored. So for key `a/b/c`, `a/b/**` (4) beats `a/*/c` (2), even though `a/*/c` fixes the last segment. That is the explicit answer for this pair (design call).
- **An exact pattern** (no wildcard) beats a wildcard pattern whose prefix has the same length. Otherwise `a/b/` would tie with `a/b/**` on key `a/b/` (design call).
- **A tie that conflicts refuses startup.** Two rules that set `visibility` to different values, have equal specificity, and can both match one key are rejected when the config loads. Equal length plus a common matching key means the prefixes are identical, so there is no further tie-break. The check intersects the two patterns segment by segment; it never samples keys. Patterns with equal specificity that cannot match a common key, such as `a/*/x` and `a/*/y`, are fine. Two identical patterns with the same value are fine.
- **The default is not a request.** Visibility from a rule applies when the caller states none. If the resulting `public` would be illegal, because the effective class is `sensitive` or because it is `pii` under a key the caller chose (ADR 0001 section 4), the default is clamped to `private`, not refused. `explain` shows the clamp. A caller who asks for `public` outright gets the `409` of ADR 0001.
- **A default is operator-authorised.** An object that becomes public through a rule default needs no `access:write` from the writer (section 6).
- **The store-level `default_classification`** (ADR 0001) is not a rule and is not part of this ordering.
- A default that exceeds a matching ceiling is clamped to the ceiling (section 4).

### 4. Ceilings: every matching rule applies, strictest wins

| Setting | Strictest means | Notes |
| --- | --- | --- |
| `max_visibility` | `private` over `public` | A visibility above the ceiling is refused for a caller's request (`409 visibility_above_ceiling`), clamped for a default |
| `presign_direct` | `false` over `true` | One `false` turns it off |
| `signed_url_max_ttl` | The shortest | Never above the class's own cap |
| `public_cache_ttl` | The shortest | At most 1h or the config is refused. No rule sets it: `no-store` (ADR 0001) |
| `max_bytes` | The smallest | |
| `allowed_types` | The intersection of the lists | An empty intersection allows nothing and is logged at startup |
| `public_redirect` | `false` over `true` | Off when no rule sets it. It allows a redirect, and class and `presign_direct` can still forbid it ([ADR 0018](0018-public-report-and-redirect.md), v0.2) |

- Class handling (ADR 0001 section 3) is a floor. A ceiling can only make it stricter. For example, a `presign_direct: true` rule cannot restore a presign that class `sensitive` removes.
- Ceilings are evaluated at request time against the current config, so a ceiling change applies to existing objects without rewriting them.
- **Amended 2026-12-13 (R165, C6).** alpha.3 enforces `max_visibility` on writes, flips and the public route; `public_cache_ttl` on the public route; and `max_bytes` and `allowed_types` on the proxy PUT, `createObject`, the destination of a copy or move, and the metadata PATCH `content_type`. `presign_direct` and `signed_url_max_ttl` are parsed, validated and shown by `rumbufs policy explain`, and take effect in beta.1. A refusal by a rule writes `policy.deny` with the code returned.

### 5. Classification: the highest, never lowered

- The order is `none` < `internal` < `pii` < `sensitive`.
- When an object is written, the stamped class is the highest of the classes of all matching rules, the caller's requested class, and the object's existing explicit class. Specificity plays no part. A broad rule's class cannot be lowered by a narrower rule; to carve out an exception, change the broad rule (design call, follows from "never lowered" in ADR 0001).
- **A rule's class is stamped as explicit,** including `none`. A `classification: none` rule is how an operator opts a prefix out of the derived `pii`. It cannot lower a class that is already explicit.
- **At decision time** the effective class is the highest of the stamped class and the classes of the rules that match now. If neither exists, it is derived from visibility (ADR 0001). A rule added later therefore protects existing objects at once; stamping follows at the next write or flip. Removing a rule never lowers a stamped class (design call).
- **Amended 2026-12-13 (R161, C2).** The access GET and `include=access` report `classification_source`: `object` when the stamped class is at least every matching rule's class, `rule` when a matching rule's class is higher or there is no stamp, and `default` when neither a stamp nor a rule class exists.

### 6. Access changes need `access:write`

- **Scopes.** `access:write` is separate from `objects:write`. A key with only `objects:write` can store and replace content but cannot widen access.
- **Two kinds of change (R26, design call).**
  - **The access-change API** (flip the visibility, or change the class, of an existing object) always needs `access:write`, in either direction.
  - **A content PUT** needs `objects:write`. With it the PUT can take the rule default (including a rule default of `public`), narrow (ask `private` where the default is `public`), or raise the class (a class can only go up, design call). Asking `public` where the rules' default is not `public` (widening above the rule default) needs `access:write`.
  - **A PUT over an existing object** resets visibility as [ADR 0011](0011-overwrite-and-copy.md) section 1 says. That is a content write, not an access change.
- **Transport of a request's visibility and class (R34, owner).** On a content PUT and on the generated-key `POST` they travel as the request headers `Rumbufs-Visibility` and `Rumbufs-Classification`, not in the URL, so they stay out of access logs. A form upload uses form fields of the same names (before the file part).
- For a direct upload, the stamped access names are always `private`. The check runs when the token is minted because the requested visibility is the token's signed `vis` claim, which is applied at `complete` ([ADR 0012](0012-tokens-and-key-ring.md)).
- This is the trade-off ADR 0001 accepted: someone with `access:write` can publish an unclassified private object.

### 7. `rumbufs policy explain` (settled, R158)

`rumbufs policy explain [--config <path>] [--generated] [--] <store> <key>` prints the effective policy for a key as if it were written now with no visibility stated, with the rule behind each value. It reads the configuration only and makes no backend call. The output is human text: there is no `--json`, and the text may change between releases. The rules above are the contract; the output is not. The examples below are the golden files of the test suite.

## Worked examples

In every example `default_classification` is `auto` and the caller holds `objects:write` only, writing without a visibility. Rules are numbered by their position in the file, from 1.

### Example 1: the delivery plan's `public/**`

The delivery plan describes `public/**: visibility: public` as a default, not a ceiling.

```yaml
rules:
  - match: "public/**"        # rule 1
    visibility: public
```

`public/logo.png`: rule 1 matches (prefix `public/`, 7). It is the only rule setting `visibility`, so visibility is `public` (section 3). Nothing sets a class and none is stamped, so the effective class is derived from the now-public visibility: `none` (ADR 0001). The writer needs no `access:write`, because the default came from the operator (section 6).

```
$ rumbufs policy explain media public/logo.png
key             public/logo.png
rules matched   1  public/**            prefix "public/"
visibility      public       default, rule 1
classification  none         derived (public, auto); not stamped
public_cache_ttl no-store    no rule sets it
```

`reports/q3.pdf`: nothing matches, so visibility is the store default `private` and the class is derived `pii`.

```
$ rumbufs policy explain media reports/q3.pdf
key             reports/q3.pdf
rules matched   (none)
visibility      private      store default
classification  pii          derived (private, auto); not stamped
```

Because `public/**` is a default, any writer can still store `public/secret.pdf` as `private` (narrowing needs only `objects:write`), and `public/` never becomes a public route by itself: the public route serves only objects stamped `public` (ADR 0001 section 4).

### Example 2: the config in `pii-and-visibility.md`

```yaml
rules:
  - match: "public/**"                  # rule 1
    visibility: public
  - match: "avatars/**"                 # rule 2
    classification: pii
    public_cache_ttl: 10m
  - match: "kyc/**"                     # rule 3
    classification: sensitive
    signed_url_max_ttl: 5m
```

`avatars/u1.png` (caller-chosen key): rule 2 matches. No rule sets `visibility`, so it is `private`. The class is the highest of the matching rules: `pii`, stamped. `public_cache_ttl` would apply only if it were public. A later flip to public needs `access:write` and then returns `409 public_pii_needs_opaque_key`, because the key is not generated (ADR 0001 section 4).

```
$ rumbufs policy explain media avatars/u1.png
key             avatars/u1.png
rules matched   2  avatars/**           prefix "avatars/"
visibility      private      store default
classification  pii          rule 2; stamped on write
public_cache_ttl 10m         rule 2 (applies only while public)
public          refused      pii needs a generated key
```

With a generated key (`POST /v1/stores/media/objects?prefix=avatars/`, ADR 0007, so `avatars/<UUIDv7>` stamped `rumbufs-key: generated`), the same rules allow a flip to public by an `access:write` key, served with `public_cache_ttl` 10m and the hardened headers of ADR 0001.

`kyc/passport.jpg`: rule 3 matches. Class `sensitive`, stamped. `signed_url_max_ttl` 5m. Class `sensitive` has no direct presign either way and can never be public (ADR 0001 sections 3 and 4).

```
$ rumbufs policy explain media kyc/passport.jpg
key             kyc/passport.jpg
rules matched   3  kyc/**               prefix "kyc/"
visibility      private      store default
classification  sensitive    rule 3; stamped on write
signed_url_max_ttl 5m        rule 3
presign_direct  none         class sensitive
public          never        class sensitive
```

`public/banner.png` behaves as in Example 1. `notes/todo.txt` matches nothing and is private, derived `pii`.

### Example 3: overlaps

```yaml
rules:
  - match: "public/**"                  # rule 1
    visibility: public
  - match: "public/drafts/**"           # rule 2
    visibility: private
    max_visibility: private
  - match: "public/ids/**"              # rule 3
    classification: pii
  - match: "kyc/**"                     # rule 4
    classification: sensitive
    signed_url_max_ttl: 5m
    max_bytes: 20MiB
  - match: "kyc/*/scans/**"             # rule 5
    classification: pii
    signed_url_max_ttl: 15m
    max_bytes: 5MiB
  - match: "a/*/c"                      # rule 6
    visibility: public
  - match: "a/b/**"                     # rule 7
    visibility: private
```

The loader checks every pair of rules that set `visibility` to different values: rules 1 and 2 (7 against 14 bytes), 1 and 7, 2 and 6, 6 and 7 (`a/` is 2, `a/b/` is 4), and so on. No pair has equal specificity and a common key, so the config loads.

**`public/drafts/x.txt`** matches rules 1 and 2. Visibility: rule 1 (7) against rule 2 (14); rule 2 wins, so `private`. `max_visibility` is `private` from rule 2, so a later flip to public is refused with `409` even by an `access:write` key. No rule sets a class, so it is derived `pii` (private).

```
$ rumbufs policy explain docs public/drafts/x.txt
key             public/drafts/x.txt
rules matched   1  public/**            prefix "public/"
                2  public/drafts/**     prefix "public/drafts/"
visibility      private      rule 2 (14) over rule 1 (7)
max_visibility  private      rule 2
classification  pii          derived (private, auto); not stamped
public          refused      max_visibility private (rule 2)
```

**`public/ids/a.png`** matches rules 1 and 3. Rule 1 is the only visibility setter, so the default is `public`. Rule 3 stamps `pii`, and the key is caller-chosen, so `public` is illegal and the default is clamped to `private` (section 3). A caller asking for `public` explicitly would get `409 public_pii_needs_opaque_key`.

```
$ rumbufs policy explain docs public/ids/a.png
key             public/ids/a.png
rules matched   1  public/**            prefix "public/"
                3  public/ids/**        prefix "public/ids/"
visibility      private      rule 1 default "public", clamped: pii needs a generated key
classification  pii          rule 3; stamped on write
public          refused      pii needs a generated key
```

**`kyc/u1/scans/a.png`** matches rules 4 and 5, both with prefix `kyc/`. They set no `visibility`, so there is no tie to resolve and the default is `private`. The class is the highest of `sensitive` and `pii`: `sensitive`, so rule 5 cannot lower it. Ceilings take the strictest: 5m (rule 4) over 15m, and 5MiB (rule 5) over 20MiB.

```
$ rumbufs policy explain docs kyc/u1/scans/a.png
key             kyc/u1/scans/a.png
rules matched   4  kyc/**               prefix "kyc/"
                5  kyc/*/scans/**       prefix "kyc/"
visibility      private      store default
classification  sensitive    highest of rule 4 (sensitive), rule 5 (pii); stamped on write
signed_url_max_ttl 5m        strictest of rule 4 (5m), rule 5 (15m)
max_bytes       5MiB         strictest of rule 4 (20MiB), rule 5 (5MiB)
presign_direct  none         class sensitive
public          never        class sensitive
```

**`a/b/c`** matches rules 6 and 7. Rule 6 has prefix `a/` (2), rule 7 has `a/b/` (4), so rule 7 wins and the key is `private`. Rule 6's fixed last segment does not help it.

```
$ rumbufs policy explain docs a/b/c
key             a/b/c
rules matched   6  a/*/c                prefix "a/"
                7  a/b/**               prefix "a/b/"
visibility      private      rule 7 (4) over rule 6 (2)
classification  pii          derived (private, auto); not stamped
```

`a/x/c` matches only rule 6, so it is `public` and derived `none`. `a/b/z` matches only rule 7 and is `private`.

### A config that refuses startup

```yaml
rules:
  - match: "a/*/c"                      # rule 1
    visibility: public
  - match: "a/**"                       # rule 2
    visibility: private
```

Both prefixes are `a/` (2), both can match `a/x/c`, and the values differ. The loader refuses to start and names both rules and an example key: `rules 1 and 2 set visibility differently, are equally specific (prefix "a/") and both match "a/x/c"`. The fix is to make one more specific, for example `a/b/**`. A second refusal case: `public_cache_ttl: 2h`, which is above 1 hour.

## Consequences

- **Positive:** one reading of a config; the file order never matters; the ambiguous pair `a/*/c` against `a/b/**` has a stated answer; a narrower rule can tighten a ceiling but can never lower a class.
- **Negative:**
  - The prefix-only specificity rule is blunt: a longer tail after a wildcard does not count, and the operator may need to add a rule to get the intended result.
  - Class by "highest wins" means an exception inside a classified prefix needs the broad rule changed.
  - Whole-segment wildcards forbid patterns such as `img*`.
  - The overlap check needs a pattern-intersection routine, which is more code than a simple sort. It is small and fuzzed.
- **Untested:** the `explain` text is not a stable interface. The goldens run as tests, so a change to it shows in review.

## Alternatives considered

- **Config order decides (first or last match wins):** rejected. A reordered file would change access, and a diff reviewer cannot see that.
- **Specificity by pattern length or count of literal segments:** rejected. It ranks `a/*/c` above `a/b/**` for a key under `a/b/`, and it lets an operator lengthen a pattern to win. The literal prefix is easy to read and to compute.
- **Class chosen by the most specific rule:** rejected. A narrow rule could lower a broad rule's class, which ADR 0001 forbids.
- **Refuse any two overlapping rules:** rejected. Overlap is how prefixes are carved out; only an equal, conflicting overlap is ambiguous.
- **Defaults that fail with `409` when illegal:** rejected. A write the operator did not ask to be public would fail for a reason the caller cannot see; clamping to private is the safe direction.

## Verification

1. Table tests for matching (`*`, `**` at the start, middle and end, empty segments, `p/**` against `p` and `p/`) and a fuzz target for the matcher and the intersection check.
2. A load-time test that the conflict example above is refused with both rules named, and that `a/*/x` with `a/*/y` loads.
3. Property test: shuffling the rule list never changes any key's policy.
4. Worked examples 1 to 3 run as golden tests of the resolver, and their `explain` output runs as golden tests (`TestExplainGolden`, rewritten with `-update`).
5. A `kyc/` class can never be lowered by overwrite, copy, move or a narrower rule (shared with ADR 0001's gate).
6. A key with `objects:write` only cannot flip visibility or class, and cannot PUT with `public` above the rule default; one with `access:write` can. The same key can PUT narrower or take the default.
