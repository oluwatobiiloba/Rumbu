# Phase 0: Bootstrap, Decisions and Spikes Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Take the empty Rumbu folder to the Phase 0 exit gate. That means:
- a public-ready repository with green CI;
- every Phase 0 decision recorded;
- spikes S1–S6 run on the CI backends and the real providers;
- a linted OpenAPI 3.1 contract for the whole v0.1 surface;
- threat model v1.

**Architecture:**
- One Go module at the repo root, holding only a `version` stub so CI has something to build. Product code starts in Phase 1.
- Spikes live in a separate Go module, `spikes/`, so their dependencies never reach the product module or image.
- Decisions are short records in `docs/decisions/`. Spike results land in `docs/spikes/`, and each one feeds a decision.

**Tech Stack:**
- Go 1.27 (toolchain go1.27.4);
- AWS SDK for Go v2 (`service/s3` v1.117.1);
- chi v5.5.0 (S4 only);
- golangci-lint v2.15.0;
- govulncheck (`golang.org/x/vuln` v1.10.0);
- libopenapi-validator v0.16.5;
- Redocly CLI, openapi-typescript and openapi-fetch (Node 24);
- Garage and SeaweedFS in containers (OrbStack locally, GitHub Actions services in CI);
- distroless static, non-root.

**Spec:**
- `docs/delivery-plan.md` (section "Phase 0");
- `docs/architecture/overview.md`;
- `docs/decisions/0001`–`0005`;
- `docs/architecture/pii-and-visibility.md`.

Executors read all of them.

## Global Constraints

**Toolchain and module**
- Module path `github.com/<owner-login>/rumbu`, where `<owner-login>` is the output of `gh api user -q .login` after Task 0.
- `go 1.27` and `toolchain go1.27.4` in `go.mod`. `CGO_ENABLED=0` for every build.
- Binary `rumbu`; env prefix `RUMBU_`; product code under `internal/` (delivery plan row 6).

**Licence and commits**
- Licence Apache-2.0. Every commit is `git commit -s` (DCO sign-off with the owner's git identity, authorised by the owner on 2026-12-07) and uses Conventional Commits.
- The owner reviews each task's diff at the task's review gate.

**CI and images**
- Every GitHub Action is pinned to a full commit SHA with the tag in a trailing comment.
- Workflow default `permissions: contents: read`. No `pull_request_target`.
- Every container image (CI services, Dockerfile bases, compose files) is pinned by `@sha256:` digest.

**Secrets**
- No secrets in the repo. Real-provider credentials live only in `spikes/.env.spikes`, which is git-ignored.
- Spike output never prints access keys, secret keys or presigned URL signatures.

**Spike code**
- It is throwaway. It gets no unit tests, and its findings are recorded as compat-test case lists in `docs/spikes/`.

**Decision records**
- File format: `NNNN-kebab-title.md`, with Status, Date, Context, Decision, Consequences and Alternatives sections.
- They start as **Proposed** and become **Accepted** only at the owner review in Task 18.
- Anything the record calls "my call" is listed in Task 18 for the owner's veto.

## Review Focus

1. **A presigned PUT with an added `x-amz-acl: public-read` or `x-amz-grant-read` header.** Expected: the provider rejects it, so an object can never become public at the provider level. Pinned in Task 6 (S1 tamper cases T6 and T7).
2. **Keys with `//`, a trailing `/`, a literal `%`, `+`, `?`, `#`, NFD Unicode, or 1,024 bytes, sent through a reverse proxy with default settings.** Expected: the key arrives byte-identical or gets a 400, never a silent rewrite. Pinned in Task 9 (S4 corpus, with nginx and Caddy).
3. **Credentials leaking into git or spike output.** Expected: `.env*` is ignored, and CI fails on a committed secret. Pinned in Task 4 (gitleaks job and the `.gitignore` check) and Task 5 (the spike harness redacts).
4. **An unknown-length body sent to a plain-HTTP backend (Garage or SeaweedFS in CI).** Expected: a bounded-memory upload or a clear, documented refusal, never the SDK's "unseekable stream is not supported without TLS and trailing checksum" error surfacing as a 500. Pinned in Task 10 (S5 cases M1–M4 on Garage and SeaweedFS).
5. **CI backend images drifting under a moving tag.** Expected: CI fails if any `image:` or `FROM` line lacks a digest. Pinned in Task 4 (`scripts/check-pinned.sh`).

---

## File structure

```
rumbu/
├── go.mod, go.sum                 # product module (Task 1)
├── cmd/rumbu/main.go, main_test.go  # version stub (Task 1)
├── LICENSE NOTICE CONTRIBUTING.md CODE_OF_CONDUCT.md SECURITY.md GOVERNANCE.md
├── .github/CODEOWNERS, .github/dependabot.yml, .github/workflows/ci.yml
├── .gitignore .golangci.yml .gitleaks.toml Makefile Dockerfile .dockerignore
├── scripts/check-pinned.sh
├── test/backends/compose.yaml     # Garage + SeaweedFS (Task 3)
├── test/backends/garage/garage.toml, setup.sh
├── test/backends/seaweedfs/s3.json
├── test/compat/smoke_test.go      # build tag `compat` (Task 3)
├── api/openapi.yaml, .redocly.yaml, api/spec_test.go  (Task 17)
├── spikes/                        # separate module, throwaway (Tasks 5–11)
│   ├── go.mod, harness/, s1presign/, s2conditional/, s3copyself/, s4keys/, s5memory/, s6listing/
│   └── .env.spikes.example
└── docs/
    ├── spikes/S1-presign-signed-headers.md … S6-list-cursors.md
    ├── decisions/0006 … 0016 (new records)
    └── security/threat-model.md
```

---

## Part A: Bootstrap

### Task 0 (owner, manual): accounts, name, tooling

Nothing here is automated. Each item is the owner's to do. The executor waits until the owner says Task 0 is done.

- [ ] **Step 1: Confirm the name.** Check availability for:
  - a GitHub repo `rumbu` under your account;
  - `ghcr.io/<login>/rumbu`;
  - Docker Hub `rumbu`;
  - a domain (for example `rumbu.dev`);
  - npm `rumbu` and the `@rumbu` scope;
  - PyPI `rumbu`;
  - same-named software (search GitHub and the web);
  - trademarks (USPTO TESS, EUIPO).

  Write the result in one line in `docs/decisions/0006-project-name.md` (Task 12 adds the record). If the name fails, stop: the env prefix and metadata names depend on it.
- [ ] **Step 2: Sign in to GitHub.** Run `! gh auth login` (web flow, HTTPS, `repo` and `workflow` scopes). Check with `gh api user -q .login`.
- [ ] **Step 3: Create a project contact address** for the Code of Conduct and security reports, for example `conduct@<domain>` or a new mailbox. Don't use your personal address unless you want it public. Tell the executor the address.
- [ ] **Step 4: Install OrbStack.** Run `brew install orbstack`, open it once, then check with `docker run --rm hello-world`.
- [ ] **Step 5: Create the B2 and GCS accounts.**
  - Backblaze B2: an application key.
  - GCS: a project with billing, an HMAC key for a service account with Storage Object Admin on one bucket.
- [ ] **Step 6: Create one spike bucket per provider** (AWS `us-east-1`, R2, B2, GCS). Name each `rumbu-spike-<random6>`. Give each a lifecycle rule that deletes objects after 1 day.
  - Turn on versioning on the AWS bucket (S3 needs it).
  - Leave Block Public Access on.
  - Use least-privilege keys scoped to that bucket only.
- [ ] **Step 7: Store the credentials** in `spikes/.env.spikes`, using the format in `spikes/.env.spikes.example` (Task 5). Never paste them into chat.

### Task 1: Repository and version stub

**Files:**
- Create: `go.mod`, `cmd/rumbu/main.go`, `cmd/rumbu/main_test.go`, `.gitignore`, `LICENSE`, `NOTICE`, `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, `SECURITY.md`, `GOVERNANCE.md`, `.github/CODEOWNERS`

**Interfaces:**
- Produces:
  - `func run(args []string, stdout, stderr io.Writer) int` in `cmd/rumbu/main.go`;
  - the package var `version = "dev"`, overridden by `-ldflags "-X main.version=…"`.

- [ ] **Step 1: Initialise the repo.** Run `git init -b main` in `/Users/oluwatobilobaaremu/Rumbu`, then `go mod init github.com/<login>/rumbu`. Set `go 1.27` and `toolchain go1.27.4` in `go.mod`.
- [ ] **Step 2: Write the failing tests** in `cmd/rumbu/main_test.go`:

```go
func TestRunVersion(t *testing.T) {
    var out, errOut bytes.Buffer
    if code := run([]string{"version"}, &out, &errOut); code != 0 {
        t.Fatalf("exit %d", code)
    }
    if got, want := out.String(), "rumbu dev\n"; got != want {
        t.Fatalf("got %q want %q", got, want)
    }
}

func TestRunUnknownCommand(t *testing.T) {
    var out, errOut bytes.Buffer
    if code := run([]string{"bogus"}, &out, &errOut); code != 2 {
        t.Fatalf("exit %d, want 2", code)
    }
    if !strings.Contains(errOut.String(), "usage: rumbu") {
        t.Fatalf("stderr %q lacks usage", errOut.String())
    }
}

func TestRunNoArgs(t *testing.T) { /* same as unknown: exit 2, usage on stderr */ }
```

- [ ] **Step 3:** Run `go test ./...`. Expected: FAIL, `undefined: run`.
- [ ] **Step 4: Implement `run` and `main`.** `main` calls `os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))`. The usage text is `usage: rumbu <command>\n\ncommands:\n  version   print the version\n`.
- [ ] **Step 5:** Run `go test -race ./...`. Expected: PASS.
- [ ] **Step 6: Write the governance files.**
  - `LICENSE`: the Apache-2.0 text, verbatim from `https://www.apache.org/licenses/LICENSE-2.0.txt`.
  - `NOTICE`: `Rumbu\nCopyright 2026 The Rumbu Authors\n`.
  - `CONTRIBUTING.md`:
    - DCO 1.1, with a link to `https://developercertificate.org/` and the rule that every commit has `Signed-off-by` (use `git commit -s`);
    - Conventional Commits 1.0 types `feat fix docs test build ci refactor perf chore`;
    - "run `make check` before a PR";
    - no CLA.
  - `CODE_OF_CONDUCT.md`: Contributor Covenant 2.1, verbatim, with the Task 0 contact address.
  - `SECURITY.md`:
    - report through GitHub private vulnerability reporting (Security tab, "Report a vulnerability");
    - never in public issues;
    - acknowledgement within 3 working days;
    - supported versions: latest minor only before v1.0.
  - `GOVERNANCE.md`: a single maintainer (owner login); decisions recorded in `docs/decisions/`; how to become a maintainer (sustained contribution, invited by the maintainer).
  - `.github/CODEOWNERS`: `* @<login>`.
- [ ] **Step 7: Write `.gitignore`.** It must contain `/rumbu`, `/dist/`, `*.test`, `*.out`, `.env*` and `!.env*.example`, `spikes/.env.spikes`, `node_modules/` and `.DS_Store`.
- [ ] **Step 8: Commit.** Run `git add -A && git commit -s -m "build: initialise repository, governance files and version stub"`. This commit also takes the existing `docs/` tree, which is planning history.

### Task 2: Lint, vulnerability scan and Makefile

**Files:**
- Create: `.golangci.yml`, `Makefile`
- Modify: `go.mod` (tool directives)

**Interfaces:**
- Produces Make targets `lint`, `test`, `vuln`, `build`, `image`, `check` (= `lint test vuln`). Task 4 calls these.

- [ ] **Step 1: Add pinned tools.** Run:
  - `go get -tool github.com/golangci/golangci-lint/v2/cmd/golangci-lint@v2.15.0`;
  - `go get -tool golang.org/x/vuln/cmd/govulncheck@v1.10.0`.
- [ ] **Step 2: Write `.golangci.yml`** (version `"2"`).
  - Enable: `errcheck govet staticcheck unused ineffassign gosec exhaustive forbidigo depguard bodyclose errorlint misspell revive`.
  - `exhaustive`: `default-signifies-exhaustive: false`.
  - `forbidigo` patterns:
    - `^io\.ReadAll$` with msg "stream bodies; use http.MaxBytesReader for small JSON (overview §7)";
    - `^ioutil\.`.
  - `depguard`: rule `main` denies `unsafe` ("no unsafe, overview §8") and `github.com/pkg/errors`.
  - `run.build-tags: [compat]`.
- [ ] **Step 3: Write the Makefile.**
  - `lint: go tool golangci-lint run ./...`
  - `test: go test -race -count=1 ./...`
  - `vuln: go tool govulncheck ./...`
  - `build: CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.version=$(VERSION)" -o rumbu ./cmd/rumbu`, with `VERSION ?= $(shell git describe --tags --always --dirty)`.
  - `image: docker buildx build --platform linux/amd64,linux/arm64 -t rumbu:dev .`
  - `check: lint test vuln`
- [ ] **Step 4: Prove the lint rule works.** Add a throwaway file that calls `io.ReadAll` and run `make lint`. Expected: a forbidigo finding. Delete the file.
- [ ] **Step 5:** Run `make check`. Expected: exit 0.
- [ ] **Step 6:** Commit: `build: add pinned lint and vulnerability tooling`.

### Task 3: Container image and test backends

**Files:**
- Create: `Dockerfile`, `.dockerignore`, `test/backends/compose.yaml`, `test/backends/garage/garage.toml`, `test/backends/garage/setup.sh`, `test/backends/seaweedfs/s3.json`, `test/compat/smoke_test.go`

**Interfaces:**
- Produces two local endpoints, used by Tasks 4, 6–11 and Phase 1:
  - Garage S3 at `http://127.0.0.1:3900`, region `garage`, bucket `rumbu-ci`, with the access key and secret printed by `setup.sh` to `test/backends/.env.backends` (git-ignored);
  - SeaweedFS S3 at `http://127.0.0.1:8333`, region `us-east-1`, bucket `rumbu-ci`, with static credentials `rumbu-ci` / `rumbu-ci-secret-not-real` from `s3.json`.
- Produces the env vars `RUMBU_COMPAT_TARGETS=garage,seaweedfs` and `RUMBU_COMPAT_<TARGET>_{ENDPOINT,REGION,BUCKET,ACCESS_KEY,SECRET_KEY}`.

- [ ] **Step 1: Write the Dockerfile.**
  - Build stage: `golang:1.27.4-bookworm@sha256:<digest>` with `--platform=$BUILDPLATFORM`, cross-compiling with `GOOS=$TARGETOS GOARCH=$TARGETARCH CGO_ENABLED=0`.
  - Final stage: `gcr.io/distroless/static-debian12:nonroot@sha256:<digest>`. Use debian13 instead if a `static-debian13` nonroot tag exists at execution time.
  - `USER nonroot:nonroot`; `ENTRYPOINT ["/rumbu"]`.
  - Find each digest with `docker buildx imagetools inspect <image:tag>`.
- [ ] **Step 2:** Run `make image`, then:
  - `docker run --rm rumbu:dev version`. Expected: `rumbu <git describe>`.
  - `docker image ls rumbu:dev`. Record the size in the commit message. The Phase 1 gate is 30 MB or less (compressed, per architecture: overview §4).
- [ ] **Step 3: Write `compose.yaml`.**
  - Garage: the latest stable `dxflrs/garage` v2 tag, pinned by digest.
  - SeaweedFS: the latest stable `chrislusf/seaweedfs` tag, pinned by digest, running `server -s3 -s3.config=/etc/seaweedfs/s3.json`.
  - Ports 3900 and 8333.
  - `garage.toml`: single node, `replication_factor = 1`, `s3_api.s3_region = "garage"`.
  - `setup.sh` (idempotent): `garage layout assign` the node with 1G capacity, `layout apply --version 1`, `key create rumbu-ci`, `bucket create rumbu-ci`, `bucket allow --read --write --owner`. It then writes the key to `test/backends/.env.backends`.
- [ ] **Step 4: Write the failing smoke test** in `test/compat/smoke_test.go` (build tag `compat`). It loops over `RUMBU_COMPAT_TARGETS`, and for each target:

```go
// PutObject "smoke/<uuid>" body "hello" with Metadata{"rumbu-visibility":"private"}
// HeadObject: ContentLength == 5, Metadata["rumbu-visibility"] == "private"
// GetObject: body == "hello"
// DeleteObject; HeadObject returns a NotFound error
```

  Client options: `UsePathStyle: true`, `RequestChecksumCalculation: aws.RequestChecksumCalculationWhenRequired`, `ResponseChecksumValidation: aws.ResponseChecksumValidationWhenRequired`.
- [ ] **Step 5:** Run `go test -tags compat ./test/compat/...` with the backends down. Expected: FAIL (connection refused).
- [ ] **Step 6:** Run `docker compose -f test/backends/compose.yaml up -d && test/backends/setup.sh && set -a && . test/backends/.env.backends && set +a && go test -tags compat -count=1 ./test/compat/...`. Expected: PASS for both targets.
- [ ] **Step 7:** Commit: `test: add pinned Garage and SeaweedFS backends and compat smoke test`.

### Task 4: CI workflow

**Files:**
- Create: `.github/workflows/ci.yml`, `.github/dependabot.yml`, `scripts/check-pinned.sh`, `.gitleaks.toml`

**Interfaces:**
- Consumes: the Make targets (Task 2) and the compose setup and env names (Task 3).
- Produces the CI job names `lint`, `test`, `vuln`, `image`, `compat`, `pinned`, `secrets`, plus `spec` (added in Task 17). The Phase 0 exit gate reads these.

- [ ] **Step 1: Write `scripts/check-pinned.sh`.**
  - It fails on any `uses:` line in `.github/workflows/*.yml` that isn't `@<40 hex>`.
  - It fails on any `image:` line in `test/**/compose.yaml`, or any `FROM` in `Dockerfile`, that lacks `@sha256:`.
  - It fails if `.gitignore` lacks the `.env*` or `spikes/.env.spikes` lines.
- [ ] **Step 2: Test the pin check.** Run it against a temp copy with an unpinned `actions/checkout@v4` line. Expected: non-zero exit, naming the file and line. Then run it on the repo. Expected: exit 0.
- [ ] **Step 3: Write `ci.yml`.**
  - `on: [push, pull_request]`; top-level `permissions: contents: read`; `concurrency` cancels superseded runs.
  - Jobs:
    - `lint`, `test`, `vuln`: `actions/setup-go` with `go-version-file: go.mod`;
    - `image`: buildx for both platforms, no push;
    - `compat`: runs `docker compose up` plus `setup.sh` in the job, the same as Task 3 Step 6, so local and CI are identical;
    - `pinned`: runs the script;
    - `secrets`: gitleaks action, or the gitleaks binary at a pinned version.
  - Find each action's SHA with `gh api repos/<owner>/<repo>/git/ref/tags/<tag> -q .object.sha` (dereference annotated tags) and add `# <tag>`.
- [ ] **Step 4: Write `dependabot.yml`.** Weekly updates for `gomod` (root and `/spikes`), `github-actions` and `docker` (root and `/test/backends`).
- [ ] **Step 5: Create the GitHub repo.** Run `gh repo create <login>/rumbu --private --source . --push`.
  - It is private until the owner flips it (my call: no later than the `0.1.0-alpha.1` release).
  - Then turn on private vulnerability reporting: `gh api -X PUT repos/<login>/rumbu/private-vulnerability-reporting`.
- [ ] **Step 6:** Run `gh run watch` on the pushed commit. Expected: every job green.
- [ ] **Step 7: Prove the secrets job works.** On a scratch branch, commit a file holding the AWS docs' example key pair (`AKIAIOSFODNN7EXAMPLE`/`wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY`) and push. Expected: the `secrets` job fails. Delete the branch both remotely and locally.
- [ ] **Step 8:** Commit: `ci: add pinned CI with lint, race tests, vuln scan, image, compat, pin and secret checks`.

---

## Part B: Spikes

Running the spikes is also the first manual real-provider run; the weekly manual run on the compat suite starts once Phase 2 has cases. Spikes are throwaway code. Each one writes `docs/spikes/<id>-<slug>.md` containing:
- the question;
- the setup (provider, SDK version, date);
- a results table with one row per case and one column per target;
- the conclusion: pass, fail, or the design change;
- **a compat-test case list** (case ID, steps, expected) that Phase 2 turns into `test/compat` cases.

Targets are `garage, seaweedfs, aws, r2, b2, gcs`. A provider whose account doesn't exist yet is reported as "not run". Its row must be filled before the Phase 0 exit gate.

### Task 5: Spike harness

**Files:**
- Create: `spikes/go.mod` (module `github.com/<login>/rumbu/spikes`, `go 1.27`), `spikes/harness/targets.go`, `spikes/harness/report.go`, `spikes/.env.spikes.example`

**Interfaces:**
- Produces:
  - `func Targets() ([]Target, error)`, which reads the env names from Task 3 for `garage` and `seaweedfs`, and `SPIKE_<AWS|R2|B2|GCS>_{ENDPOINT,REGION,BUCKET,ACCESS_KEY,SECRET_KEY}` from `spikes/.env.spikes`;
  - `type Target struct{ Name string; Client *s3.Client; Presign *s3.PresignClient; Bucket string; HTTP *http.Client; Versioned bool }`;
  - `func Prefix(spike string) string`, which returns `spike/<spike>/<UTC yyyymmddThhmmss>/`;
  - `type Result struct{ Case, Target, Outcome, Detail string }`;
  - `func WriteTable(w io.Writer, rs []Result)`, which writes a Markdown table with cases as rows and targets as columns;
  - `func Redact(s string) string`, which removes `X-Amz-Signature=…`, `X-Amz-Credential=…` and any configured secret.

- [ ] **Step 1: Write the redaction test.** Spike code gets no tests, except redaction, because a leak there is permanent. `spikes/harness/redact_test.go` asserts that `Redact` of a presigned URL contains no `X-Amz-Signature=` value and no access key, and that a configured secret string becomes `[redacted]`.
- [ ] **Step 2: Implement it.** Run `cd spikes && go test ./harness/...`. Expected: PASS.
- [ ] **Step 3: Write `.env.spikes.example`** with every `SPIKE_*` name and empty values. R2 endpoint: `https://<account>.r2.cloudflarestorage.com`, region `auto`. B2: `https://s3.<region>.backblazeb2.com`. GCS: `https://storage.googleapis.com`, region `auto`.
- [ ] **Step 4:** Commit: `test(spikes): add spike harness with target loading and redaction`.

### Task 6: S1, signed access headers on presigned PUT

**Files:** `spikes/s1presign/main.go`, `docs/spikes/S1-presign-signed-headers.md`

- [ ] **Step 1: Write the spike.** For each target, presign `PutObject` for `Prefix("s1")+"obj"` with:
  - `Metadata{"rumbu-visibility":"private","rumbu-classification":"pii","rumbu-key":"generated"}`;
  - `ContentType "image/png"`;
  - a 15-minute expiry.

  Send each case with a plain `net/http` PUT, then HeadObject. Cases:

| Case | Request | Pass means |
| --- | --- | --- |
| T0 | Exact signed headers | 200; HEAD shows all three metadata values |
| T1 | Omit `x-amz-meta-rumbu-visibility` | Rejected (403) |
| T2 | `x-amz-meta-rumbu-visibility: public` | Rejected |
| T3 | Same header twice, `private` and `public` | Rejected, or HEAD shows exactly `private` |
| T4 | Header name in other casing (`X-Amz-Meta-Rumbu-Visibility: public`) in addition | Rejected |
| T5 | Extra unsigned `x-amz-meta-rumbu-owner: x` | Rejected, or recorded as "provider accepts unsigned extra metadata" |
| T6 | Extra `x-amz-acl: public-read` | Rejected, or object not publicly readable (anonymous GET 403) |
| T7 | Extra `x-amz-grant-read: uri="http://acs.amazonaws.com/groups/global/AllUsers"` | Same as T6 |
| T8 | `Content-Type: text/html` | Rejected |
| T9 | Metadata moved to the query string (`?x-amz-meta-rumbu-visibility=public`) | Rejected, or HEAD shows `private` |
| T10 | Body larger than declared `Content-Length` | Rejected |

- [ ] **Step 2: Run it.** Run `cd spikes && set -a && . ./.env.spikes && . ../test/backends/.env.backends && set +a && go run ./s1presign`. Copy the table into the doc.
- [ ] **Step 3: Write the conclusion.**
  - Per provider: does direct presigned PUT keep visibility unforgeable?
  - Any target failing T1–T4, T6 or T7 gets the plan's fallback, recorded for Task 14: presigned PUT goes to `.rumbu/quarantine/`, and `complete` copies the object to its real key with metadata stamped by the service.
  - T5 behaviour feeds the metadata record (Task 13).
- [ ] **Step 4:** Commit: `docs(spikes): S1 presigned PUT signed-header results`.

### Task 7: S2, conditional and Range responses on the public route

**Files:** `spikes/s2conditional/main.go`, `docs/spikes/S2-conditional-responses.md`

- [ ] **Step 1: Write the spike.** Create `pub` (stamped public, 100 bytes) and `priv` (stamped private, 100 bytes), and leave `missing` absent. For each of the three, call GetObject through the SDK and a raw signed HTTP GET (the SDK signer over `net/http`, to see raw headers), with:
  - no conditions;
  - `If-None-Match: <etag of pub>` and a matching ETag;
  - `If-Match: "wrong"`;
  - `If-Modified-Since: <future>`;
  - `Range: bytes=0-9`;
  - `Range: bytes=500-`;
  - `Range: bytes=0-9` plus `If-Range: "wrong"`.

  Record: status, whether `x-amz-meta-*` is present, `Content-Length`, `ETag`, and the SDK error type.
- [ ] **Step 2:** Run it on all targets and fill the table.
- [ ] **Step 3: Write the conclusion.** Choose one design for the public route and record it for Task 14:
  - **(a)** strip `If-*` before the backend call, and evaluate the conditions in Rumbu from the returned ETag and Last-Modified once visibility is known;
  - **(b)** the plan's fallback: HEAD, then GET, behind a short cache.

  For Range, choose either "send Range and map 416 to the identical 404 when visibility is unknown" or "HEAD first". The rule: a private or missing object must give byte-identical responses on every case.
- [ ] **Step 4:** Commit: `docs(spikes): S2 conditional and range exposure results`.

### Task 8: S3, copy-to-self with replaced metadata

**Files:** `spikes/s3copyself/main.go`, `docs/spikes/S3-copy-to-self.md`

- [ ] **Step 1: Write the spike.** Put `obj` with `Content-Type: image/png`, `Cache-Control: max-age=60`, `Content-Disposition: attachment` and `rumbu-visibility: private`. Then run CopyObject from the object to itself with `MetadataDirective: REPLACE`, in these cases:

| Case | Copy request | Record |
| --- | --- | --- |
| C1 | New metadata only | Content headers kept or dropped |
| C2 | New metadata plus all content headers resent | All kept |
| C3 | C2 plus `CopySourceIfMatch: <current ETag>` | 200; new ETag |
| C4 | C2 plus `CopySourceIfMatch: <stale ETag>` | 412, or ignored (a race risk) |
| C5 | AWS versioned: after C2, list versions | Old version keeps old metadata |
| C6 | Object over 5 GB | Skipped: documented as "needs multipart copy", which ships in v0.4 |

- [ ] **Step 2:** Run it and fill the table.
- [ ] **Step 3: Write the conclusion.** Record, for Task 14:
  - a per-provider capability flag `conditional_copy`;
  - whether visibility flips are safe or write-once on each provider;
  - the exact list of headers to resend.
- [ ] **Step 4:** Commit: `docs(spikes): S3 copy-to-self results`.

### Task 9: S4, keys through router, proxies and a generated client

**Files:** `spikes/s4keys/main.go`, `spikes/s4keys/openapi-mini.yaml`, `spikes/s4keys/ts/` (package.json, client.ts), `spikes/s4keys/proxies/compose.yaml`, `spikes/s4keys/proxies/nginx.conf`, `spikes/s4keys/proxies/Caddyfile`, `docs/spikes/S4-key-round-trip.md`

- [ ] **Step 1: Write the spike server.** A chi v5.5.0 server with routes `/v1/stores/{store}/objects/*` and `/v1/stores/{store}/access/*`. The handler echoes as JSON `r.URL.RawPath`, `r.URL.Path`, `chi.URLParam(r,"*")` and the decoded key. No chi `RedirectSlashes` or `StripSlashes` middleware.
- [ ] **Step 2: Build the key corpus** (`corpus.txt`, one key per line, written as Go-quoted strings):
  - `a`, `a/b`, `a//b`, `a/b/`, `/a`;
  - `a%2Fb` (a literal percent sign), `100%`, `a+b`, `a b`, `a?b`, `a#b`, `a;b`, `a\b`;
  - `café` in NFC and in NFD, `日本/語`, an emoji;
  - `a/./b`, `a/../b`;
  - a 1,024-byte key; a 1,025-byte key (must be 400);
  - a key containing `\x7f` (must be 400).
- [ ] **Step 3: Send each key in three encodings:**
  - (E1) path, slashes literal, other characters percent-encoded;
  - (E2) path, fully `encodeURIComponent`-style, with `/` as `%2F`;
  - (E3) query `?key=<encoded>`.

  Send them direct to the server, through nginx with default config (`proxy_pass` with and without a trailing URI) and through Caddy with default `reverse_proxy`. Both proxies are pinned by digest in `proxies/compose.yaml`.
- [ ] **Step 4: Test a generated TypeScript client.** Write the mini spec with a `{key}` path parameter and a query variant. Generate with `openapi-typescript` and call with `openapi-fetch` (versions pinned in package.json) using the corpus. Record exactly what bytes it sends.
- [ ] **Step 5: Fill the table.** Cases are rows and `direct/nginx/caddy/ts-client × E1/E2/E3` are columns. Each cell is: key byte-identical, a 400, or a **silent rewrite** (a failure).
- [ ] **Step 6: Write the conclusion.** Record for Task 12:
  - Path form wins only if E1 or E2 survives every row on direct and Caddy, and nginx only with a documented config line.
  - Otherwise the key moves to a query parameter (E3), per the plan.
  - Name the encoded-slash policy.
- [ ] **Step 7:** Commit: `docs(spikes): S4 key round-trip results`.

### Task 10: S5, bounded memory for unknown-length bodies

**Files:** `spikes/s5memory/main.go`, `docs/spikes/S5-streaming-memory.md`

- [ ] **Step 1: Write the spike.** A tiny proxy reads a chunked request body of unknown length and uploads it. Cases:
  - **M1:** PutObject with a non-seekable `io.Reader` and `ContentLength` unset.
  - **M2:** PutObject with `ContentLength` set from a header, body streamed.
  - **M3:** Hand-rolled multipart: 8 MiB part buffers from a `golang.org/x/sync/semaphore` budget of 64 MiB, two parts in flight.
  - **M4:** `feature/s3/transfermanager` (latest version) UploadObject with part size 8 MiB and concurrency 2.

  Every case runs with `RequestChecksumCalculation: WhenRequired`, under `GOMEMLIMIT=100MiB` inside a container limited to 128 MiB (`docker run --memory=128m`). The load is one 1 GiB body, then four concurrent 256 MiB bodies.
- [ ] **Step 2: Record per target:** success or error text (look for "unseekable stream is not supported without TLS and trailing checksum" on Garage and SeaweedFS over HTTP), peak RSS (from `/sys/fs/cgroup/memory.peak` in the container), wall time, and part count.
- [ ] **Step 3: Write the conclusion.** Record for Task 14:
  - the chosen upload path (own multipart or transfermanager);
  - the part size;
  - the default budget (overview §7 proposes 128 MiB);
  - how CI gets past the HTTP-only issue: TLS on the CI backends, or unsigned payload with a trailing checksum.
  - If no case stays under 128 MiB, the plan's fallback applies: require `Content-Length` on raw PUT and cap form uploads.
- [ ] **Step 4:** Commit: `docs(spikes): S5 streaming memory results`.

### Task 11: S6, list cursors across nested keys

**Files:** `spikes/s6listing/main.go`, `docs/spikes/S6-list-cursors.md`

- [ ] **Step 1: Write the spike.**
  - Create 25,000 zero-byte keys under `Prefix("s6")`: 50 folders × 50 subfolders × 10 files, with names chosen so byte order differs from naive string order (for example `a`, `a-`, `a/`, `a0`, `A`, `é`). Use 32 workers.
  - Then list with `Delimiter "/"` at three levels, with `MaxKeys` 1000, 7 and 1.
  - Then list with `StartAfter` at a CommonPrefix boundary.
- [ ] **Step 2: Assert against the generated set.** Every key and CommonPrefix appears exactly once, in byte order. Continuation tokens are opaque and stable when replayed. Record per target any duplicate, gap or ordering difference. Cost note: 25,000 PUTs on AWS cost about $0.13; R2, B2 and GCS are similar or free.
- [ ] **Step 3: Delete the keys** with batch delete in groups of 1,000, or leave them to the 1-day lifecycle rule.
- [ ] **Step 4: Write the conclusion** for Task 15: whether the cursor can wrap the provider token portably, or must be store-specific, per the plan's fallback.
- [ ] **Step 5:** Commit: `docs(spikes): S6 list cursor results`.

---

## Part C: Decision records

Each record is short: one to two screens. It argues from the spike results, the delivery plan and ADR 0001–0005, and lists its "my call" items at the end. Verification for every record:
- the decision answers every cell of its row in the plan's "Decisions to record" table;
- links resolve (run the link check in Task 18);
- no "TBD".

ADR 0001 already covers "Classification defaults and public PII", and Task 18 moves it to Accepted.

### Task 12: Name, URL shape and key grammar (0006, 0007, 0008)

**Files:** `docs/decisions/0006-project-name.md`, `0007-url-shape.md`, `0008-key-grammar.md`

- [ ] **Step 1: 0006 project name.** Record Task 0 Step 1 check results and the permanent formats the name fixes: the `RUMBU_` prefix, the `rumbu-*` metadata names and the `rumbu` binary.
- [ ] **Step 2: 0007 URL shape**, from S4.
  - API base `/v1`. Sub-resource before the key: `/v1/stores/{store}/objects/{key}` and `/v1/stores/{store}/access/{key}`, or `?key=` if S4 says so.
  - Public route: `/p/{store}/{key}` (my call).
  - Signed download: `/v1/d/{token}`, so the key never appears in the URL (my call, which follows from Task 14's encrypted tokens).
  - Encoded-slash policy from S4.
  - A bad path gives `400 invalid_key`, never a redirect.
  - Repeated slashes are preserved, never cleaned.
- [ ] **Step 3: 0008 key grammar.**
  - **Valid keys:**
    - valid UTF-8, 1–1,024 bytes;
    - no C0 control characters and no `\x7f`;
    - no `.` or `..` path segment (my call: it protects the v0.6 local-disk driver; existing S3 keys with such segments become unaddressable, so the record says so);
    - otherwise no rewriting: non-NFC, `//` and trailing `/` stay as given.
  - **Folder markers:** a trailing `/` is allowed only for HEAD, DELETE and list.
  - **Reserved prefix `.rumbu/`:** `.rumbu/tus/`, `.rumbu/quarantine/`, `.rumbu/probe/`. Client keys under it return `403 reserved_prefix`.
  - **Generated key:** `<prefix><UUIDv7 in lowercase 8-4-4-4-12 form>`.
  - **Fuzz-target contract for Phase 1:** `key.Parse(s)` either returns an error, or a `Key` whose `Raw()` equals `s` byte for byte.
- [ ] **Step 4:** Commit: `docs(decisions): record name, URL shape and key grammar`.

### Task 13: Metadata format and rule semantics (0009, 0010)

**Files:** `docs/decisions/0009-metadata-format.md`, `0010-rule-semantics.md`

- [ ] **Step 1: 0009 metadata format.**
  - **Logical names:** `rumbu-visibility`, `rumbu-classification`, `rumbu-key`, `rumbu-id` (the `object_id`: UUIDv7, stamped on every Rumbu write; my call), `rumbu-filename` (classes `none` and `internal` only, RFC 8187 percent-encoded) and `rumbu-v` (schema `1`).
  - **Encoding:**
    - S3: `x-amz-meta-<name>`, all lowercase;
    - GCS through the S3 API: the same;
    - Azure: `-` becomes `_`.
  - **Size:** the total stays under 2 KB.
  - **Values:**
    - closed lowercase sets;
    - missing visibility means `private`;
    - a missing class means derived (ADR 0001);
    - an unknown or malformed class means `sensitive`, and unknown visibility means `private` (overview §8).
  - **Pre-existing objects:** an object with no `rumbu-id` is audited by keyed-HMAC key only.
  - **Copy and move:** copy gets a new `rumbu-id`; move keeps it.
  - **S1 input:** where unsigned extra metadata is accepted (S1 case T5), state that Rumbu ignores every non-`rumbu-*` user metadata for access decisions.
- [ ] **Step 2: 0010 rule semantics.**
  - **Matching:** rules match keys with `*` (one segment) and `**` (any depth).
  - **Defaults** (`visibility`; `classification` is stamped as explicit): the most specific match wins, meaning the longest literal prefix before the first wildcard. Two equally specific matches that conflict refuse startup.
  - **Ceilings** (`max_visibility`, `presign_direct`, `signed_url_max_ttl`, `public_cache_ttl` ≤ 1h, `max_bytes`, `allowed_types`): every matching rule applies, and the strictest wins.
  - **Classification:** the highest of all matching rules and the existing explicit class. It is never lowered.
  - **Access changes:** need scope `access:write`, separate from `objects:write`.
  - **Worked examples:** the delivery plan's `public/**` default and the `pii-and-visibility.md` config, each with its `rumbu policy explain` output.
- [ ] **Step 3:** Commit: `docs(decisions): record metadata format and rule semantics`.

### Task 14: Overwrite and copy, tokens, streaming (0011, 0012, 0013)

**Files:** `docs/decisions/0011-overwrite-and-copy.md`, `0012-tokens-and-key-ring.md`, `0013-streaming.md`

- [ ] **Step 1: 0011 overwrite and copy**, from S1 and S3.
  - **PUT over an existing key:** visibility resets to the request's value, or the rule default, or `private` (my call, fail-closed). The explicit class is inherited and can only go up.
  - **Copy-to-self:** resend the header list from S3.
  - **Versioned buckets:** a flip affects only the current version, and the public route never serves `versionId`.
  - **`conditional_copy`:** a capability flag per provider. Without it, the last writer wins, documented.
  - **The S1 fallback,** if any provider needed it.
  - **The S2 public-route design**, (a) or (b).
- [ ] **Step 2: 0012 tokens and key ring.**
  - **Format:** PASETO v4.local, with the key ID in the footer (my call: encrypted, so keys and claims never show in URLs, browser history or referrers). Library: the latest `aidantwoods.dev/go-paseto`, checked with govulncheck at Phase 4.
  - **Key ring:** `RUMBU_SIGNING_KEYS` as `kid:base64(32 bytes)`, comma-separated. The first is active; any listed key verifies; removing a key revokes every token it signed.
  - **Download claims:** `store`, `key`, `exp`, `iat`, `cls` (class at mint), `disp`.
  - **Upload claims:** `store`, `prefix` or `key`, `mode` (`direct` or `intake`), `cls`, `max_bytes`, `types`, `exp`, `iat`, `jti`, `bound_meta` (≤ 1 KB), `upload_id` (multipart).
  - **TTL caps per class:** `none` and `internal` 24h, `pii` 15m, `sensitive` 5m. Each is configurable downward only.
- [ ] **Step 3: 0013 streaming**, from S5.
  - Unknown-length upload path and part size: 8 MiB unless S5 says otherwise.
  - Default budget (proposed 128 MiB); when exhausted, `503 budget_exhausted` with `Retry-After: 1`.
  - Form uploads: form fields must come before the file part, otherwise `400 form_field_after_file`; one file per request in v0.1.
  - The HTTP-only CI backend resolution from S5.
- [ ] **Step 4:** Commit: `docs(decisions): record overwrite and copy, tokens, streaming`.

### Task 15: Listing, config, health and capabilities (0014, 0015)

**Files:** `docs/decisions/0014-listing.md`, `0015-config-health-capabilities.md`

- [ ] **Step 1: 0014 listing**, from S6.
  - **Cursor:** base64url JSON `{v:1, store, prefix, delim, sort, pt}`, where `pt` is the provider token or a start-after value. It is bound to the store and prefix; a mismatch gives `400 cursor_invalid`.
  - **Order:** name order is byte order (UTF-8 binary).
  - **Folders:** CommonPrefixes merge into the same order.
  - **Sorted mode:** sorting by size or date is capped at 10,000 keys per folder; over the cap, `400 sort_requires_index`.
  - **Search:** `q` without an index gives `400 requires_index`.
- [ ] **Step 2: 0015 config, health and capabilities.**
  - **Store names:** `[a-z][a-z0-9-]{0,62}`, with no underscores, so env names stay unambiguous.
  - **Env layout:** `RUMBU_STORES__<NAME>__<FIELD>`, where `-` becomes `_` in `<NAME>` and the double underscore separates levels.
  - **Expansion:** `${VAR}` in YAML only, with `$${` as the escape. Unknown keys refuse startup.
  - **Development mode:** `RUMBU_DEV=true`, never set in the image. It only allows a generated `RUMBU_LOG_HMAC_KEY` and plain-HTTP backends.
  - **API key format:**
    - shown once as `rmb_<12-char base32 id>_<52-char base32 secret>` (32 bytes);
    - stored as `<id>:sha256:<hex>`, since a high-entropy secret needs no slow hash;
    - the `rmb_` prefix helps secret scanners.
  - **`/health`:** 200 whenever the process is serving. It never calls a backend.
  - **`/ready`:** 200 with a `degraded: [store…]` list from background HeadBucket checks every 15 s. It returns 503 only while starting or draining (my call: one bad store must not drain every replica).
  - **Capabilities:** presets are the declared truth, and config overrides them. `rumbu probe <store>` writes only under `.rumbu/probe/` and prints the differences from the preset. There are no write probes at startup.
- [ ] **Step 3:** Commit: `docs(decisions): record listing, config, health and capabilities`.

### Task 16: Audit record, state rule and error catalogue (0016, 0017)

**Files:** `docs/decisions/0016-audit-record.md`, `0017-state-rule-and-errors.md`

- [ ] **Step 1: 0016 audit record**, building on ADR 0004.
  - **Format:** one JSON object per event.
  - **Fields:** `v` (1), `ts` (RFC 3339 UTC, nanoseconds), `event`, `outcome` (`allow`, `deny` or `error`), `reason` (an error code), `actor` (`{type, id}`), `store`, `object_id`, `key_hmac`, `class`, `visibility`, `request_id` and `replica`.
  - **Actor types:** `api_key`, `jwt`, `signed_url`, `upload_token`, `intake_token`, `public`, `system`.
  - **Events (closed set):** `object.read`, `object.write`, `object.delete`, `object.copy`, `object.move`, `access.change`, `url.mint`, `url.redeem`, `token.mint`, `intake.upload`, `auth.fail`, `policy.deny`, `config.load`.
  - **Client IP:** recorded as a keyed HMAC by default; `audit.raw_ip: true` keeps it raw (my call: IP addresses are personal data under GDPR and NDPA).
  - **Never recorded:** raw keys, filenames, query strings, tokens.
  - Give an example record per actor type.
- [ ] **Step 2: 0017 state rule and error catalogue.**
  - The state rule table is copied from the delivery plan and marked Accepted.
  - Errors are RFC 9457 `application/problem+json` with `type`, `title`, `status`, `code`, `detail` and `request_id`. `detail` never contains raw keys.
  - The v0.1 `code` catalogue, with status codes:
    - `invalid_key` 400
    - `reserved_prefix` 403
    - `not_found` 404
    - `unauthenticated` 401
    - `scope_missing` 403
    - `prefix_not_allowed` 403
    - `capability_not_supported` 501
    - `requires_index` 400 (or 501 for async features, per the state rule)
    - `sort_requires_index` 400
    - `public_pii_needs_opaque_key` 409
    - `sensitive_cannot_be_public` 409
    - `class_cannot_be_lowered` 409
    - `precondition_failed` 412
    - `range_not_satisfiable` 416
    - `payload_too_large` 413
    - `unsupported_media_type` 415
    - `rate_limited` 429
    - `budget_exhausted` 503
    - `backend_unavailable` 503
    - `token_invalid` 401
    - `token_expired` 401
    - `token_revoked` 401
    - `upload_mismatch` 422
    - `cursor_invalid` 400
    - `form_field_after_file` 400
    - `internal` 500
  - The public route returns only `404 not_found` or `429 rate_limited`, both with fixed bodies.
- [ ] **Step 3:** Commit: `docs(decisions): record audit record, state rule and error catalogue`.

---

## Part D: Contract, threat model and exit gate

### Task 17: OpenAPI 3.1 contract for v0.1

**Files:**
- Create: `api/openapi.yaml`, `.redocly.yaml`, `api/spec_test.go` (package `api_test`), `api/ts-check/package.json`, `api/ts-check/check.ts`
- Modify: `.github/workflows/ci.yml` (job `spec`), `go.mod` (libopenapi-validator v0.16.5)

**Interfaces:**
- Consumes: ADRs 0007 (paths), 0009 (metadata and `include=access` fields), 0012 (token endpoints), 0014 (cursor), 0015 (health), 0017 (problem schema and codes).
- Produces `api/openapi.yaml`, the single contract every Phase 1–5 handler and test validates against.

- [ ] **Step 1: Write the failing test** in `api/spec_test.go`:

```go
func TestSpecIsValidOpenAPI31(t *testing.T)        // libopenapi parses; model builds; version starts "3.1"
func TestEveryOperationHasProblemResponses(t *testing.T) // every op has a default or 4xx response whose content is application/problem+json referencing #/components/schemas/Problem
func TestErrorCodesMatchCatalogue(t *testing.T)    // Problem.code enum == the ADR 0017 list, exactly
func TestPublicRouteDeclaresOnly404And429(t *testing.T)
```

- [ ] **Step 2:** Run `go test ./api/...`. Expected: FAIL (file missing).
- [ ] **Step 3: Write `api/openapi.yaml`** for the whole v0.1 surface. Every operation has an `operationId`, a security requirement (`apiKey` bearer, `none` for public and token routes) and the scopes it needs. Operations:
  - object PUT, GET, HEAD, DELETE (Range and conditional headers);
  - list (delimiter, cursor, sort);
  - copy; move; batch delete by keys;
  - metadata PATCH; form upload POST;
  - access PATCH; `?include=access`;
  - presign PUT and GET;
  - presigned multipart create, part URLs, complete, abort;
  - upload-token mint (including intake mode); intake POST; direct-upload complete;
  - download-URL mint; signed download GET;
  - the public route;
  - `/health`, `/ready`, `/version`, `/metrics`.
- [ ] **Step 4:** Run `go test ./api/...`. Expected: PASS.
- [ ] **Step 5: Wire the downstream tools.**
  - `.redocly.yaml` extends `recommended`, with `operation-4xx-response` and `no-unused-components` set to error.
  - `api/ts-check` generates types with `openapi-typescript`, and `check.ts` calls three operations through `openapi-fetch`. `tsc --noEmit` must pass.
  - CI job `spec` runs `npx @redocly/cli@<pinned> lint api/openapi.yaml`, the ts-check and `go test ./api/...`.
- [ ] **Step 6: Get the owner's review.** The owner reviews the contract before any handler exists (plan requirement). Present the operation list with methods, paths, scopes and response codes as one table in the PR description.
- [ ] **Step 7:** Commit: `feat(api): add OpenAPI 3.1 contract for the v0.1 surface`.

### Task 18: Threat model v1, owner review and exit gate

**Files:**
- Create: `docs/security/threat-model.md`
- Modify: `docs/decisions/0001…0017` (Status), `docs/delivery-plan.md` (Status section), `docs/README.md` (new records)

- [ ] **Step 1: Write the threat model.** Cover:
  - **Assets:** object bytes by class, access metadata, signing keys, the log HMAC key, API keys, provider credentials, audit records.
  - **Trust boundaries:** client and Rumbu; browser and bucket (presigned); Rumbu and provider; operator config; public visitor and the public route; intake form and Rumbu.
  - **STRIDE per boundary.** Start from `architecture/pii-and-visibility.md` §6. Add the spike findings: S1 tamper results, S2 exposure, and S4 proxy rewriting.
  - **Each threat** gets its mitigation and the release that ships it.
  - **Explicitly covered:** the public route including public PII, and write-only intake (exit-gate wording).
- [ ] **Step 2: Run the link check** (the same loop as in the architecture work): every relative `.md` link in `docs/` outside `archive/` resolves. Expected: no BROKEN lines.
- [ ] **Step 3: Collect the "my call" items** from records 0006–0017 and the threat model into one list. Present it to the owner for veto in one message, most consequential first. Apply the answers. Set every record's Status to Accepted with the date.
- [ ] **Step 4: Check the exit gate.** Each line needs evidence pasted into the commit message:
  - decisions recorded: 0001–0017 Accepted;
  - S1–S4 pass on all six targets, or the design is changed and recorded (cite the records);
  - S5 and S6 recorded;
  - CI green on `main` (`gh run list --branch main -L 1` shows success, with all jobs including `spec`);
  - the spec lints;
  - threat model v1 written.
- [ ] **Step 5: Close Phase 0.** Update `docs/delivery-plan.md` Status with "Phase 0 complete on <date>; Phase 1 starts on the owner's go-ahead". Add the new records to `docs/README.md`.
- [ ] **Step 6:** Commit: `docs: threat model v1, accept Phase 0 decisions, close Phase 0`, then push.

---

## Order and dependencies

- Task 0 blocks everything.
- Tasks 1 → 2 → 3 → 4 run in order.
- Task 5 needs Task 3.
- Tasks 6–11 are independent of each other. They need Task 5 and, for real providers, Task 0 Step 6.
- Task 12 needs S4. Task 13 needs S1. Task 14 needs S1, S2, S3 and S5. Task 15 needs S6. Task 16 needs nothing.
- Task 17 needs Tasks 12–16. Task 18 comes last.
- B2 and GCS rows may land later than AWS and R2, but before Task 18 Step 4.
