package config

import (
	"bytes"
	"fmt"
	"os"
	"reflect"
	"strings"
	"testing"
)

// referenceDoc is made from the table below. After a change run
//
//	UPDATE_DOCS=1 go test -run TestReference ./internal/config
const referenceDoc = "../../docs/configuration.md"

// ref describes one setting. A def in quotes ("…") is a literal value, which
// the test sets to prove that it changes nothing. Anything else is prose.
type ref struct{ tmpl, def, values, text string }

type refSection struct {
	title, intro string
	refs         []ref
}

var reference = []refSection{
	{"Secrets", "Required, except in dev mode, which makes them up at each start. Every replica needs the same three. Make them as shown in [Tokens and signing keys](deployment.md#tokens-and-signing-keys).", []ref{
		{"LOG_HMAC_KEY", "none", "At least 32 bytes in standard base64", "Hashes object keys and addresses in logs and audit lines, so that they can be matched but not read."},
		{"SIGNING_KEYS", "none", "`<id>:<32 bytes in base64>`, separated by commas", "Signs links and upload tokens. The first key signs, all of them are accepted."},
		{"CURSOR_KEY", "none", "The same form", "Signs the cursor of a listing."},
	}},
	{"Server", "", []ref{
		{"DEV", `"false"`, "`true` or `false`", "For local tests only: makes up the three secrets and accepts a plain-HTTP store. Never use it in production."},
		{"SERVER__ADDR", `":8080"`, "`host:port`", "The address to listen on."},
		{"SERVER__ALLOW_PLAIN_HTTP", `"false"`, "`true` or `false`", "`true` silences the startup warning about listening without TLS. RumbuFS always serves plain HTTP: [put TLS in front](deployment.md#tls)."},
		{"SERVER__TRUSTED_PROXIES", "none", "CIDRs or single addresses", "The proxies whose client address header is believed. [Set it behind a proxy](deployment.md#client-address-and-trusted-proxies), or all visitors share one rate limit."},
		{"SERVER__CLIENT_IP_HEADER", `"X-Forwarded-For"`, "A header name; not `Forwarded`", "The header that a trusted proxy puts the client address in."},
		{"SERVER__DRAIN_DELAY", `"0s"`, "A duration, at least 0", "How long to keep serving after SIGTERM before draining, so that a load balancer can notice."},
		{"SERVER__SHUTDOWN_TIMEOUT", `"20s"`, "A duration, at least 0", "How long running requests get to finish. See [Shutdown sizing](deployment.md#shutdown-sizing)."},
		{"SERVER__TIMEOUTS__LIST", `"30s"`, "A duration above 0", "Listings."},
		{"SERVER__TIMEOUTS__OBJECT", `"30s"`, "A duration above 0", "HEAD, DELETE, metadata changes, reading access, and minting links and tokens."},
		{"SERVER__TIMEOUTS__COPY", `"5m"`, "A duration above 0", "Copy, move, changing access, and finishing a presigned upload."},
		{"SERVER__TIMEOUTS__BATCH_DELETE", `"2m"`, "A duration above 0", "Batch delete."},
		{"SERVER__TIMEOUTS__WRITE_IDLE", `"60s"`, "A duration above 0", "Downloads: the longest that one write to the client may wait. A download has no total limit."},
	}},
	{"Stores", "One block per bucket. `<NAME>` is yours. In the environment it has capital letters, digits and `_`, and `MY_DOCS` means the store `my-docs`.", []ref{
		{"STORES__<NAME>__PRESET", "required", "`aws`, `r2`, `garage`, `seaweedfs`, `b2`, `gcs` or `custom`", "Says what the store can do. See [the guides](stores/README.md)."},
		{"STORES__<NAME>__BUCKET", "required", "", "The bucket name."},
		{"STORES__<NAME>__REGION", "required", "", "The region. `auto` on R2, and whatever the server is set to on Garage and SeaweedFS."},
		{"STORES__<NAME>__ACCESS_KEY_ID", "required", "", "The credential for the bucket."},
		{"STORES__<NAME>__SECRET_ACCESS_KEY", "required", "", "Its secret."},
		{"STORES__<NAME>__ENDPOINT", "the AWS endpoint of the region", "`https://host[:port]`; `http://` only in dev mode", "Needed for every store but AWS."},
		{"STORES__<NAME>__PATH_STYLE", `"false"`, "`true` or `false`", "`true` puts the bucket in the path and not in the host name. Garage and SeaweedFS usually need it."},
		{"STORES__<NAME>__PRESIGN_ENDPOINT", "the endpoint", "As the endpoint", "The address in [presigned URLs](deployment.md#presigned-urls), when clients reach the store under another name."},
		{"STORES__<NAME>__ALLOW_REUSABLE_UPLOAD_URLS", `"false"`, "`true` or `false`", "Allows single presigned uploads on a store that would take a second upload through the same URL, such as Garage."},
		{"STORES__<NAME>__DEFAULT_CLASSIFICATION", `"auto"`, "`auto`, `none`, `internal`, `pii` or `sensitive`", "The class of a file that no rule classifies. `auto`: private files are `pii`, public ones `none`."},
		{"STORES__<NAME>__SWEEP_MULTIPART", `"true"`, "`true` or `false`", "Aborts [old multipart uploads](deployment.md#orphaned-multipart-uploads) in the bucket, whoever started them."},
		{"STORES__<NAME>__MAX_CONNECTIONS", `"64"`, "At least 1", "The most connections to this store."},
		{"STORES__<NAME>__CHECKSUMS", `"when_required"`, "`when_required` or `when_supported`", "When the S3 client adds and checks checksums. Leave it, unless you tested the other on your store."},
	}},
	{"Store capabilities", "The preset sets these. Change one only after [`rumbufs probe`](deployment.md#presets-and-rumbufs-probe) shows that your store differs.", []ref{
		{"STORES__<NAME>__CAPABILITIES__LIST_CONTINUATION", "the preset's", "`true` or `false`", "Listing in pages."},
		{"STORES__<NAME>__CAPABILITIES__SERVER_SIDE_COPY", "the preset's", "`true` or `false`", "Copy inside the store. Needed for copy, move, and access and metadata changes."},
		{"STORES__<NAME>__CAPABILITIES__COPY_REPLACE_METADATA", "the preset's", "`true` or `false`", "A copy can replace metadata. Needed for the same."},
		{"STORES__<NAME>__CAPABILITIES__CONDITIONAL_COPY", "the preset's", "`true` or `false`", "A copy can depend on the source being unchanged."},
		{"STORES__<NAME>__CAPABILITIES__CONDITIONAL_PUT", "the preset's", "`true` or `false`", "A write can depend on the key being unchanged. See [Conditional writes](deployment.md#conditional-writes)."},
		{"STORES__<NAME>__CAPABILITIES__PRESIGN", "the preset's", "`true` or `false`", "Presigned URLs work, and a changed signed header is refused."},
		{"STORES__<NAME>__CAPABILITIES__LEADING_SLASH", "the preset's", "`true` or `false`", "`/a` and `a` are two files. If not, RumbuFS refuses a name that starts with `/`. See [Names a store reads as another](deployment.md#names-a-store-reads-as-another)."},
		{"STORES__<NAME>__CAPABILITIES__DOUBLE_SLASH", "the preset's", "`true` or `false`", "`a//b`, `a\\b` and `a/b` are three files. If not, RumbuFS refuses a name with `//` or `\\`."},
	}},
	{"API keys", "One block per key. `rumbufs apikey new` prints a key and its hash.", []ref{
		{"API_KEYS__<NAME>__HASH", "required", "`<id>:sha256:<hex>`", "The hash, never the key itself."},
		{"API_KEYS__<NAME>__SCOPES", "required", "`objects:read`, `objects:write`, `objects:delete`, `access:write`", "What the key may do. See [the access model](access-model.md#api-keys)."},
		{"API_KEYS__<NAME>__PREFIXES", "required", "Prefixes, or `*` for all", "Where it may do it. End each prefix [with a `/`](deployment.md#api-key-prefixes)."},
		{"API_KEYS__<NAME>__STORES", "the only store", "Store names, or `*` for all", "Required once there is more than one store."},
	}},
	{"Links and upload tokens", "", []ref{
		{"TOKENS__TTL_CAP__NONE", `"24h"`, "At least `1s`; can only be lowered", "The longest life of a link or token for class `none`."},
		{"TOKENS__TTL_CAP__INTERNAL", `"24h"`, "The same", "For class `internal`."},
		{"TOKENS__TTL_CAP__PII", `"15m"`, "The same", "For class `pii`, which includes private files without a class."},
		{"TOKENS__TTL_CAP__SENSITIVE", `"5m"`, "The same", "For class `sensitive`."},
		{"TOKENS__INTAKE_DEFAULT_TTL", `"15m"`, "The same", "The life of an intake token when the request names none."},
		{"TOKENS__RATE_LIMIT__PER_SECOND", `"50"`, "A decimal above 0", "Requests per second and client address, on `/v1/d` and `/v1/u` together."},
		{"TOKENS__RATE_LIMIT__BURST", `"100"`, "At least 1", "How many may come at once."},
		{"TOKENS__RATE_LIMIT__CLIENTS", `"10000"`, "At least 1", "How many addresses are remembered."},
		{"TOKENS__UPLOAD_RATE_LIMIT__PER_SECOND", `"5"`, "A decimal above 0", "Requests per second and upload token, on `/v1/u`."},
		{"TOKENS__UPLOAD_RATE_LIMIT__BURST", `"20"`, "At least 1", "How many may come at once."},
		{"TOKENS__UPLOAD_RATE_LIMIT__TOKENS", `"10000"`, "At least 1", "How many tokens are remembered."},
		{"TOKENS__CORS_ORIGINS", "none", "Origins as a browser sends them, or `*`", "The web pages that may [call these routes](deployment.md#browsers-on-another-origin)."},
	}},
	{"Public route", "", []ref{
		{"PUBLIC__RATE_LIMIT__PER_SECOND", `"50"`, "A decimal above 0", "Requests per second and client address on `/p`."},
		{"PUBLIC__RATE_LIMIT__BURST", `"100"`, "At least 1", "How many may come at once."},
		{"PUBLIC__RATE_LIMIT__CLIENTS", `"10000"`, "At least 1", "How many addresses are remembered."},
		{"PUBLIC__NEGATIVE_CACHE__TTL", `"5s"`, "At least 0; `0s` turns it off", "How long a 404 is remembered. Another replica may take this long to notice that a file became public."},
		{"PUBLIC__NEGATIVE_CACHE__ENTRIES", `"10000"`, "At least 1", "How many are remembered."},
	}},
	{"Uploads and cleaning up", "", []ref{
		{"TRANSFER__BUFFER_BUDGET_MIB", `"64"`, "At least 16", "Memory for uploads in progress. Give the container [this plus 64 MiB](deployment.md#memory)."},
		{"TRANSFER__MAX_CONCURRENT_UPLOADS", `"16"`, "At least 1", "How many uploads run at once. Others wait for a place."},
		{"TRANSFER__PART_READ_TIMEOUT", `"60s"`, "A duration, at least 0", "How long a client may take for each part of an upload."},
		{"SWEEPER__MAX_AGE", `"48h"`, "At least `25h`", "The age at which an unfinished multipart upload is aborted."},
		{"SWEEPER__INTERVAL", `"1h"`, "A duration above 0", "The pause between two sweeps."},
	}},
	{"Logs and audit", "", []ref{
		{"LOG__LEVEL", `"info"`, "`debug`, `info`, `warn` or `error`", "The least serious line that is written. Audit lines are always written."},
		{"AUDIT__REPLICA", "the host name", "", "The name of this instance in audit lines."},
		{"AUDIT__RAW_IP", `"false"`, "`true` or `false`", "`true` writes client addresses as they are, not hashed. An address is personal data in many countries."},
	}},
}

var ruleReference = []ref{
	{"match", "required", "A pattern such as `kyc/**`", "The keys it applies to. `*` is one segment, `**` is any number."},
	{"visibility", "none", "`private` or `public`", "The visibility of a new file whose upload names none. The most specific rule wins."},
	{"classification", "none", "`none`, `internal`, `pii` or `sensitive`", "The class. The highest of all matching rules wins, and it is stamped on the file."},
	{"max_visibility", "none", "`private` or `public`", "`private`: nothing here can be public, whoever asks."},
	{"presign_direct", "none", "`true` or `false`", "`false`: no presigned URLs, so that every byte goes through RumbuFS."},
	{"signed_url_max_ttl", "none", "At least `1s`", "The longest life of links, tokens and presigned URLs."},
	{"public_cache_ttl", "none", "`0` to `1h`", "How long browsers and CDNs may keep a public file. Without it they may not."},
	{"max_bytes", "none", "A number, or with `KiB`, `MiB`, `GiB`, `TiB`", "The largest file."},
	{"allowed_types", "none", "A list such as `[image/*, application/pdf]`", "The media types that may be stored."},
}

func referenceText() []byte {
	var b bytes.Buffer
	cell := func(s string) string {
		if s == "" {
			return "—"
		}
		return strings.ReplaceAll(s, "|", `\|`)
	}
	def := func(s string) string {
		if v, ok := strings.CutPrefix(s, `"`); ok {
			return "`" + strings.TrimSuffix(v, `"`) + "`"
		}
		return s
	}
	b.WriteString(`# Configuration reference

<!-- Made by internal/config/reference_test.go. Do not edit: change the table there. -->

Every setting of RumbuFS. How they work together is in the [deployment notes](deployment.md).

- **Environment.** Use the names below. A list is separated by commas.
- **YAML file.** The same name in lower case, with a dot where the name has ` + "`__`" + `: ` + "`RUMBUFS_STORES__DOCS__BUCKET`" + ` is ` + "`stores.docs.bucket`" + `. Start with ` + "`rumbufs serve --config <path>`" + ` or set ` + "`RUMBUFS_CONFIG`" + `. A list is a YAML list, and ` + "`${VAR}`" + ` in a value is replaced from the environment.
- **Both.** The environment wins, setting by setting.
- **From a file.** A name marked *file* also exists with ` + "`_FILE`" + ` at the end, which names a file that holds the value. Set one of the two.
- **Mistakes refuse startup.** An unknown name or a bad value stops RumbuFS with a message that names it.
- **Durations** are written like ` + "`30s`, `5m` or `1h30m`" + `.

`)
	for _, s := range reference {
		b.WriteString("## " + s.title + "\n\n")
		if s.intro != "" {
			b.WriteString(s.intro + "\n\n")
		}
		b.WriteString("| Name | Default | Values | What it does |\n| --- | --- | --- | --- |\n")
		for _, r := range s.refs {
			name := "`" + envPrefix + r.tmpl + "`"
			if f := fieldTable[r.tmpl]; f != nil && f.file {
				name += " *file*"
			}
			fmt.Fprintf(&b, "| %s | %s | %s | %s |\n", name, def(r.def), cell(r.values), cell(r.text))
		}
		b.WriteString("\n")
	}
	b.WriteString("## Rules\n\nRules exist only in the YAML file, as a list under `stores.<name>.rules`. What they mean and how they combine is in [Access rules](deployment.md#access-rules-and-default-classification).\n\n| Field | Default | Values | What it does |\n| --- | --- | --- | --- |\n")
	for _, r := range ruleReference {
		fmt.Fprintf(&b, "| `%s` | %s | %s | %s |\n", r.tmpl, def(r.def), cell(r.values), cell(r.text))
	}
	return b.Bytes()
}

// TestReference: the reference has every setting once, each literal default is
// the real one, and docs/configuration.md is up to date.
func TestReference(t *testing.T) {
	seen := map[string]bool{}
	for _, s := range reference {
		for _, r := range s.refs {
			if fieldTable[r.tmpl] == nil || seen[r.tmpl] {
				t.Errorf("%s is unknown or there twice", r.tmpl)
			}
			seen[r.tmpl] = true
			v, ok := strings.CutPrefix(r.def, `"`)
			if !ok {
				continue
			}
			set := func(v string) (*Config, error) {
				var env []string
				name := envPrefix + strings.Replace(r.tmpl, "<NAME>", "FILES", 1)
				for _, kv := range prodEnv() {
					if !strings.HasPrefix(kv, name+"=") {
						env = append(env, kv)
					}
				}
				if v != "" {
					env = append(env, name+"="+v)
				}
				c, _, err := load(t, env...)
				return c, err
			}
			unset, err := set("")
			if err != nil {
				t.Fatalf("%s: %v", r.tmpl, err)
			}
			if got, err := set(strings.TrimSuffix(v, `"`)); err != nil || !reflect.DeepEqual(got, unset) {
				t.Errorf("%s: %s is not the default (%v)", r.tmpl, r.def, err)
			}
		}
	}
	for _, f := range fieldList {
		if !seen[f.tmpl] {
			t.Errorf("the reference has no %s", f.tmpl)
		}
	}
	if len(ruleReference) != len(ruleFields) {
		t.Errorf("%d rule fields described, want %d", len(ruleReference), len(ruleFields))
	}
	for i, r := range ruleReference {
		if i < len(ruleFields) && r.tmpl != ruleFields[i] {
			t.Errorf("rule field %d is %s, want %s", i, r.tmpl, ruleFields[i])
		}
	}

	want := referenceText()
	if os.Getenv("UPDATE_DOCS") == "1" {
		if err := os.WriteFile(referenceDoc, want, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if got, err := os.ReadFile(referenceDoc); err != nil || !bytes.Equal(got, want) {
		t.Errorf("docs/configuration.md is out of date (%v): run UPDATE_DOCS=1 go test -run TestReference ./internal/config", err)
	}
}
