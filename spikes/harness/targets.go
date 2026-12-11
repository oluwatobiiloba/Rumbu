// Package harness is shared plumbing for throwaway spike experiments run
// against S3-compatible providers.
package harness

import (
	"bufio"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/s3"
)

// Target is one S3-compatible provider/bucket a spike runs against.
type Target struct {
	Name      string
	Client    *s3.Client
	Presign   *s3.PresignClient
	Bucket    string
	HTTP      *http.Client
	Versioned bool
}

var realProviders = []string{"AWS", "R2", "B2", "GCS"}

// Targets returns the configured targets: local backends listed in
// RUMBU_COMPAT_TARGETS and real providers with all five SPIKE_<P>_* values
// set. Real environment variables win over spikes/.env.spikes. Unconfigured
// real providers are skipped silently.
func Targets() ([]Target, error) {
	file, err := loadEnvFile()
	if err != nil {
		return nil, err
	}
	get := func(k string) string {
		if v := os.Getenv(k); v != "" {
			return v
		}
		return file[k]
	}

	var out []Target
	for _, name := range strings.Split(get("RUMBU_COMPAT_TARGETS"), ",") {
		name = strings.TrimSpace(name)
		if name == "" {
			continue
		}
		prefix := "RUMBU_COMPAT_" + strings.ToUpper(name) + "_"
		t, ok := build(strings.ToLower(name), prefix, get)
		if !ok {
			return nil, fmt.Errorf("target %q is listed in RUMBU_COMPAT_TARGETS but %s* is incomplete", name, prefix)
		}
		out = append(out, t)
	}
	for _, p := range realProviders {
		if t, ok := build(strings.ToLower(p), "SPIKE_"+p+"_", get); ok {
			out = append(out, t)
		}
	}
	return out, nil
}

func build(name, prefix string, get func(string) string) (Target, bool) {
	endpoint, region, bucket := get(prefix+"ENDPOINT"), get(prefix+"REGION"), get(prefix+"BUCKET")
	ak, sk := get(prefix+"ACCESS_KEY"), get(prefix+"SECRET_KEY")
	if endpoint == "" || region == "" || bucket == "" || ak == "" || sk == "" {
		return Target{}, false
	}
	RegisterSecret(ak)
	RegisterSecret(sk)

	httpc := &http.Client{Timeout: 60 * time.Second}
	client := s3.New(s3.Options{
		BaseEndpoint:               aws.String(endpoint),
		Region:                     region,
		Credentials:                credentials.NewStaticCredentialsProvider(ak, sk, ""),
		HTTPClient:                 httpc,
		UsePathStyle:               true,
		RequestChecksumCalculation: aws.RequestChecksumCalculationWhenRequired,
		ResponseChecksumValidation: aws.ResponseChecksumValidationWhenRequired,
	})
	return Target{
		Name:      name,
		Client:    client,
		Presign:   s3.NewPresignClient(client),
		Bucket:    bucket,
		HTTP:      httpc,
		Versioned: strings.EqualFold(get(prefix+"VERSIONED"), "true"),
	}, true
}

// loadEnvFile reads .env.spikes from the nearest enclosing module root
// (spikes/). A missing file is not an error.
func loadEnvFile() (map[string]string, error) {
	dir, err := os.Getwd()
	if err != nil {
		return nil, fmt.Errorf("getwd: %w", err)
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return parseEnvFile(filepath.Join(dir, ".env.spikes"))
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return map[string]string{}, nil
		}
		dir = parent
	}
}

func parseEnvFile(path string) (map[string]string, error) {
	m := map[string]string{}
	f, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return m, nil
	}
	if err != nil {
		return nil, fmt.Errorf("open %s: %w", path, err)
	}
	defer func() { _ = f.Close() }()

	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		line = strings.TrimPrefix(line, "export ")
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		v = strings.TrimSpace(v)
		if len(v) >= 2 && (v[0] == '"' || v[0] == '\'') && v[len(v)-1] == v[0] {
			v = v[1 : len(v)-1]
		}
		m[strings.TrimSpace(k)] = v
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	return m, nil
}
