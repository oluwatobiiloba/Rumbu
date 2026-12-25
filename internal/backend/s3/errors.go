package s3

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"

	"github.com/aws/smithy-go"
	smithyhttp "github.com/aws/smithy-go/transport/http"

	"github.com/oluwatobiiloba/rumbufs/internal/backend"
)

// mapError turns an SDK error into a *backend.Error. The Cause never holds
// the URL, bucket or key: an API error contributes its code only, a network
// error its operation and inner error with the URL removed, anything else
// its Go type.
func mapError(op string, err error) *backend.Error {
	e := &backend.Error{Op: op}
	switch {
	case errors.Is(err, context.Canceled):
		e.Kind, e.Cause = backend.ErrUnavailable, "context canceled"
		return e
	case errors.Is(err, context.DeadlineExceeded):
		e.Kind, e.Cause = backend.ErrUnavailable, "context deadline exceeded"
		return e
	}

	var re *smithyhttp.ResponseError
	if errors.As(err, &re) && re.HTTPStatusCode() != 0 {
		status := re.HTTPStatusCode()
		code := apiCode(err)
		e.Cause = code
		if code == "" {
			e.Cause = fmt.Sprintf("http status %d", status)
		}
		switch {
		case status == http.StatusNotModified:
			e.Kind = backend.ErrNotModified
			if re.Response != nil && re.Response.Response != nil {
				e.ETag = re.Response.Header.Get("ETag")
			}
			lm := ""
			if re.Response != nil && re.Response.Response != nil {
				lm = re.Response.Header.Get("Last-Modified")
			}
			if t, err := http.ParseTime(lm); err == nil {
				e.LastModified = t
			}
			e.Cause = ""
		case status == http.StatusTooManyRequests || isThrottleCode(code):
			e.Kind = backend.ErrThrottled
		case status == http.StatusPreconditionFailed,
			status == http.StatusConflict && code == "ConditionalRequestConflict":
			e.Kind = backend.ErrPreconditionFailed
		case status == http.StatusRequestedRangeNotSatisfiable || code == "InvalidRange":
			e.Kind = backend.ErrRangeNotSatisfiable
		case status == http.StatusNotFound && (code == "NoSuchKey" || code == "NotFound" || code == ""):
			e.Kind = backend.ErrNotFound
		case status == http.StatusNotFound && code == "NoSuchUpload":
			e.Kind = backend.ErrNoSuchUpload
		case status >= 500, status == http.StatusUnauthorized, status == http.StatusForbidden:
			e.Kind = backend.ErrUnavailable
		default:
			e.Kind = backend.ErrBackend
		}
		return e
	}

	var ue *url.Error
	if errors.As(err, &ue) {
		e.Kind = backend.ErrUnavailable
		e.Cause = ue.Op + ": " + netClass(ue)
		return e
	}
	var ne net.Error
	if errors.As(err, &ne) {
		e.Kind = backend.ErrUnavailable
		e.Cause = fmt.Sprintf("%T", ne)
		return e
	}
	e.Kind = backend.ErrBackend
	e.Cause = fmt.Sprintf("%T", err)
	return e
}

// netClass reduces a transport error to a fixed word. The inner text can
// carry the request host, which in virtual-hosted style includes the bucket,
// so it is never copied.
func netClass(ue *url.Error) string {
	var dns *net.DNSError
	var op *net.OpError
	switch {
	case errors.As(ue, &dns):
		return "dns lookup failed"
	case ue.Timeout():
		return "timeout"
	case errors.As(ue, &op):
		return op.Op + " failed"
	}
	return "network error"
}

// apiCode returns the provider's error code when it looks like one.
func apiCode(err error) string {
	var api smithy.APIError
	if !errors.As(err, &api) {
		return ""
	}
	code := api.ErrorCode()
	if len(code) > 64 {
		return ""
	}
	for _, r := range code {
		if (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') && (r < '0' || r > '9') && r != '_' && r != '-' && r != '.' {
			return ""
		}
	}
	return code
}

// isThrottleCode reports the provider codes that ask the caller to slow down.
func isThrottleCode(code string) bool {
	switch code {
	case "SlowDown", "Throttling", "ThrottlingException", "RequestLimitExceeded", "TooManyRequests", "TooManyRequestsException":
		return true
	}
	return false
}
