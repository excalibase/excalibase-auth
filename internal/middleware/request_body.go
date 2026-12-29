package middleware

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"unicode/utf8"

	"github.com/excalibase/auth/internal/domain"
)

// MaxCredentialBody bounds a body on a project route. Sign-ins carry a few short
// fields; the largest is an administrator's change to a user, 80 KiB. One address
// may have many in progress, so the ceiling is what they can make a pod hold.
const MaxCredentialBody = 128 << 10

// The fields of a refusal body.
const (
	errorField  = "error"
	statusField = "status"
)

var errUnreadableBody = errors.New("invalid request")

type requestBodyKey struct{}

// The longest credentials a sign-in may carry, well above what an account can
// be registered with.
const (
	MaxEmailChars    = 320
	MaxPasswordBytes = 1 << 10
)

// withinBounds reports whether a password sign-in's fields are of a sane length.
func withinBounds(address, password string) bool {
	return utf8.RuneCountInString(address) <= MaxEmailChars && len(password) <= MaxPasswordBytes
}

// signInBody is a body the sign-in limits read before its handler does.
type signInBody interface {
	domain.LoginRequest | domain.TokenRequest
}

// RequestBody is the sign-in body of r: the value the limits already read, so
// both work from one parse, or read here where no limit applies. A body that is
// over MaxCredentialBody or is not exactly one JSON value of this shape is an
// error.
func RequestBody[T signInBody](r *http.Request) (T, error) {
	if parsed, ok := r.Context().Value(requestBodyKey{}).(T); ok {
		return parsed, nil
	}
	var body T
	if r.Body == nil {
		return body, errUnreadableBody
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, MaxCredentialBody+1))
	if err != nil || len(raw) > MaxCredentialBody || json.Unmarshal(raw, &body) != nil {
		var none T
		return none, errUnreadableBody
	}
	return body, nil
}

func withRequestBody[T signInBody](r *http.Request, body T) *http.Request {
	return r.WithContext(context.WithValue(r.Context(), requestBodyKey{}, body))
}

func refuseUnreadableBody(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusBadRequest)
	// The status is already sent; a client that left cannot be told more.
	_ = json.NewEncoder(w).Encode(map[string]any{errorField: errUnreadableBody.Error(), statusField: http.StatusBadRequest})
}
