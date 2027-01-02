package handler

import (
	"errors"
	"net/http"
	"strconv"

	"github.com/excalibase/auth/internal/projectstate"
	"github.com/excalibase/auth/internal/store"
)

// outageRetryAfterSeconds is how long a client is told to wait while a
// project database is unreachable.
const outageRetryAfterSeconds = 5

var errSessionsNotListed = errors.New("signed-in devices could not be ended; try again")

// storeFailure is the status and message for a store error that is not a
// missing row: an unreachable database is 503, anything else the given failure.
func storeFailure(err error, status int, message error) (int, error) {
	if errors.Is(err, store.ErrSessionsNotListed) {
		return http.StatusServiceUnavailable, errSessionsNotListed
	}
	if store.IsOutage(err) {
		return http.StatusServiceUnavailable, errProjectDBUnavailable
	}
	if errors.Is(err, store.ErrInvalidAddress) {
		return http.StatusBadRequest, errInvalidEmail
	}
	return status, message
}

// storeRefusal answers a secret looked up in the store: only a row that is not
// there refuses it. Any other error says nothing about the secret.
func storeRefusal(err error, status int, refusal error) (int, error) {
	if errors.Is(err, store.ErrNotFound) {
		return status, refusal
	}
	return storeFailure(err, http.StatusInternalServerError, errInternal)
}

var errInternal = errors.New("internal error")

// writeStoreOutageOr answers an outage as 503 and any other store error as a 500 with msg.
func writeStoreOutageOr(w http.ResponseWriter, err error, msg string) {
	if errors.Is(err, store.ErrSessionsNotListed) {
		httpError(w, errSessionsNotListed.Error(), http.StatusServiceUnavailable)
		return
	}
	if store.IsOutage(err) {
		httpError(w, errProjectDBUnavailable.Error(), http.StatusServiceUnavailable)
		return
	}
	httpError(w, msg, http.StatusInternalServerError)
}

// setRetryAfter tells a client when to come back, unless the handler already did.
func setRetryAfter(w http.ResponseWriter) {
	if w.Header().Get("Retry-After") == "" {
		w.Header().Set("Retry-After", strconv.Itoa(outageRetryAfterSeconds))
	}
}

// setRetryAfterFor is setRetryAfter, except for a project that is down: a
// restore takes longer, and nothing is promised of a stopped one.
func setRetryAfterFor(w http.ResponseWriter, message string) {
	switch message {
	case projectstate.UnavailableMessage, projectstate.PausedMessage:
	case projectstate.RestoringMessage:
		w.Header().Set("Retry-After", strconv.Itoa(projectstate.RetrySeconds(message)))
	default:
		setRetryAfter(w)
	}
}
