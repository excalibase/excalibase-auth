package pool

import (
	"errors"
	"net/http"
	"time"
)

// maxStaleServe bounds how long the last good copy of a project's info or its
// open store is served while provisioning cannot be reached. The cache TTL is a
// minute, so without it a provisioning restart would break every login. A
// suspension does not wait for this: it arrives as an event and evicts.
const maxStaleServe = 10 * time.Minute

// transientError marks a failure to get an answer from provisioning: no
// connection, or a 5xx. An answer about the project (404, 409, 401, 403) is not one.
type transientError struct{ err error }

func (e *transientError) Error() string { return e.err.Error() }
func (e *transientError) Unwrap() error { return e.err }

func transient(err error) error { return &transientError{err: err} }

func transientWhen(status int, err error) error {
	if status >= http.StatusInternalServerError {
		return transient(err)
	}
	return err
}

func isTransient(err error) bool {
	var marked *transientError
	return errors.As(err, &marked)
}

// mayServeStale holds for the store the caller read before asking provisioning,
// when it is still the one held (an eviction removes it) and was read recently.
func (m *Manager) mayServeStale(projectID string, entry *poolEntry, err error) bool {
	if !isTransient(err) || entry.store == nil {
		return false
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.pools[projectID] == entry && m.now().Sub(entry.createdAt) < maxStaleServe
}

func (m *Manager) mayServeStaleInfo(projectID string, entry *infoEntry, err error) bool {
	if !isTransient(err) {
		return false
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.infos[projectID] == entry && m.now().Sub(entry.createdAt) < maxStaleServe
}
