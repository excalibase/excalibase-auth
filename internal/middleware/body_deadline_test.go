package middleware

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// The deadline is for the body alone: a sign-in then waits for its turn for as
// long as the line allows.
func TestBodyDeadlineIsLiftedWhenTheBodyIsIn(t *testing.T) {
	server := httptest.NewServer(BodyDeadline(100 * time.Millisecond)(
		http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			// Chunked, so the body's end is only seen by reading to it.
			if _, err := io.ReadAll(r.Body); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			time.Sleep(300 * time.Millisecond)
			if r.Context().Err() != nil {
				w.WriteHeader(http.StatusInternalServerError)
			}
		})))
	defer server.Close()
	req, err := http.NewRequest(http.MethodPost, server.URL, io.MultiReader(strings.NewReader("{}")))
	if err != nil {
		t.Fatal(err)
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusOK {
		t.Fatalf("after the body was in: %d", res.StatusCode)
	}
}

type deadlines struct {
	*httptest.ResponseRecorder
	set []time.Time
}

func (d *deadlines) SetReadDeadline(at time.Time) error { d.set = append(d.set, at); return nil }

func TestBodyDeadlineIsSetAndLifted(t *testing.T) {
	w := &deadlines{ResponseRecorder: httptest.NewRecorder()}
	BodyDeadline(time.Minute)(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		_, _ = io.ReadAll(r.Body)
	})).ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/", strings.NewReader("{}")))
	if len(w.set) != 2 || w.set[0].IsZero() || !w.set[1].IsZero() {
		t.Fatalf("deadlines %v, want one set and then lifted", w.set)
	}
}
