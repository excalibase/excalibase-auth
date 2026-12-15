package pool

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/excalibase/auth/internal/store"
	"github.com/excalibase/auth/internal/token"
	"github.com/go-sql-driver/mysql"
	"github.com/jackc/pgx/v5/pgxpool"
)

// A project the vault does not know is a refusal of its own, and no connection is attempted for it.
func TestAProjectTheVaultDoesNotKnowIsNotFoundAndOpensNoConnection(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	}))
	defer server.Close()
	var opened atomic.Int32
	mgr := NewManager(server.URL, token.Literal("pat"), time.Hour)
	mgr.poolCreator = func(context.Context, *pgxpool.Config) (*pgxpool.Pool, error) {
		opened.Add(1)
		return nil, errors.New("must not connect")
	}
	mgr.mysqlOpener = func(*mysql.Config) (store.Store, error) {
		opened.Add(1)
		return nil, errors.New("must not connect")
	}

	_, err := mgr.GetStore(context.Background(), "org", "proj-gone")

	if !errors.Is(err, ErrProjectNotFound) {
		t.Fatalf("got %v, want ErrProjectNotFound", err)
	}
	if opened.Load() != 0 {
		t.Fatalf("%d connections were attempted for an unknown project", opened.Load())
	}
}

// Provisioning failing is not the project missing: it stays a retryable outage.
func TestAVaultErrorIsNotAProjectNotFound(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer server.Close()
	mgr := NewManager(server.URL, token.Literal("pat"), time.Hour)

	_, err := mgr.GetStore(context.Background(), "org", "proj-there")

	if err == nil || errors.Is(err, ErrProjectNotFound) || errors.Is(err, ErrNoDatabase) {
		t.Fatalf("got %v, want a plain outage", err)
	}
}
