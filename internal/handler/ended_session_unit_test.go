package handler

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/excalibase/auth/internal/auth"
	"github.com/excalibase/auth/internal/pool"
	"github.com/excalibase/auth/internal/token"
	"github.com/google/uuid"
)

// With the project's database out of reach the sign-in cannot be checked: an
// error, never "live".
func TestSessionEndedWithoutAProjectDatabase(t *testing.T) {
	h := NewAuthHandler(pool.NewManager("http://127.0.0.1:1", token.Literal("fake-pat"), time.Hour), nil, 60)
	claims := &auth.Claims{ProjectID: "test-project", SessionID: uuid.NewString()}
	ended, err := h.sessionEnded(httptest.NewRequest(http.MethodGet, "/", nil), claims)
	if err == nil || ended {
		t.Fatalf("ended=%v err=%v, want an error", ended, err)
	}
}
