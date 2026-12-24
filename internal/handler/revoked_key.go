package handler

import (
	"context"
	"net/http"
	"time"

	"github.com/excalibase/auth/internal/auth"
	"github.com/excalibase/auth/internal/middleware"
	"github.com/go-chi/chi/v5"
)

// keyReadTimeout bounds one read of the key table.
const keyReadTimeout = 3 * time.Second

// keyRevoked reports whether the api key that made the token is on record as
// revoked (EXC-1221). A token no key made is not asked about.
func (h *AuthHandler) keyRevoked(r *http.Request, claims *auth.Claims) (bool, error) {
	if claims.KeyID == 0 {
		return false, nil
	}
	ctx, cancel := context.WithTimeout(r.Context(), keyReadTimeout)
	defer cancel()
	db, err := h.poolMgr.GetStore(ctx, chi.URLParam(r, "orgSlug"), claims.ProjectID)
	if err != nil {
		return false, err
	}
	return db.APIKeyRevoked(ctx, claims.KeyID)
}

// requireLiveKey refuses the token of a revoked api key on the routes here that
// a secret-key token may use: the most powerful ones it reaches.
func (h *AuthHandler) requireLiveKey(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		claims := middleware.ClaimsFromContext(r.Context())
		if claims == nil || claims.ProjectID != projectKey(r) {
			next.ServeHTTP(w, r)
			return
		}
		revoked, err := h.keyRevoked(r, claims)
		if err != nil {
			writePoolFailure(w, err)
			return
		}
		if revoked {
			httpError(w, "invalid or expired token", http.StatusUnauthorized)
			return
		}
		next.ServeHTTP(w, r)
	})
}
