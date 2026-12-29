package handler

import (
	"context"
	"net/http"

	"github.com/excalibase/auth/internal/auth"
	"github.com/excalibase/auth/internal/middleware"
	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
)

// sessionEnded reports whether the sign-in that made the token is over: signed
// out, reset, or its account gone. A token with no session id (an api key, the
// control plane, an older release) is not asked about.
func (h *AuthHandler) sessionEnded(r *http.Request, claims *auth.Claims) (bool, error) {
	if claims.SessionID == "" {
		return false, nil
	}
	family, err := uuid.Parse(claims.SessionID)
	if err != nil {
		return true, nil
	}
	ctx, cancel := context.WithTimeout(r.Context(), keyReadTimeout)
	defer cancel()
	db, err := h.poolMgr.GetStore(ctx, chi.URLParam(r, "orgSlug"), claims.ProjectID)
	if err != nil {
		return false, err
	}
	live, err := db.SessionLive(ctx, family)
	return err == nil && !live, err
}

// requireLiveSession refuses the access token of an ended sign-in. A token of
// another project is left to the answer that route gives one.
func (h *AuthHandler) requireLiveSession(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		claims := middleware.ClaimsFromContext(r.Context())
		if claims == nil || claims.ProjectID != projectKey(r) {
			next.ServeHTTP(w, r)
			return
		}
		ended, err := h.sessionEnded(r, claims)
		if err != nil {
			writePoolFailure(w, err)
			return
		}
		if ended {
			httpError(w, "invalid or expired token", http.StatusUnauthorized)
			return
		}
		next.ServeHTTP(w, r)
	})
}
