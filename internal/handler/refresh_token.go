package handler

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"log"
	"net/http"
	"time"

	"github.com/excalibase/auth/internal/domain"
	"github.com/excalibase/auth/internal/store"
	"github.com/excalibase/auth/internal/token"
	"github.com/google/uuid"
)

var errRefreshTokenStore = errors.New("failed to store refresh token")

// newRefreshSession starts one login: every token rotated from it shares the
// family, the expiry and the sign-in time, so rotation can neither outlive the
// login, hide a replay nor make the sign-in look recent.
// method is how the user signed in: the session's first AMR entry, at AAL1.
func (h *AuthHandler) newRefreshSession(method string) store.RefreshSession {
	now := time.Now()
	return store.RefreshSession{
		FamilyID: uuid.New(),
		Expiry:   now.Add(time.Duration(h.refreshExp) * time.Second),
		AuthTime: now,
		AAL:      store.AAL1,
		AMR:      []string{method},
	}
}

// storeRefreshToken mints a token in the session and persists only its hash.
func storeRefreshToken(ctx context.Context, db store.Store, userID int64, session store.RefreshSession) (string, error) {
	plaintext, hash, err := token.New()
	if err != nil {
		return "", err
	}
	if err := db.InsertRefreshToken(ctx, hash, userID, session); err != nil {
		return "", err
	}
	return plaintext, nil
}

// refreshReuseWindow is how long after a rotation the rotated token is still
// answered with the same successor: two tabs refreshing together, or an answer
// that was lost on the way. A copy of a token presented inside it gets the
// session too; the theft is then caught at a later rotation.
const refreshReuseWindow = 10 * time.Second

const successorPurpose = "refresh successor"

// successorsOf are the tokens a rotation of presented can have issued, one per
// held signing key, the current key's first. Drawing the successor from the
// presented token lets every replica answer a repeat with it while only
// hashes are stored; without the key it cannot be worked out.
func (h *AuthHandler) successorsOf(presented string) ([]string, error) {
	keys, err := h.jwtService.DerivedKeys(successorPurpose)
	if err != nil {
		return nil, err
	}
	successors := make([]string, 0, len(keys))
	for _, key := range keys {
		mac := hmac.New(sha256.New, key)
		mac.Write([]byte(presented))
		successors = append(successors, base64.RawURLEncoding.EncodeToString(mac.Sum(nil)))
	}
	if len(successors) == 0 {
		return nil, errors.New("no signing key to derive from")
	}
	return successors, nil
}

// repeatedRefresh answers a token that was rotated a moment ago with the
// successor that rotation issued, as long as nothing has used or ended it.
// store.ErrNotFound means this is no such repeat.
func (h *AuthHandler) repeatedRefresh(r *http.Request, db store.Store, projectID string, successors []string) (*domain.AuthResponse, error) {
	ctx := r.Context()
	for _, successor := range successors {
		userID, session, err := db.LiveSuccessor(ctx, token.Hash(successor), refreshReuseWindow)
		if errors.Is(err, store.ErrNotFound) {
			continue
		}
		if err != nil {
			return nil, err
		}
		account, err := db.AccountByID(ctx, userID)
		if err != nil {
			return nil, err
		}
		roles, err := h.refreshAllowed(ctx, projectID, account)
		if err != nil {
			return nil, err
		}
		claims, err := h.accessClaims(r, projectID, userInfoOf(account), roles, account.EmailVerified)
		if err != nil {
			status, refusal := sessionFailure(err)
			return nil, refreshRefusal{status: status, err: refusal}
		}
		return h.signSession(r, projectID, claims, userInfoOf(account), successor, session)
	}
	return nil, store.ErrNotFound
}

// deadRefresh answers a token the rotation found no live row for.
func (h *AuthHandler) deadRefresh(r *http.Request, db store.Store, projectID, hash string, successors []string) (*domain.AuthResponse, int, error) {
	resp, err := h.repeatedRefresh(r, db, projectID, successors)
	var refusal refreshRefusal
	switch {
	case err == nil:
		return resp, http.StatusOK, nil
	case errors.As(err, &refusal):
		return nil, refusal.status, refusal.err
	case !errors.Is(err, store.ErrNotFound):
		status, failure := storeFailure(err, http.StatusInternalServerError, errRefreshTokenStore)
		return nil, status, failure
	}
	status, rejection := rejectDeadRefreshToken(r.Context(), db, hash)
	return nil, status, rejection
}

// rejectDeadRefreshToken explains why a token could not be consumed. A revoked
// token being presented again means it leaked, so its whole family is revoked.
func rejectDeadRefreshToken(ctx context.Context, db store.Store, hash string) (int, error) {
	state, err := db.RefreshTokenState(ctx, hash)
	if errors.Is(err, store.ErrNotFound) {
		return 401, errInvalidRefreshToken
	}
	if err != nil {
		return storeFailure(err, 500, errRefreshTokenStore)
	}
	if !state.Revoked {
		return 401, errRefreshTokenExpired
	}
	if err := db.RevokeRefreshFamily(ctx, state.FamilyID); err != nil {
		return storeFailure(err, 500, errRefreshTokenStore)
	}
	log.Printf("auth.refresh.reuse family=%s revoked", state.FamilyID)
	return 401, errRefreshTokenRevoked
}
