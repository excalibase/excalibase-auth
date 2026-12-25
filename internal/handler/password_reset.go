package handler

import (
	"context"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"net/url"
	"strconv"
	"time"

	"github.com/excalibase/auth/internal/email"
	"github.com/excalibase/auth/internal/ratelimit"
	"github.com/excalibase/auth/internal/store"
	"github.com/excalibase/auth/internal/token"
	"github.com/go-chi/chi/v5"
)

const (
	// resetTTL keeps a reset link usable for an hour — long enough to reach the
	// inbox, short enough that a leaked link mostly ages out on its own.
	resetTTL = time.Hour
	// forgotPasswordLimit caps reset requests per hour, counted separately per
	// address and per client IP.
	forgotPasswordLimit  = 3
	forgotPasswordWindow = time.Hour
	// resetSentMessage is the single answer /forgot-password gives every caller.
	resetSentMessage = "If the account exists, a password reset email has been sent"
)

var (
	errResetTokenNeeded = errors.New("token is required")
)

type forgotPasswordRequest struct {
	Email string `json:"email"`
}

type resetPasswordRequest struct {
	Token       string `json:"token"`
	NewPassword string `json:"newPassword"`
}

func resetLink(siteURL, plaintext string) string {
	return siteURL + "/reset-password?token=" + url.QueryEscape(plaintext)
}

// ForgotPassword starts a password reset. It answers 200 for every address —
// existing or not, verified or not — so it reveals nothing about who has an
// account, and it is capped per address and per client IP so it can be used
// neither to mail-bomb one inbox nor to sweep many.
func (h *AuthHandler) ForgotPassword(w http.ResponseWriter, r *http.Request) {
	projectID := projectKey(r)

	var req forgotPasswordRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		httpError(w, "invalid request", 400)
		return
	}
	if req.Email == "" {
		httpError(w, errEmailRequired.Error(), 400)
		return
	}

	// Counted before the lookup so throttling behaves identically for addresses
	// that exist and addresses that don't; the client first, then the address.
	addressKey := token.Hash(projectID + "|address|" + store.AddressKey(req.Email))
	if !h.forgotThrottle.Allow(h.clientKey(r, projectID)) || !h.forgotThrottle.Allow(addressKey) {
		httpError(w, errTooManyRequests.Error(), 429)
		return
	}

	if h.siteURLFor(r.Context(), projectID) == "" {
		writeSiteURLRequired(w, projectID)
		return
	}

	db, account, err := h.mailableAccount(r, projectID, req.Email)
	if err != nil {
		writePoolFailure(w, err)
		return
	}
	if db != nil {
		h.afterAnswer(r.Context(), func(ctx context.Context) {
			h.mailPasswordReset(ctx, db, projectID, account.ID, account.Email)
		})
	}
	writeJSON(w, map[string]interface{}{"message": resetSentMessage})
}

// clientKey is the throttle key of the calling client on one project.
func (h *AuthHandler) clientKey(r *http.Request, projectID string) string {
	return token.Hash(projectID + "|ip|" + ratelimit.ClientKey(ratelimit.ClientIP(r, h.trustedProxies)))
}

// afterAnswer runs a mail step once the request is answered.
func (h *AuthHandler) afterAnswer(ctx context.Context, step func(context.Context)) {
	detached := context.WithoutCancel(ctx)
	h.dispatchMail(func() {
		stepCtx, cancel := context.WithTimeout(detached, otpMailTimeout)
		defer cancel()
		step(stepCtx)
	})
}

// mailableAccount finds who a mail is for. An error means the project database
// could not be asked, which every address hears alike; a nil store with no
// error means there is nobody to mail.
func (h *AuthHandler) mailableAccount(r *http.Request, projectID, address string) (store.Store, store.Account, error) {
	db, err := h.poolMgr.GetStore(r.Context(), chi.URLParam(r, "orgSlug"), projectID)
	if err != nil {
		return nil, store.Account{}, err
	}
	account, err := db.AccountByEmail(r.Context(), address)
	if store.IsOutage(err) {
		return nil, store.Account{}, err
	}
	if err != nil {
		return nil, store.Account{}, nil
	}
	return db, account, nil
}

// mailPasswordReset mints a reset link and mails it. issue invalidates anything
// outstanding, so the newest link is the only live one and an older leaked link
// stops working.
func (h *AuthHandler) mailPasswordReset(ctx context.Context, db store.Store, projectID string, userID int64, address string) {
	siteURL := h.siteURLFor(ctx, projectID)
	if siteURL == "" {
		log.Printf("auth.reset.no_site_url project=%s userId=%d: not sent, set the project's site URL", safeLog(projectID), userID)
		return
	}
	plaintext, err := passwordResetTokens.issue(ctx, db, userID, resetTTL, false)
	if err != nil {
		log.Printf("auth.reset.issue_failed project=%s userId=%d", safeLog(projectID), userID)
		return
	}

	msg := email.Message{
		ProjectID: projectID,
		To:        address,
		Template:  email.TemplatePasswordReset,
		Data: map[string]string{
			"userEmail":  address,
			"resetUrl":   resetLink(siteURL, plaintext),
			"expiresMin": strconv.Itoa(int(resetTTL.Minutes())),
		},
	}
	if err := h.sendMail(ctx, msg); err != nil {
		log.Printf("auth.reset.send_failed project=%s userId=%d err=%v", safeLog(projectID), userID, err)
	}
}

// ResetPassword redeems a reset token and sets a new password. Every session
// the account had is revoked: a reset is the remedy for a compromised account,
// so it has to end whatever access an attacker already holds.
func (h *AuthHandler) ResetPassword(w http.ResponseWriter, r *http.Request) {
	projectID := projectKey(r)

	var req resetPasswordRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		httpError(w, "invalid request", 400)
		return
	}
	if req.Token == "" {
		httpError(w, errResetTokenNeeded.Error(), 400)
		return
	}
	// Checked before the token is redeemed so a rejected password does not
	// burn the user's only link.
	if err := validatePassword(req.NewPassword); err != nil {
		httpError(w, err.Error(), 400)
		return
	}

	db, err := h.poolMgr.GetStore(r.Context(), chi.URLParam(r, "orgSlug"), projectID)
	if err != nil {
		writePoolFailure(w, err)
		return
	}

	// Peeked, not consumed: an unknown link costs no hash, and a hash refused
	// for capacity leaves the link usable.
	if _, err := passwordResetTokens.peek(r.Context(), db, req.Token); err != nil {
		writeRedeemFailure(w, err)
		return
	}
	hash, err := h.hasher.Hash(r.Context(), req.NewPassword)
	if err != nil {
		writeHashFailure(w, r, err)
		return
	}
	found, err := passwordResetTokens.lookup(r.Context(), db, req.Token)
	if err != nil {
		writeRedeemFailure(w, err)
		return
	}
	// The link is spent only together with the new password.
	claimed, err := db.ResetPasswordByLink(r.Context(), found.RowID, found.UserID, hash)
	if err != nil {
		writeStoreOutageOr(w, err, "failed to reset password")
		return
	}
	if !claimed {
		writeRedeemFailure(w, errTokenNotRedeemable)
		return
	}

	log.Printf("auth.reset.completed project=%s userId=%d", safeLog(projectID), found.UserID)
	writeJSON(w, map[string]interface{}{"message": "Password has been reset"})
}
