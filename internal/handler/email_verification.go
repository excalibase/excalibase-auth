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

	"github.com/excalibase/auth/internal/domain"
	"github.com/excalibase/auth/internal/email"
	"github.com/excalibase/auth/internal/store"
	"github.com/excalibase/auth/internal/token"
	"github.com/go-chi/chi/v5"
)

const (
	// verificationTTL is how long a verification link stays usable.
	verificationTTL = 24 * time.Hour
	// resendVerificationLimit caps verification resends per address per hour.
	resendVerificationLimit  = 3
	resendVerificationWindow = time.Hour
)

var (
	errEmailNotVerified = errors.New("email_not_verified")
	errEmailRequired    = errors.New("email is required")
	errTooManyRequests  = errors.New("too_many_requests")
)

// verifyEmailRequest is the POST body form of the verification link. The GET
// form carries the same token in the query string.
type verifyEmailRequest struct {
	Token string `json:"token"`
}

// projectSettings is the subset of provisioning's project info that shapes the
// verification flow.
type projectSettings struct {
	requireEmailVerification bool
	siteURL                  string
}

// settingsFor reads the project's verification settings. When provisioning
// cannot be reached it serves the last copy read, however old: a stale "on" is
// safe, and so is a stale "off" that the project once chose. With no copy at
// all it is an error, never the permissive default, so an outage cannot turn
// verification off. The returned settings carry the default site URL even then.
func (h *AuthHandler) settingsFor(ctx context.Context, projectID string) (projectSettings, error) {
	settings := projectSettings{siteURL: h.siteURL}
	info, err := h.poolMgr.GetProjectInfo(ctx, projectID)
	if err != nil {
		cached, ok := h.poolMgr.CachedProjectInfo(projectID)
		if !ok {
			return settings, err
		}
		info = cached
	}
	settings.requireEmailVerification = info.RequireEmailVerification
	if own := normalizeSiteURL(info.SiteURL); own != "" {
		settings.siteURL = own
	}
	return settings, nil
}

// siteURLFor is the address mailed links point at. It decides no access, so an
// unreadable control plane leaves the operator's default site URL.
func (h *AuthHandler) siteURLFor(ctx context.Context, projectID string) string {
	settings, _ := h.settingsFor(ctx, projectID)
	return settings.siteURL
}

// verificationLink builds the address the user clicks. The token is a query
// parameter, so it must be escaped even though our own alphabet is URL-safe.
func verificationLink(siteURL, plaintext string) string {
	return siteURL + "/verify?token=" + url.QueryEscape(plaintext)
}

// sendVerification mints a fresh single-use token and mails the link. Failures
// are logged and swallowed: a mail outage must not fail a registration that has
// already been committed, and the user can always ask for a resend.
//
// confirmsPassword marks a link minted by the sign-up that set the current
// password; any other link proves only the address.
//
// Neither the address nor the token is ever logged.
func (h *AuthHandler) sendVerification(ctx context.Context, db store.Store, projectID string, userID int64, address, siteURL string, confirmsPassword bool) {
	if siteURL == "" {
		log.Printf("auth.verification.no_site_url project=%s userId=%d: not sent, set the project's site URL", safeLog(projectID), userID)
		return
	}
	plaintext, err := emailVerificationTokens.issue(ctx, db, userID, verificationTTL, confirmsPassword)
	if err != nil {
		log.Printf("auth.verification.issue_failed project=%s userId=%d", safeLog(projectID), userID)
		return
	}

	msg := email.Message{
		ProjectID: projectID,
		To:        address,
		Template:  email.TemplateVerifyEmail,
		Data: map[string]string{
			"userEmail":   address,
			"verifyUrl":   verificationLink(siteURL, plaintext),
			"expiresHour": strconv.Itoa(int(verificationTTL.Hours())),
		},
	}
	if err := h.sendMail(ctx, msg); err != nil {
		log.Printf("auth.verification.send_failed project=%s userId=%d err=%v", safeLog(projectID), userID, err)
	}
}

// VerifyEmail redeems a verification token. Served on both GET (the link in the
// email) and POST (a front end that posts the token itself).
//
// Verifying ends every session the account had. A link that proves only the
// address also disables the stored password, which someone else may have set,
// and mails a reset link; the answer then carries passwordResetRequired.
func (h *AuthHandler) VerifyEmail(w http.ResponseWriter, r *http.Request) {
	projectID := projectKey(r)

	plaintext := r.URL.Query().Get("token")
	if plaintext == "" && r.Method == http.MethodPost {
		var req verifyEmailRequest
		json.NewDecoder(r.Body).Decode(&req)
		plaintext = req.Token
	}

	db, err := h.poolMgr.GetStore(r.Context(), chi.URLParam(r, "orgSlug"), projectID)
	if err != nil {
		writePoolFailure(w, err)
		return
	}

	redeemed, err := redeemVerification(r.Context(), db, plaintext)
	if err != nil {
		httpError(w, errTokenNotRedeemable.Error(), 400)
		return
	}
	address, err := markVerified(r.Context(), db, redeemed)
	if err != nil {
		writeStoreOutageOr(w, err, "failed to verify email")
		return
	}

	log.Printf("auth.verification.confirmed project=%s userId=%d", safeLog(projectID), redeemed.userID)
	if redeemed.confirmsPassword {
		writeJSON(w, map[string]interface{}{"verified": true})
		return
	}
	h.mailPasswordReset(r.Context(), db, projectID, redeemed.userID, address)
	writeJSON(w, map[string]interface{}{"verified": true, "passwordResetRequired": true})
}

// unprovenHashMarker is stored in place of a hash nobody proved; it never parses
// as argon2id, so every password check against it fails.
const unprovenHashMarker = "!reset-required"

type redeemedVerification struct {
	userID           int64
	confirmsPassword bool
}

// redeemVerification consumes a live link and reports what it proves.
func redeemVerification(ctx context.Context, db store.Store, plaintext string) (redeemedVerification, error) {
	found, err := emailVerificationTokens.lookup(ctx, db, plaintext)
	if err != nil {
		return redeemedVerification{}, err
	}
	if err := emailVerificationTokens.claim(ctx, db, found.RowID); err != nil {
		return redeemedVerification{}, err
	}
	return redeemedVerification{userID: found.UserID, confirmsPassword: found.ConfirmsPassword}, nil
}

// markVerified records the proof, revokes every refresh token, and disables a
// password the link did not prove, all at once. It returns the address.
func markVerified(ctx context.Context, db store.Store, redeemed redeemedVerification) (string, error) {
	return db.MarkVerified(ctx, redeemed.userID, redeemed.confirmsPassword, unprovenHashMarker)
}

// ResendVerification re-sends the verification link. It answers 200 for every
// address so it cannot be used to discover which accounts exist, and is capped
// per address so it cannot be used to mail-bomb one.
func (h *AuthHandler) ResendVerification(w http.ResponseWriter, r *http.Request) {
	projectID := projectKey(r)

	var req domain.LoginRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		httpError(w, "invalid request", 400)
		return
	}
	if req.Email == "" {
		httpError(w, errEmailRequired.Error(), 400)
		return
	}

	// Key on a hash so no address is held in process memory by the limiter.
	if !h.resendThrottle.Allow(token.Hash(projectID + "|" + req.Email)) {
		httpError(w, errTooManyRequests.Error(), 429)
		return
	}

	if h.siteURLFor(r.Context(), projectID) == "" {
		writeSiteURLRequired(w, projectID)
		return
	}

	h.resendVerificationFor(r, projectID, req.Email)
	writeJSON(w, map[string]interface{}{"message": verificationSentMessage})
}

// resendVerificationFor mails a fresh link when the address belongs to an
// existing, still-unverified account. It reports nothing back to the caller:
// every outcome must look identical from outside.
func (h *AuthHandler) resendVerificationFor(r *http.Request, projectID, address string) {
	db, err := h.poolMgr.GetStore(r.Context(), chi.URLParam(r, "orgSlug"), projectID)
	if err != nil {
		return
	}

	account, err := db.AccountByEmail(r.Context(), address)
	if err != nil || account.EmailVerified {
		return
	}

	h.sendVerification(r.Context(), db, projectID, account.ID, address, h.siteURLFor(r.Context(), projectID), false)
}
