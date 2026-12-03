package handler

import (
	"encoding/json"
	"log"
	"net/http"
)

const (
	headerCacheControl = "Cache-Control"
	// jwksCacheControl keeps a retired key out of a verifier's or a CDN's hands within seconds (EXC-17).
	jwksCacheControl = "public, max-age=30"
)

// JWKS serves the public half of the token-signing key; it carries no
// private material and needs no credential.
func (h *AuthHandler) JWKS(w http.ResponseWriter, _ *http.Request) {
	if !h.jwtService.KeysFresh() {
		w.Header().Set(headerCacheControl, "no-store")
		httpError(w, "signing keys are stale", http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set(headerCacheControl, jwksCacheControl)
	if err := json.NewEncoder(w).Encode(h.jwtService.PublicKeyJWKS()); err != nil {
		log.Printf("write jwks: %v", err)
	}
}
