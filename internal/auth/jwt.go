package auth

import (
	"fmt"
	"sync/atomic"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

// JWK represents a single JSON Web Key for an EC public key.
type JWK struct {
	Kty string `json:"kty"`
	Crv string `json:"crv"`
	X   string `json:"x"`
	Y   string `json:"y"`
	Use string `json:"use"`
	Alg string `json:"alg"`
	Kid string `json:"kid"`
}

// JWKS represents a JSON Web Key Set.
type JWKS struct {
	Keys []JWK `json:"keys"`
}

// DefaultAudiencePrefix is prepended to the projectId to form the `aud` entry
// every token carries. Overridable via AUTH_AUD_PREFIX so a deployment can
// namespace its audiences without a code change.
const DefaultAudiencePrefix = "excalibase:"

// Token use values carried in the `token_use` claim. Resource servers accept
// only TokenUseAccess on API calls, so a refresh credential can never be
// replayed as an access token.
const (
	TokenUseAccess  = "access"
	TokenUseRefresh = "refresh"
	// TokenUseKeyAdmin marks the short token the control plane signs to
	// manage a project's api keys on a developer's behalf. It is accepted by
	// the api-key routes only.
	TokenUseKeyAdmin = "key_admin"
	// TokenUseUserAdmin marks the short token the control plane signs to
	// manage a project's end-user roles for a platform user named in `actor`.
	// It is accepted by the user routes only.
	TokenUseUserAdmin = "user_admin"
)

// sessionClaim names the sign-in a user's access token belongs to. Only auth
// sets it, so a custom claim never takes the name.
const sessionClaim = "session_id"

// keyAdminAudiencePrefix is deliberately not the engine's "excalibase:"
// prefix, so the engine's audience check refuses a key-admin token.
const keyAdminAudiencePrefix = "excalibase-auth:"

// MaxKeyAdminLifetime bounds a key-admin or user-admin token; the control
// plane signs one per request.
const MaxKeyAdminLifetime = 60 * time.Second

// KeyAdminAudience is the only audience a key-admin token for projectID may carry.
func KeyAdminAudience(projectID string) string {
	return keyAdminAudiencePrefix + projectID
}

// IsAccess reports whether the claims are an access token: token_use
// "access", or absent on tokens minted before the claim existed.
func (c *Claims) IsAccess() bool {
	return c.TokenUse == "" || c.TokenUse == TokenUseAccess
}

type Claims struct {
	Sub         string `json:"sub"`
	UserID      int64  `json:"userId,omitempty"` // zero, and the claim omitted, for api-key tokens
	ProjectID   string `json:"projectId"`        // opaque project ref minted by provisioning (e.g. "proj_a3k9fx7b2k")
	OrgSlug     string `json:"orgSlug"`
	ProjectName string `json:"projectName"` // display name (user-typed, e.g. "blog")
	OrgName     string `json:"orgName"`     // display name (e.g. "Acme Corp")
	Role        string `json:"role"`
	// AllowedRoles lists the roles the token may act as; it contains Role.
	AllowedRoles []string `json:"allowed_roles"`
	// Scope distinguishes credential origin: "authenticated" (password login),
	// "public" (publishable api key, browser-safe), or "service" (secret api key,
	// server-side only). Empty for legacy password flows that don't set it.
	Scope string `json:"scope,omitempty"`
	// KeyID points back to auth.api_keys.id when this token was minted via an
	// api-key grant. Zero for password / refresh grants.
	KeyID int64 `json:"keyId,omitempty"`
	// Audience is the `aud` claim, always emitted as an array holding a single
	// project-scoped entry ("<prefix><projectId>"). Populated by Sign from
	// ProjectID; read back by Verify.
	Audience []string `json:"aud"`
	// SessionID is the sign-in the token belongs to (the refresh family);
	// empty for api-key and control-plane tokens.
	SessionID string `json:"session_id,omitempty"`
	// TokenUse separates access credentials from refresh credentials.
	TokenUse string `json:"token_use"`
	// EmailVerified mirrors auth.users.email_verified so resource servers can
	// gate on it without a round trip to the auth service.
	EmailVerified bool `json:"email_verified"`
	// Actor is the platform user a user-admin token acts for.
	Actor string `json:"actor,omitempty"`
	// AuthTime is when the end user signed in (unix seconds), kept across
	// refreshes; zero when unknown.
	AuthTime int64 `json:"auth_time,omitempty"`
	// Email is the account's address, omitted when it has none.
	Email string `json:"email,omitempty"`
	// IsGuest is emitted only when set: true for a guest account.
	IsGuest *bool `json:"is_guest,omitempty"`
	// Custom are the claims a custom_access_token hook added; Sign never lets
	// one replace a claim of its own.
	Custom map[string]any `json:"-"`
	// AAL is the session's assurance level ("aal1" or "aal2") and AMR the
	// methods that reached it; both are emitted only while MFA is on.
	AAL string   `json:"aal,omitempty"`
	AMR []string `json:"amr,omitempty"`
	// IssuedAt and ExpiresAt are read back by Verify (unix seconds).
	IssuedAt  int64 `json:"-"`
	ExpiresAt int64 `json:"-"`
}

type JWTService struct {
	ring atomic.Pointer[keyRing]
	// loadedAt is when the held keys were last confirmed against the control plane. It keeps the monotonic
	// reading, so a step of the wall clock cannot stretch the bound.
	loadedAt atomic.Pointer[time.Time]
	// maxKeyAge is how long held keys are trusted without a reload; zero means no bound.
	maxKeyAge  time.Duration
	now        func() time.Time
	issuer     string
	audPrefix  string
	expSeconds int
}

func NewJWTService(privateKeyPEM string, issuer string, expSeconds int) (*JWTService, error) {
	ring, err := buildKeyRing(KeySet{Current: KeyMaterial{PrivatePEM: privateKeyPEM}})
	if err != nil {
		return nil, err
	}
	svc := &JWTService{issuer: issuer, audPrefix: DefaultAudiencePrefix, expSeconds: expSeconds, now: time.Now}
	svc.ring.Store(ring)
	svc.markLoaded()
	return svc, nil
}

// SetAudiencePrefix overrides the prefix used to build the `aud` claim. An
// empty prefix is ignored so a blank AUTH_AUD_PREFIX can never mint tokens
// whose audience is a bare projectId.
func (s *JWTService) SetAudiencePrefix(prefix string) {
	if prefix != "" {
		s.audPrefix = prefix
	}
}

// TTL is the access-token lifetime in seconds that Sign stamps into `exp`.
func (s *JWTService) TTL() int {
	return s.expSeconds
}

// AudienceFor returns the `aud` entry a token for projectID must carry.
func (s *JWTService) AudienceFor(projectID string) string {
	return s.audPrefix + projectID
}

func (s *JWTService) Sign(claims Claims) (string, error) {
	now := time.Now()
	mc := s.claimsMap(claims)
	mc["iat"] = now.Unix()
	mc["exp"] = now.Add(time.Duration(s.expSeconds) * time.Second).Unix()
	if claims.AuthTime != 0 {
		mc["auth_time"] = claims.AuthTime
	}
	for name, value := range claims.Custom {
		if _, own := mc[name]; !own && name != sessionClaim {
			mc[name] = value
		}
	}
	ring, err := s.freshRing()
	if err != nil {
		return "", err
	}
	signer := ring.signer
	token := jwt.NewWithClaims(jwt.SigningMethodES256, mc)
	token.Header["kid"] = signer.kid
	return token.SignedString(signer.private)
}

// PublicClaims are the claims Sign writes, without the times it stamps: what a
// custom_access_token hook is shown.
func (s *JWTService) PublicClaims(claims Claims) map[string]any {
	return s.claimsMap(claims)
}

func (s *JWTService) claimsMap(claims Claims) jwt.MapClaims {
	mc := jwt.MapClaims{
		"sub":           claims.Sub,
		"projectId":     claims.ProjectID,
		"orgSlug":       claims.OrgSlug,
		"projectName":   claims.ProjectName,
		"orgName":       claims.OrgName,
		"role":          claims.Role,
		"allowed_roles": allowedRolesClaim(claims.AllowedRoles),
		"iss":           s.issuer,
		// Array form so verifiers that expect the multi-valued `aud` shape
		// (RFC 7519 §4.1.3) need no special-casing.
		"aud":            []string{s.AudienceFor(claims.ProjectID)},
		"token_use":      TokenUseAccess,
		"email_verified": claims.EmailVerified,
	}
	// Optional claims — only emit when set so password-flow tokens stay
	// byte-for-byte identical to the pre-api-key behavior.
	if claims.SessionID != "" {
		mc[sessionClaim] = claims.SessionID
	}
	if claims.UserID != 0 {
		mc["userId"] = claims.UserID
	}
	if claims.Scope != "" {
		mc["scope"] = claims.Scope
	}
	if claims.KeyID != 0 {
		mc["keyId"] = claims.KeyID
	}
	if claims.Email != "" {
		mc["email"] = claims.Email
	}
	if claims.IsGuest != nil {
		mc["is_guest"] = *claims.IsGuest
	}
	if claims.AAL != "" {
		mc["aal"] = claims.AAL
		if len(claims.AMR) > 0 {
			mc["amr"] = claims.AMR
		}
	}
	return mc
}

// allowedRolesClaim keeps the claim an array even when no roles are set.
func allowedRolesClaim(roles []string) []string {
	if roles == nil {
		return []string{}
	}
	return roles
}

// PublicKeyJWKS returns the JWKS representation of every published EC public key.
func (s *JWTService) PublicKeyJWKS() JWKS {
	keys := s.ring.Load().all
	set := JWKS{Keys: make([]JWK, 0, len(keys))}
	for _, key := range keys {
		set.Keys = append(set.Keys, JWK{
			Kty: "EC",
			Crv: "P-256",
			X:   key.x,
			Y:   key.y,
			Use: "sig",
			Alg: "ES256",
			Kid: key.kid,
		})
	}
	return set
}

// audienceClaim normalises the `aud` claim, which RFC 7519 permits as either a
// single string or an array of strings, into a slice.
func audienceClaim(raw interface{}) []string {
	switch v := raw.(type) {
	case string:
		return []string{v}
	case []string:
		return v
	case []interface{}:
		return stringsClaim(v)
	default:
		return nil
	}
}

// stringsClaim reads a JSON array of strings, skipping non-string entries.
func stringsClaim(raw interface{}) []string {
	items, ok := raw.([]interface{})
	if !ok {
		return nil
	}
	out := make([]string, 0, len(items))
	for _, item := range items {
		if s, ok := item.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

func (s *JWTService) Verify(tokenString string) (*Claims, error) {
	// Pin ES256 explicitly via WithValidMethods — a bare *SigningMethodECDSA check
	// would also accept ES384/ES512, and this closes any alg-confusion ambiguity.
	ring, err := s.freshRing()
	if err != nil {
		return nil, err
	}
	token, err := jwt.Parse(tokenString, ring.keyfunc, jwt.WithValidMethods([]string{"ES256"}))
	if err != nil {
		return nil, fmt.Errorf("parse token: %w", err)
	}

	mapClaims, ok := token.Claims.(jwt.MapClaims)
	if !ok || !token.Valid {
		return nil, fmt.Errorf("invalid token claims")
	}

	// Issuer binding. Only enforced when an issuer is configured so deployments
	// that never set one keep their existing behavior. When configured, reject
	// any token whose `iss` claim doesn't match the service's issuer — this stops
	// tokens minted by a different issuer from being accepted here.
	if s.issuer != "" {
		iss, _ := mapClaims["iss"].(string)
		if iss != s.issuer {
			return nil, fmt.Errorf("invalid issuer")
		}
	}

	userID, _ := mapClaims["userId"].(float64)
	orgSlug, _ := mapClaims["orgSlug"].(string)
	projectName, _ := mapClaims["projectName"].(string)
	orgName, _ := mapClaims["orgName"].(string)
	sub, _ := mapClaims["sub"].(string)
	projectID, _ := mapClaims["projectId"].(string)
	role, _ := mapClaims["role"].(string)
	scope, _ := mapClaims["scope"].(string)
	keyID, _ := mapClaims["keyId"].(float64)
	tokenUse, _ := mapClaims["token_use"].(string)
	emailVerified, _ := mapClaims["email_verified"].(bool)
	actor, _ := mapClaims["actor"].(string)
	issuedAt, _ := mapClaims["iat"].(float64)
	expiresAt, _ := mapClaims["exp"].(float64)
	authTime, _ := mapClaims["auth_time"].(float64)
	email, _ := mapClaims["email"].(string)
	sessionID, _ := mapClaims[sessionClaim].(string)
	var isGuest *bool
	if guest, ok := mapClaims["is_guest"].(bool); ok {
		isGuest = &guest
	}
	aal, _ := mapClaims["aal"].(string)
	return &Claims{
		SessionID:     sessionID,
		AAL:           aal,
		AMR:           stringsClaim(mapClaims["amr"]),
		Email:         email,
		IsGuest:       isGuest,
		AuthTime:      int64(authTime),
		IssuedAt:      int64(issuedAt),
		ExpiresAt:     int64(expiresAt),
		Audience:      audienceClaim(mapClaims["aud"]),
		TokenUse:      tokenUse,
		EmailVerified: emailVerified,
		Sub:           sub,
		UserID:        int64(userID),
		ProjectID:     projectID,
		OrgSlug:       orgSlug,
		ProjectName:   projectName,
		OrgName:       orgName,
		Role:          role,
		AllowedRoles:  stringsClaim(mapClaims["allowed_roles"]),
		Scope:         scope,
		KeyID:         int64(keyID),
		Actor:         actor,
	}, nil
}
