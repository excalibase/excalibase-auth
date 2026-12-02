//go:build e2e

package e2e

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

const (
	rotationProject = "my-app"
	rotationPath    = "/auth/test-org/my-app"
)

type jwkSet struct {
	Keys []struct {
		Kid string `json:"kid"`
	} `json:"keys"`
}

func publishedKids(t *testing.T) map[string]bool {
	t.Helper()
	resp, err := http.Get(authServerURL + "/.well-known/jwks.json")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var set jwkSet
	if err := json.NewDecoder(resp.Body).Decode(&set); err != nil {
		t.Fatal(err)
	}
	kids := map[string]bool{}
	for _, key := range set.Keys {
		kids[key.Kid] = true
	}
	return kids
}

func accessClaims() jwt.MapClaims {
	return jwt.MapClaims{
		"iss": "excalibase", "sub": "rot@example.com", "userId": 1, "projectId": rotationProject,
		"role": "user", "token_use": "access", "aud": []string{"excalibase:" + rotationProject},
		"iat": time.Now().Unix(), "exp": time.Now().Add(time.Hour).Unix(),
	}
}

func signWith(t *testing.T, key *ecdsa.PrivateKey, kid string) string {
	t.Helper()
	token := jwt.NewWithClaims(jwt.SigningMethodES256, accessClaims())
	if kid != "" {
		token.Header["kid"] = kid
	}
	signed, err := token.SignedString(key)
	if err != nil {
		t.Fatal(err)
	}
	return signed
}

func validates(t *testing.T, token string) bool {
	t.Helper()
	resp := post(t, rotationPath+"/validate", map[string]string{"token": token})
	assertStatus(t, resp, 200)
	return decode(t, resp)["valid"] == true
}

// Login signs with the ring's current key under its thumbprint kid, the JWKS lists every key in the ring,
// and a token the previous key signed still validates while a stranger's does not.
func TestE2E_KeyRingSignsWithAKidAndVerifiesThePreviousKey(t *testing.T) {
	post(t, rotationPath+"/register", map[string]string{
		"email": "rot@example.com", "password": "Pass1234", "fullName": "Rot",
	}).Body.Close()
	resp := post(t, rotationPath+"/login", map[string]string{"email": "rot@example.com", "password": "Pass1234"})
	assertStatus(t, resp, 200)
	access := decode(t, resp)["accessToken"].(string)

	parsed, _, err := jwt.NewParser().ParseUnverified(access, jwt.MapClaims{})
	if err != nil {
		t.Fatal(err)
	}
	kid, _ := parsed.Header["kid"].(string)
	kids := publishedKids(t)
	if kid == "" || !kids[kid] || len(kids) != 2 {
		t.Fatalf("login kid %q, published %v: want the kid among exactly the current and previous keys", kid, kids)
	}
	if !validates(t, access) {
		t.Fatal("a freshly issued token must validate")
	}

	previousKID := ""
	for published := range kids {
		if published != kid {
			previousKID = published
		}
	}
	if !validates(t, signWith(t, previousKey, previousKID)) {
		t.Fatal("a token the previous key signed must still validate")
	}
	if !validates(t, signWith(t, previousKey, "")) {
		t.Fatal("a token with no kid must verify against every published key")
	}

	stranger, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if validates(t, signWith(t, stranger, previousKID)) {
		t.Fatal("a stranger's key under a published kid must not validate")
	}
	if validates(t, signWith(t, previousKey, "not-a-published-kid")) {
		t.Fatal("an unpublished kid must not validate")
	}
}

func newKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func eventually(t *testing.T, what string, condition func() bool) {
	t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		if condition() {
			return
		}
		time.Sleep(200 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

func loginKid(t *testing.T, email string) (token, kid string) {
	t.Helper()
	resp := post(t, rotationPath+"/login", map[string]string{"email": email, "password": "Pass1234"})
	assertStatus(t, resp, 200)
	token = decode(t, resp)["accessToken"].(string)
	parsed, _, err := jwt.NewParser().ParseUnverified(token, jwt.MapClaims{})
	if err != nil {
		t.Fatal(err)
	}
	kid, _ = parsed.Header["kid"].(string)
	return token, kid
}

// A whole rotation as the control plane writes it to the vault: stage publishes a key without signing,
// promote makes it sign and keeps the old one to verify, retire drops the old one. Auth is never restarted.
func TestE2E_StagePromoteRetireReachesAuthWithoutARestart(t *testing.T) {
	post(t, rotationPath+"/register", map[string]string{
		"email": "rotating@example.com", "password": "Pass1234", "fullName": "Rotating",
	}).Body.Close()
	servedRing.set(currentKey, nil, previousKey)
	eventually(t, "the starting ring", func() bool { return len(publishedKids(t)) == 2 })
	oldToken, oldKid := loginKid(t, "rotating@example.com")

	staged := newKey(t)
	servedRing.set(currentKey, staged, previousKey)
	eventually(t, "the staged key to be published", func() bool { return len(publishedKids(t)) == 3 })
	if _, kid := loginKid(t, "rotating@example.com"); kid != oldKid {
		t.Fatalf("a staged key must not sign: kid %s, want %s", kid, oldKid)
	}

	servedRing.set(staged, nil, currentKey)
	var newKid string
	eventually(t, "the staged key to sign", func() bool {
		_, newKid = loginKid(t, "rotating@example.com")
		return newKid != oldKid
	})
	if !validates(t, oldToken) {
		t.Fatal("a token signed before the promote must still validate")
	}
	if !publishedKids(t)[oldKid] || !publishedKids(t)[newKid] {
		t.Fatalf("both keys must be published after the promote: %v", publishedKids(t))
	}

	servedRing.set(staged, nil, nil)
	eventually(t, "the old key to be retired", func() bool { return !publishedKids(t)[oldKid] })
	if validates(t, oldToken) {
		t.Fatal("a token signed by the retired key must stop validating")
	}
	if tokenNow, kid := loginKid(t, "rotating@example.com"); kid != newKid || !validates(t, tokenNow) {
		t.Fatalf("login after the retire: kid %s want %s", kid, newKid)
	}
	currentKey = staged
	servedRing.set(currentKey, nil, previousKey)
}
