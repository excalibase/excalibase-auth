//go:build e2e

package e2e

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

var (
	authServerURL string
	mockVault     *httptest.Server
	authProcess   *exec.Cmd
	previousKey   *ecdsa.PrivateKey
	currentKey    *ecdsa.PrivateKey
)

type ringEntry struct {
	Private string `json:"private"`
	Public  string `json:"public"`
}

func ringEntryFor(key *ecdsa.PrivateKey) *ringEntry {
	if key == nil {
		return nil
	}
	privDER, _ := x509.MarshalECPrivateKey(key)
	pubDER, _ := x509.MarshalPKIXPublicKey(&key.PublicKey)
	return &ringEntry{
		Private: string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: privDER})),
		Public:  string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER})),
	}
}

// ringState is the key ring the mock vault serves; a test changes it to drive a rotation.
type ringState struct {
	mu                        sync.Mutex
	current, staged, previous *ecdsa.PrivateKey
}

var servedRing ringState

func (r *ringState) set(current, staged, previous *ecdsa.PrivateKey) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.current, r.staged, r.previous = current, staged, previous
}

func (r *ringState) json() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	encoded, err := json.Marshal(map[string]*ringEntry{
		"current": ringEntryFor(r.current), "staged": ringEntryFor(r.staged), "previous": ringEntryFor(r.previous),
	})
	if err != nil {
		panic(err)
	}
	return string(encoded)
}

// TestMain starts real PG (docker-compose), mock vault, and real auth binary
func TestMain(m *testing.M) {
	// 1. Generate EC key for JWT signing
	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	privBytes, _ := x509.MarshalECPrivateKey(priv)
	privPEM := string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: privBytes}))
	// The vault serves a real ring: the key that signs and a previous key that only verifies (EXC-17).
	previousKey, _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	currentKey = priv
	servedRing.set(priv, nil, previousKey)

	// 2. Start mock vault (returns PG creds + signing key)
	mockVault = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.URL.Path == "/vault/secrets/pki/signing/ring":
			json.NewEncoder(w).Encode(map[string]string{"ring": servedRing.json()})
		case r.URL.Path == "/vault/secrets/pki/signing/private":
			json.NewEncoder(w).Encode(map[string]string{
				"key":       privPEM,
				"algorithm": "EC-P256",
			})
		case r.URL.Path == "/projects/my-app/info":
			json.NewEncoder(w).Encode(map[string]interface{}{"projectId": "my-app", "orgSlug": "test-org"})
		case r.URL.Path == "/projects/"+corsProject+"/info":
			json.NewEncoder(w).Encode(map[string]interface{}{
				"projectId":          corsProject,
				"orgSlug":            "default",
				"corsAllowedOrigins": []string{corsAppOrigin},
			})
		default:
			// Return PG credentials for any project
			json.NewEncoder(w).Encode(map[string]string{
				"host":     "localhost",
				"port":     "5433",
				"database": "auth_test",
				"username": "auth_admin",
				"password": "testpass123",
			})
		}
	}))

	// 3. Build auth binary
	fmt.Println("Building auth server...")
	tmpBin := os.TempDir() + "/excalibase-auth-e2e"
	gobin := "go"
	if v := os.Getenv("GO_BIN"); v != "" {
		gobin = v
	}
	build := exec.Command(gobin, "build", "-o", tmpBin, "./cmd/server/")
	build.Dir = findModuleRoot()
	if out, err := build.CombinedOutput(); err != nil {
		fmt.Printf("Build failed: %s\n%s\n", err, out)
		os.Exit(1)
	}

	// 4. Start auth server as subprocess
	fmt.Println("Starting auth server...")
	authProcess = exec.Command(tmpBin)
	authProcess.Env = append(os.Environ(),
		"PORT=24100",
		"PROVISIONING_URL="+mockVault.URL,
		"PROVISIONING_PAT=e2e-test-pat",
		"ACCESS_TTL=3600",
		// The e2e Postgres serves no TLS; auth requires it unless told otherwise (EXC-410).
		"TENANT_DB_SSLMODE=disable",
		// Pick up a rotation within a second instead of a minute.
		"SIGNING_KEY_RELOAD_SECONDS=1",
		"REFRESH_EXPIRATION=604800",
		// Every E2E request comes from 127.0.0.1; keep the limiter wired but
		// raise the budgets so the suite is not throttled by its own volume.
		"RATE_LIMIT_REGISTER_PER_IP=1000",
		"RATE_LIMIT_LOGIN_PER_IP=1000",
		"RATE_LIMIT_TOKEN_PER_IP=1000",
		"RATE_LIMIT_REGISTER_PER_PROJECT=1000",
		"RATE_LIMIT_LOGIN_FAILURES=1000",
	)
	authProcess.Stdout = os.Stdout
	authProcess.Stderr = os.Stderr
	if err := authProcess.Start(); err != nil {
		fmt.Printf("Failed to start auth server: %v\n", err)
		os.Exit(1)
	}

	authServerURL = "http://localhost:24100"

	// 5. Wait for server to be ready
	ready := false
	for i := 0; i < 30; i++ {
		resp, err := http.Get(authServerURL + "/healthz")
		if err == nil && resp.StatusCode == 200 {
			resp.Body.Close()
			ready = true
			break
		}
		time.Sleep(200 * time.Millisecond)
	}
	if !ready {
		fmt.Println("Auth server failed to start")
		cleanup()
		os.Exit(1)
	}
	fmt.Println("Auth server ready")

	// 6. Run tests
	code := m.Run()

	// 7. Cleanup
	cleanup()
	os.Exit(code)
}

func findModuleRoot() string {
	dir, _ := os.Getwd()
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return "."
		}
		dir = parent
	}
}

func cleanup() {
	if authProcess != nil && authProcess.Process != nil {
		authProcess.Process.Kill()
		authProcess.Wait()
	}
	if mockVault != nil {
		mockVault.Close()
	}
}
