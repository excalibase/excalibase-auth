package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/excalibase/auth/internal/auth"
	"github.com/excalibase/auth/internal/token"
)

// errVaultSealed is provisioning's answer while its vault waits for an admin.
var errVaultSealed = errors.New("vault is sealed")

const (
	sealedRetryFirst = 2 * time.Second
	sealedRetryMax   = 15 * time.Second
)

// ringPath is where the control plane keeps the signing keys: the current
// one, the one staged ahead of use and the previous one (EXC-17).
const ringPath = "/vault/secrets/pki/signing/ring"

const keyReloadInterval = time.Minute

// keyReloadIntervalFrom reads SIGNING_KEY_RELOAD_SECONDS: blank is the default minute, anything but whole
// seconds between 1 and maxKeyReloadInterval is refused (a longer interval, with its jitter, would let healthy keys pass keyMaxAge). The e2e suite shortens it to watch a rotation reach auth.
func keyReloadIntervalFrom(value string) (time.Duration, error) {
	if value == "" {
		return keyReloadInterval, nil
	}
	seconds, err := strconv.Atoi(value)
	if err != nil || seconds < 1 || time.Duration(seconds)*time.Second > maxKeyReloadInterval {
		return 0, fmt.Errorf("SIGNING_KEY_RELOAD_SECONDS %q must be whole seconds between 1 and %d", value, int(maxKeyReloadInterval.Seconds()))
	}
	return time.Duration(seconds) * time.Second, nil
}

// keyMaxAge is how long held keys are trusted without a successful reload: five reload intervals, so a
// vault restart or a missed tick is ridden out, and the worst case after an emergency is bounded.
const keyMaxAge = 5 * time.Minute

// maxKeyReloadInterval keeps several reloads (with up to a fifth of jitter each) inside keyMaxAge.
const maxKeyReloadInterval = keyMaxAge / 5

// waitForKeySet fetches the signing keys, waiting as long as the vault is
// sealed: with manual unseal (EXC-579) a sealed vault is the normal state
// after a platform restart. Auth stays unready and logs why; any other
// failure still stops the start.
func waitForKeySet(loader *keyLoader, sleep func(time.Duration),
	logf func(string, ...interface{})) (auth.KeySet, error) {
	delay := sealedRetryFirst
	for {
		keys, err := loader.load()
		if !errors.Is(err, errVaultSealed) {
			return keys, err
		}
		logf("the vault is sealed: waiting for a platform admin to unseal it (Studio /setup, or `excalibase-provisioning vault unseal` in the provisioning container); retrying in %s", delay)
		sleep(delay)
		delay = min(delay*2, sealedRetryMax)
	}
}

type ringKeyJSON struct {
	Private string `json:"private"`
	Public  string `json:"public"`
}

type ringJSON struct {
	Current  ringKeyJSON  `json:"current"`
	Staged   *ringKeyJSON `json:"staged"`
	Previous *ringKeyJSON `json:"previous"`
}

func (k ringKeyJSON) material() auth.KeyMaterial {
	return auth.KeyMaterial{PrivatePEM: k.Private, PublicPEM: k.Public}
}

// keyLoader reads the key ring from the control plane's vault. A vault with no ring is an install that never
// rotated and has only the one legacy key, and the loader falls back to it only while no ring has ever been read:
// a ring that was there and is gone (a restored backup, a wiped path) is an error that keeps the held keys,
// since the legacy leaves may hold a key a rotation already retired.
type keyLoader struct {
	provisioningURL string
	tokens          token.Source
	ringSeen        atomic.Bool
}

func newKeyLoader(provisioningURL string, tokens token.Source) *keyLoader {
	return &keyLoader{provisioningURL: provisioningURL, tokens: tokens}
}

var errRingVanished = errors.New("the signing ring was readable before and is gone: keeping the held keys, not falling back to the legacy key")

// load reads the ring; a ring that cannot be read is an error, never a fallback to the legacy key.
func (l *keyLoader) load() (auth.KeySet, error) {
	data, err := vaultGet(l.provisioningURL+ringPath, l.tokens)
	if errors.Is(err, errVaultNotFound) {
		if l.ringSeen.Load() {
			return auth.KeySet{}, errRingVanished
		}
		legacy, legacyErr := fetchSigningKey(l.provisioningURL, l.tokens)
		if legacyErr != nil {
			return auth.KeySet{}, legacyErr
		}
		return auth.KeySet{Current: auth.KeyMaterial{PrivatePEM: legacy}}, nil
	}
	if err != nil {
		return auth.KeySet{}, err
	}
	keys, err := decodeRing(data["ring"])
	if err != nil {
		return auth.KeySet{}, err
	}
	l.ringSeen.Store(true)
	return keys, nil
}

// reload is load for the timer: the same read, named for what the watcher does with it.
func (l *keyLoader) reload() (auth.KeySet, error) { return l.load() }

func decodeRing(encoded string) (auth.KeySet, error) {
	var ring ringJSON
	if err := json.Unmarshal([]byte(encoded), &ring); err != nil {
		return auth.KeySet{}, fmt.Errorf("decode signing ring: %w", err)
	}
	if ring.Current.Private == "" {
		return auth.KeySet{}, errors.New("signing ring has no current key")
	}
	keys := auth.KeySet{Current: ring.Current.material()}
	if ring.Staged != nil {
		material := ring.Staged.material()
		keys.Staged = &material
	}
	if ring.Previous != nil {
		material := ring.Previous.material()
		keys.Previous = &material
	}
	return keys, nil
}

// reloadKeys fetches once and applies the result. A failed fetch or a set the
// service refuses is logged and the keys already held stay in use.
func reloadKeys(fetch func() (auth.KeySet, error), apply func(auth.KeySet) error, logf func(string, ...interface{})) {
	keys, err := fetch()
	if err != nil {
		logf("signing keys not reloaded, keeping the ones held: %v", err)
		return
	}
	if err := apply(keys); err != nil {
		logf("signing keys refused, keeping the ones held: %v", err)
	}
}

// signalSettle is how long a burst of rotation signals is gathered into one reload.
const signalSettle = 200 * time.Millisecond

// signalMinGap is the least time between two reads caused by signals, so a flood of signals cannot
// become a flood of audited reads of the private ring. A variable so tests can shorten it.
var signalMinGap = 5 * time.Second

// watchKeySet reloads the keys every interval (with up to a fifth of jitter, so replicas do not
// ask in step) and at once when the control plane signals a rotation, until stop is closed.
func watchKeySet(interval time.Duration, fetch func() (auth.KeySet, error), apply func(auth.KeySet) error,
	logf func(string, ...interface{}), signal, stop <-chan struct{}) {
	var lastSignalRead time.Time
	for {
		wait := interval + time.Duration(rand.Int64N(int64(interval/5)+1))
		select {
		case <-stop:
			return
		case <-signal:
			// Let the rest of a burst arrive and drop it, so five signals are one read, and keep the
			// minimum gap since the last signal-driven read.
			select {
			case <-time.After(max(signalSettle, signalMinGap-time.Since(lastSignalRead))):
			case <-stop:
				return
			}
			for drained := false; !drained; {
				select {
				case <-signal:
				default:
					drained = true
				}
			}
			lastSignalRead = time.Now()
			reloadKeys(fetch, apply, logf)
		case <-time.After(wait):
			reloadKeys(fetch, apply, logf)
		}
	}
}

var errVaultNotFound = errors.New("not found in the vault")

func fetchSigningKey(provisioningURL string, tokens token.Source) (string, error) {
	data, err := vaultGet(provisioningURL+"/vault/secrets/pki/signing/private", tokens)
	if err != nil {
		return "", err
	}
	key, ok := data["key"]
	if !ok || key == "" {
		return "", fmt.Errorf("signing key not found in vault response")
	}
	return key, nil
}

// vaultGet reads one secret from the control plane's vault: errVaultSealed
// while it waits for an admin, errVaultNotFound for an absent path.
func vaultGet(url string, tokens token.Source) (map[string]string, error) {
	req, err := http.NewRequest("GET", url, nil)
	if err != nil {
		return nil, err
	}
	tok, err := tokens.Get()
	if err != nil {
		return nil, fmt.Errorf("provisioning token: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+tok)

	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("request failed: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusServiceUnavailable {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
		if strings.Contains(string(body), errVaultSealed.Error()) {
			return nil, errVaultSealed
		}
	}
	if resp.StatusCode == http.StatusNotFound {
		return nil, errVaultNotFound
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("vault returned %d", resp.StatusCode)
	}
	var data map[string]string
	if err := json.NewDecoder(resp.Body).Decode(&data); err != nil {
		return nil, fmt.Errorf("decode: %w", err)
	}
	return data, nil
}
