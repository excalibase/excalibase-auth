package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/excalibase/auth/internal/config"
	"github.com/excalibase/auth/internal/migrate"
	"github.com/excalibase/auth/internal/pool"
	"github.com/excalibase/auth/internal/store"
	"github.com/excalibase/auth/internal/testmysql"
	"github.com/excalibase/auth/internal/token"
	"github.com/google/uuid"
)

// The server's wiring: a sign-in ended on a project's database is posted to the
// platform, kept for ACCESS_TTL and five minutes.
func TestEndedSessionsReachThePlatform(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping integration test")
	}
	ctx := context.Background()
	record := testmysql.Start(t).ProvisionAuth(t, "auth-admin-pw")

	type posted struct {
		ProjectID  string    `json:"projectId"`
		SessionIDs []string  `json:"sessionIds"`
		ExpiresAt  time.Time `json:"expiresAt"`
	}
	got := make(chan posted, 1)
	platform := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/ended-sessions") {
			var sent posted
			_ = json.NewDecoder(r.Body).Decode(&sent)
			got <- sent
			w.WriteHeader(http.StatusNoContent)
			return
		}
		_ = json.NewEncoder(w).Encode(record)
	}))
	defer platform.Close()

	tokens := token.Literal("pat")
	mgr := pool.NewManager(platform.URL, tokens, time.Hour)
	mgr.SetSSLMode("disable")
	mgr.SetMySQLMigrator(migrate.RunMySQL)
	listEndedSessions(mgr, config.Config{ProvisioningURL: platform.URL, AccessTTL: 900}, tokens)
	db, err := mgr.GetStore(ctx, "org", "proj-a")
	if err != nil {
		t.Fatal(err)
	}
	userID, _, err := db.InsertUser(ctx, "wired@example.test", "hash", "W")
	if err != nil {
		t.Fatal(err)
	}
	family := uuid.New()
	if err := db.InsertRefreshToken(ctx, strings.Repeat("a", 64), userID,
		store.RefreshSession{FamilyID: family, Expiry: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	if err := db.RevokeUserRefreshTokens(ctx, userID); err != nil {
		t.Fatal(err)
	}
	select {
	case sent := <-got:
		kept := time.Until(sent.ExpiresAt)
		if sent.ProjectID != "proj-a" || len(sent.SessionIDs) != 1 || sent.SessionIDs[0] != family.String() ||
			kept < 19*time.Minute || kept > 20*time.Minute {
			t.Fatalf("posted %+v (kept %s)", sent, kept)
		}
	default:
		t.Fatal("nothing was posted to the platform")
	}
}
