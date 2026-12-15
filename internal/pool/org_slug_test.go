package pool

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/excalibase/auth/internal/token"
)

func orgSlugOf(t *testing.T, status int, body string) (string, bool, error) {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	defer server.Close()
	return NewManager(server.URL, token.Literal("pat"), time.Hour).OrgSlug(context.Background(), "proj-1")
}

func TestOrgSlugIsTheOrgOfTheProjectInfo(t *testing.T) {
	slug, found, err := orgSlugOf(t, http.StatusOK, `{"projectId":"proj-1","orgSlug":"acme"}`)

	if err != nil || !found || slug != "acme" {
		t.Fatalf("got %q %v %v, want acme true nil", slug, found, err)
	}
}

func TestOrgSlugOfAProjectProvisioningDoesNotKnowIsNotFound(t *testing.T) {
	_, found, err := orgSlugOf(t, http.StatusNotFound, "")

	if err != nil || found {
		t.Fatalf("got found=%v err=%v, want not found and no error", found, err)
	}
}

func TestOrgSlugThatCannotBeToldIsAnErrorNeverAGuess(t *testing.T) {
	for name, tc := range map[string]struct {
		status int
		body   string
	}{
		"provisioning down":  {http.StatusInternalServerError, ""},
		"info without a org": {http.StatusOK, `{"projectId":"proj-1"}`},
	} {
		if _, found, err := orgSlugOf(t, tc.status, tc.body); err == nil || found {
			t.Errorf("%s: got found=%v err=%v, want an error", name, found, err)
		}
	}
}
