package handler

import (
	"net/http"
	"strings"
	"testing"

	"github.com/excalibase/auth/internal/middleware"
)

func TestProjectRoutesRefuseAnOversizedBody(t *testing.T) {
	limited, _ := setupRateLimitedRouter(t)
	routers := map[string]http.Handler{"limits on": limited, "limits off": setupUnitRouter(t)}
	oversized := `{"pad":"` + strings.Repeat("a", middleware.MaxCredentialBody) + `",` +
		`"refreshToken":"x","token":"x","newPassword":"password123","email":"a@b.com","password":"password123","fullName":"A"}`
	for name, router := range routers {
		for _, route := range []string{"/refresh", "/register", "/validate", "/forgot-password", "/reset-password"} {
			w := postFrom(router, oauthProject+route, "203.0.113.20", oversized)
			if w.Code != http.StatusBadRequest {
				t.Errorf("%s %s: got %d, want 400", name, route, w.Code)
			}
		}
	}
}
