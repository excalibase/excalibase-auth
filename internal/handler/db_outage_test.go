package handler

import (
	"errors"
	"net/http"
	"testing"

	"github.com/excalibase/auth/internal/store"
	"github.com/go-sql-driver/mysql"
	"github.com/jackc/pgx/v5/pgconn"
)

func TestStoreRefusal(t *testing.T) {
	refusal := errors.New("refused")
	cases := []struct {
		name string
		err  error
		want int
	}{
		{"no such row", store.ErrNotFound, http.StatusUnauthorized},
		{"mysql offline", &mysql.MySQLError{Number: 3032}, http.StatusServiceUnavailable},
		{"postgres starting", &pgconn.PgError{Code: "57P03"}, http.StatusServiceUnavailable},
		{"missing table", &pgconn.PgError{Code: "42P01"}, http.StatusInternalServerError},
		{"an error nobody listed", errors.New("something"), http.StatusInternalServerError},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got, _ := storeRefusal(tc.err, http.StatusUnauthorized, refusal); got != tc.want {
				t.Fatalf("storeRefusal(%v) = %d, want %d", tc.err, got, tc.want)
			}
		})
	}
}
