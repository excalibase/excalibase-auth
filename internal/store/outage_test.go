package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"net"
	"testing"

	"github.com/go-sql-driver/mysql"
	"github.com/jackc/pgx/v5/pgconn"
)

func TestIsOutage(t *testing.T) {
	cases := []struct {
		name string
		err  error
		want bool
	}{
		{"nil", nil, false},
		{"no row", ErrNotFound, false},
		{"no row from the driver", sql.ErrNoRows, false},
		{"a refusal the data earned", ErrAccountDisabled, false},
		{"unique violation", &pgconn.PgError{Code: "23505"}, false},
		{"mysql duplicate key", &mysql.MySQLError{Number: 1062}, false},
		{"begin failed", fmt.Errorf("%w: %w", ErrUnavailable, errors.New("x")), true},
		{"deadline", fmt.Errorf("query: %w", context.DeadlineExceeded), true},
		{"connection closed mid-read", io.ErrUnexpectedEOF, true},
		{"dial refused", &net.OpError{Op: "dial", Err: errors.New("connection refused")}, true},
		{"server shutting down", &pgconn.PgError{Code: "57P01"}, true},
		{"too many connections", &pgconn.PgError{Code: "53300"}, true},
		{"connection exception", &pgconn.PgError{Code: "08006"}, true},
		{"mysql server gone away", &mysql.MySQLError{Number: 2006}, true},
		{"closed pool", errors.New("closed pool"), true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := IsOutage(tc.err); got != tc.want {
				t.Fatalf("IsOutage(%v) = %v, want %v", tc.err, got, tc.want)
			}
		})
	}
}
