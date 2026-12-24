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
		{"mysql offline mode", &mysql.MySQLError{Number: 3032}, true},
		{"mysql disconnected an idle client", &mysql.MySQLError{Number: 4031}, true},
		{"mysql out of memory", &mysql.MySQLError{Number: 1037}, true},
		{"mysql out of resources", &mysql.MySQLError{Number: 1041}, true},
		{"mysql disk full", &mysql.MySQLError{Number: 1021}, true},
		{"mysql table full", &mysql.MySQLError{Number: 1114}, true},
		{"mysql user connection limit", &mysql.MySQLError{Number: 1203}, true},
		{"mysql user resource limit", &mysql.MySQLError{Number: 1226}, true},
		{"mysql lock wait timeout", &mysql.MySQLError{Number: 1205}, true},
		{"mysql statement timeout", &mysql.MySQLError{Number: 3024}, true},
		{"mysql statement killed", &mysql.MySQLError{Number: 1317}, true},
		{"mysql read-only option", &mysql.MySQLError{Number: 1290}, true},
		{"mysql read-only mode", &mysql.MySQLError{Number: 1836}, true},
		{"mysql read-only transaction", &mysql.MySQLError{Number: 1792}, true},
		{"read-only transaction", &pgconn.PgError{Code: "25006"}, true},
		{"statement timeout", &pgconn.PgError{Code: "57014"}, true},
		{"lock not available", &pgconn.PgError{Code: "55P03"}, true},
		{"idle in transaction timeout", &pgconn.PgError{Code: "25P03"}, true},
		{"mysql wrong login", &mysql.MySQLError{Number: 1045}, false},
		{"mysql missing table", &mysql.MySQLError{Number: 1146}, false},
		{"mysql missing column", &mysql.MySQLError{Number: 1054}, false},
		{"mysql deadlock", &mysql.MySQLError{Number: 1213}, false},
		{"missing table", &pgconn.PgError{Code: "42P01"}, false},
		{"wrong password for the login", &pgconn.PgError{Code: "28P01"}, false},
		{"deadlock", &pgconn.PgError{Code: "40P01"}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := IsOutage(tc.err); got != tc.want {
				t.Fatalf("IsOutage(%v) = %v, want %v", tc.err, got, tc.want)
			}
		})
	}
}

// A database that is up but busy or read-only is not down: migrations must not
// hold a project back for it.
func TestIsDown(t *testing.T) {
	cases := []struct {
		name string
		err  error
		want bool
	}{
		{"mysql offline mode", &mysql.MySQLError{Number: 3032}, true},
		{"server shutting down", &pgconn.PgError{Code: "57P01"}, true},
		{"read-only transaction", &pgconn.PgError{Code: "25006"}, false},
		{"mysql read-only", &mysql.MySQLError{Number: 1290}, false},
		{"lock not available", &pgconn.PgError{Code: "55P03"}, false},
		{"missing table", &pgconn.PgError{Code: "42P01"}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := IsDown(tc.err); got != tc.want {
				t.Fatalf("IsDown(%v) = %v, want %v", tc.err, got, tc.want)
			}
		})
	}
}
