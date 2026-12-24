package store

import (
	"context"
	"database/sql/driver"
	"errors"
	"io"
	"net"
	"strings"

	"github.com/go-sql-driver/mysql"
	"github.com/jackc/pgx/v5/pgconn"
)

// IsOutage reports whether err means the project database could not answer for
// now, as opposed to a refusal the data earned or a fault that stays. An outage
// is the caller's cue to retry later; it says nothing about the request.
func IsOutage(err error) bool {
	return IsDown(err) || cannotServeNow(err)
}

// IsDown reports whether the database could not be reached or is refusing
// everyone, rather than being busy or read-only.
func IsDown(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, ErrUnavailable) || errors.Is(err, context.DeadlineExceeded) || errors.Is(err, io.EOF) ||
		errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, net.ErrClosed) || errors.Is(err, driver.ErrBadConn) ||
		errors.Is(err, mysql.ErrInvalidConn) {
		return true
	}
	var netErr net.Error
	if errors.As(err, &netErr) {
		return true
	}
	var connectErr *pgconn.ConnectError
	if errors.As(err, &connectErr) {
		return true
	}
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		return outageSQLState(pgErr.Code)
	}
	var myErr *mysql.MySQLError
	if errors.As(err, &myErr) {
		return outageMySQLNumber(myErr.Number)
	}
	return strings.Contains(err.Error(), "closed pool")
}

// outageSQLState is a connection-class (08), operator-shutdown (57P) or
// resource-exhaustion (53) state.
func outageSQLState(code string) bool {
	return strings.HasPrefix(code, "08") || strings.HasPrefix(code, "57P") || strings.HasPrefix(code, "53")
}

// outageMySQLNumber is too many connections, a server that went away or is
// offline, or a lost connection.
func outageMySQLNumber(number uint16) bool {
	switch number {
	case 1040, 1053, 1129, 2002, 2003, 2006, 2013, 3032, 4031:
		return true
	}
	return false
}

// cannotServeNow is a database that answers but cannot do this now: read-only,
// out of room, or too busy to finish in time.
func cannotServeNow(err error) bool {
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		switch pgErr.Code {
		case "25006", "25P03", "55P03", "57014":
			return true
		}
	}
	var myErr *mysql.MySQLError
	if errors.As(err, &myErr) {
		switch myErr.Number {
		case 1021, 1037, 1041, 1114, 1203, 1205, 1226, 1290, 1317, 1792, 1836, 3024:
			return true
		}
	}
	return false
}
