package main

import (
	"context"
	"errors"
	"net/http"
	"time"
)

// shutdownTimeout bounds a shutdown: open requests and the mail still being
// sent. It is below the grace period of a pod and of a container stop (10s).
const shutdownTimeout = 8 * time.Second

// serve runs srv until stop ends, then finishes the open requests and waits
// for mail; what is left at the deadline is logged by number only.
func serve(stop context.Context, srv *http.Server, drainMail func(context.Context) int,
	logf func(string, ...any)) error {
	failed := make(chan error, 1)
	go func() { failed <- srv.ListenAndServe() }()
	select {
	case err := <-failed:
		return err
	case <-stop.Done():
	}
	ctx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
	defer cancel()
	if err := srv.Shutdown(ctx); err != nil && !errors.Is(err, context.DeadlineExceeded) {
		return err
	}
	if left := drainMail(ctx); left > 0 {
		logf("auth.shutdown: %d mails not sent", left)
	}
	return nil
}
