package main

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestServe_DrainsMailOnShutdownAndLogsWhatIsLeft(t *testing.T) {
	for left, wantLog := range map[int]string{0: "", 3: "3 mails not sent"} {
		ctx, cancel := context.WithCancel(context.Background())
		var logged strings.Builder
		var bounded bool
		drain := func(drainCtx context.Context) int {
			deadline, ok := drainCtx.Deadline()
			bounded = ok && time.Until(deadline) <= shutdownTimeout
			return left
		}
		cancel()
		err := serve(ctx, &http.Server{Addr: "127.0.0.1:0", Handler: http.NotFoundHandler()}, drain,
			func(format string, args ...any) { fmt.Fprintf(&logged, format, args...) })
		if err != nil || !bounded {
			t.Fatalf("err = %v, bounded = %v", err, bounded)
		}
		if got := logged.String(); (wantLog == "") != (got == "") || !strings.Contains(got, wantLog) {
			t.Errorf("%d left: logged %q", left, got)
		}
	}
}

func TestServe_ReportsAPortItCannotOpen(t *testing.T) {
	err := serve(context.Background(), &http.Server{Addr: "127.0.0.1:-1"}, func(context.Context) int { return 0 }, func(string, ...any) {})
	if err == nil {
		t.Fatal("want the listen error")
	}
}
