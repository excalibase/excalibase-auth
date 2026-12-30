package main

import (
	"context"
	"net"
	"net/http"
	"testing"
	"time"
)

// A server that stops while people wait for a turn answers them.
func TestAStoppingServerStopsTheLine(t *testing.T) {
	stopped := make(chan struct{})
	waiting := make(chan struct{})
	server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		close(waiting)
		<-stopped
		w.WriteHeader(http.StatusServiceUnavailable)
	})}
	stopWaitingOnShutdown(server, 20*time.Millisecond, func() { close(stopped) })
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = server.Serve(listener) }()
	status := make(chan int, 1)
	go func() {
		res, err := http.Get("http://" + listener.Addr().String())
		if err != nil {
			status <- 0
			return
		}
		res.Body.Close()
		status <- res.StatusCode
	}()
	<-waiting
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := server.Shutdown(ctx); err != nil {
		t.Fatal(err)
	}
	if got := <-status; got != http.StatusServiceUnavailable {
		t.Fatalf("the waiting request got %d", got)
	}
	if lineDrain <= 0 || lineDrain >= shutdownTimeout {
		t.Fatalf("drain %s must end before the shutdown does", lineDrain)
	}
}
