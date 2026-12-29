package main

import (
	"context"
	"net/http"
	"testing"
	"time"
)

type stopRecorder struct{ stopped chan struct{} }

func (s stopRecorder) StopWaiting() { close(s.stopped) }

// The server main runs tells those waiting for a turn to come back at a stop.
func TestTheServerStopsTheLineWhenItShutsDown(t *testing.T) {
	line := stopRecorder{make(chan struct{})}
	server := newServer(":0", http.NotFoundHandler(), line)
	if err := server.Shutdown(context.Background()); err != nil {
		t.Fatal(err)
	}
	select {
	case <-line.stopped:
	case <-time.After(shutdownTimeout):
		t.Fatal("nobody waiting was told the server is stopping")
	}
}
