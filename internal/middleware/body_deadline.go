package middleware

import (
	"io"
	"net/http"
	"time"
)

// BodyDeadline gives the client limit, from the start of the request, to send its whole body. A
// client that sends a few bytes and stalls otherwise holds a goroutine and a connection for as long as it
// cares to stay.
// The deadline is lifted again when the body ends, so what the handler does after is not bound by it.
func BodyDeadline(limit time.Duration) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Body == nil || r.Body == http.NoBody {
				next.ServeHTTP(w, r)
				return
			}
			control := http.NewResponseController(w)
			if err := control.SetReadDeadline(time.Now().Add(limit)); err == nil {
				r.Body = &deadlineBody{ReadCloser: r.Body, lift: func() { _ = control.SetReadDeadline(time.Time{}) }}
			}
			next.ServeHTTP(w, r)
		})
	}
}

// deadlineBody lifts the connection's read deadline when its body reaches the end.
type deadlineBody struct {
	io.ReadCloser
	lift func()
}

func (b *deadlineBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	if err == io.EOF {
		b.lift()
	}
	return n, err
}
