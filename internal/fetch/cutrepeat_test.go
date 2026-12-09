package fetch

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

// cutAt serves /ok whole and every other path cut after cut(n) bytes of the
// 4096 it promises, n being how many cut answers it has sent.
func cutAt(t *testing.T, cut func(n int) int, sent *atomic.Int32) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/ok" {
			_, _ = w.Write([]byte("ok"))
			return
		}
		n := int(sent.Add(1)) - 1
		conn, buf, _ := w.(http.Hijacker).Hijack()
		_, _ = buf.WriteString("HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: 4096\r\n\r\n" + strings.Repeat("x", cut(n)))
		_ = buf.Flush()
		_ = conn.Close()
	}))
	t.Cleanup(srv.Close)
	return srv.URL
}

// A read cut at the same length twice is cut there every time: it says so,
// with the length, and is not asked a third time.
func TestCutAtTheSameLengthTwiceIsRepeatable(t *testing.T) {
	Reset()
	defer Reset()
	Retry = 3
	var sent atomic.Int32
	u := cutAt(t, func(int) int { return 200 }, &sent)
	if _, _, err := Do(context.Background(), Client(nil), u+"/ok"); err != nil {
		t.Fatal(err)
	}
	_, _, err := Do(context.Background(), Client(nil), u+"/map")
	var cb *CutBody
	if !errors.As(err, &cb) {
		t.Fatalf("error %v", err)
	}
	if want := "cut at 200 of 4096 bytes, twice (HTTP 200, application/octet-stream)"; err.Error() != want {
		t.Errorf("error %q, want %q", err, want)
	}
	if n := sent.Load(); n != 2 {
		t.Errorf("%d tries, want 2: the second one cut at the same length ends it", n)
	}
	if retryable(err) {
		t.Error("a repeated cut is not retryable")
	}
	if p := cb.Partial(); p["cut_times"] != 2 || p["received"] != 200 {
		t.Errorf("partial %v", p)
	}
}

// Cuts at different lengths are a flaky server: each stays retryable.
func TestCutAtDifferentLengthsStaysRetryable(t *testing.T) {
	Reset()
	defer Reset()
	Retry = 2
	var sent atomic.Int32
	u := cutAt(t, func(n int) int { return 100 + 10*n }, &sent)
	if _, _, err := Do(context.Background(), Client(nil), u+"/ok"); err != nil {
		t.Fatal(err)
	}
	_, _, err := Do(context.Background(), Client(nil), u+"/map")
	if err == nil || !strings.HasPrefix(err.Error(), "closed after 120 of 4096 bytes") {
		t.Errorf("error %v", err)
	}
	if n := sent.Load(); n != 3 {
		t.Errorf("%d tries, want 3 (-retry 2)", n)
	}
	if !retryable(err) {
		t.Error("a cut at a new length is retryable")
	}
}
