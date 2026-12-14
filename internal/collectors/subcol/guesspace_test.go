package subcol

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/projectdiscovery/subfinder/v2/pkg/subscraping"
	"github.com/projectdiscovery/subfinder/v2/pkg/subscraping/sources/subdomaincenter"
)

// centerStandIn plays subdomain.center on 127.0.0.1: each call gets the
// names answer(call) gives after latency, and a call past refuseAfter (when
// set) gets the 530 the service answers once its limit is passed.
type centerStandIn struct {
	srv   *httptest.Server
	calls atomic.Int32
	mu    sync.Mutex
	at    []time.Time
}

func newCenter(t *testing.T, refuseAfter int, latency time.Duration, answer func(call int) []string) *centerStandIn {
	t.Helper()
	c := &centerStandIn{}
	c.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := int(c.calls.Add(1))
		c.mu.Lock()
		c.at = append(c.at, time.Now())
		c.mu.Unlock()
		select {
		case <-time.After(latency):
		case <-r.Context().Done():
			return
		}
		if refuseAfter > 0 && n > refuseAfter {
			w.WriteHeader(530)
			_, _ = w.Write([]byte(`{"error": "too many calls"}`))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(answer(n))
	}))
	t.Cleanup(c.srv.Close)
	return c
}

func (c *centerStandIn) client() *http.Client {
	return &http.Client{Transport: toServer{strings.TrimPrefix(c.srv.URL, "http://")}}
}

// minGap is the shortest time between two calls' arrivals.
func (c *centerStandIn) minGap() time.Duration {
	c.mu.Lock()
	defer c.mu.Unlock()
	least := time.Hour
	for i := 1; i < len(c.at); i++ {
		least = min(least, c.at[i].Sub(c.at[i-1]))
	}
	return least
}

// centerCall is a call's answer: 20 names, of which one resolves and no
// earlier call gave it.
func centerCall(call int) []string {
	out := []string{fmt.Sprintf("live%d.example.org", call)}
	for i := 0; i < 19; i++ {
		out = append(out, fmt.Sprintf("guess%d-%d.example.org", call, i))
	}
	return out
}

func liveNames(_ context.Context, _ string, names []string) ([]string, []string) {
	var out []string
	for _, n := range names {
		if strings.HasPrefix(n, "live") {
			out = append(out, n)
		}
	}
	return out, nil
}

// center is the real source, as allSources builds it, with the pace given.
func center(p pacing) source {
	return sampled(verified(limited(pd(func() subscraping.Source { return &subdomaincenter.Source{} }, 0), p)))
}

func sleeper(name string, d time.Duration) source {
	return source{name: name, deflt: true, collect: func(ctx context.Context, _ string, _ []string, _ *subscraping.Session) ([]string, error) {
		select {
		case <-time.After(d):
		case <-ctx.Done():
		}
		return []string{"www.example.org"}, nil
	}}
}

func rowOf(payload map[string]any, name string) map[string]any {
	row, _ := payload["sources"].(map[string]any)[name].(map[string]any)
	return row
}

// subdomain.center is asked past the two calls it was, as long as the other
// sources run and the calls keep adding names that resolve, a call never
// less than the pace after the last; when the others have ended it is asked
// no more than a moment longer, so the run takes what they take.
func TestSubsAsksSubdomainCenterWhileTheOtherSourcesRunPaced(t *testing.T) {
	pace := pacing{gap: 80 * time.Millisecond, grace: 120 * time.Millisecond}
	for _, tc := range []struct {
		name       string
		others     time.Duration
		samples    int
		min, max   int // calls
		stop       string
		maxRunTime time.Duration
	}{
		{"a slow source gives it time for more than two calls", 400 * time.Millisecond, 0, 4, 7, stopOthers, 400*time.Millisecond + pace.grace + 600*time.Millisecond},
		{"a fast source ends the asking soon", 10 * time.Millisecond, 0, 1, 3, stopOthers, 10*time.Millisecond + pace.grace + 600*time.Millisecond},
		{"-guess-samples N does not wait for the others", 10 * time.Millisecond, 4, 4, 4, stopRounds, 3 * time.Second},
	} {
		center1 := newCenter(t, 0, 20*time.Millisecond, centerCall)
		c := collector(Options{Client: center1.client(), SourceTimeout: 5 * time.Second, NoHistory: true, GuessSamples: tc.samples, Verify: liveNames},
			center(pace), sleeper("slow", tc.others))
		t0 := time.Now()
		payload, _ := run(t, c, context.Background())
		took := time.Since(t0)
		row := rowOf(payload, "subdomaincenter")
		calls := int(center1.calls.Load())
		if calls < tc.min || calls > tc.max {
			t.Errorf("%s: %d calls, want %d to %d (%v)", tc.name, calls, tc.min, tc.max, row)
		}
		if row["calls"] != float64(calls) {
			t.Errorf("%s: the row says %v calls, the service saw %d", tc.name, row["calls"], calls)
		}
		if got, _ := row["sampling_stopped"].(string); got != tc.stop {
			t.Errorf("%s: stopped %q, want %q", tc.name, got, tc.stop)
		}
		if took > tc.maxRunTime {
			t.Errorf("%s: the run took %s, the other sources %s and %s of grace", tc.name, took, tc.others, pace.grace)
		}
		if g := center1.minGap(); calls > 1 && g < pace.gap-15*time.Millisecond {
			t.Errorf("%s: two calls %s apart, the pace is %s", tc.name, g, pace.gap)
		}
	}
}

// The service refuses calls (HTTP 530) after about seven. The call it
// refuses ends the asking: it is not asked again (nor the same call again),
// the names of the calls before it are kept, and the row and its note say
// how many calls were made and why the asking ended.
func TestSubsARefusedCallEndsTheAskingAndTheRowSaysSo(t *testing.T) {
	fastPauses(t)
	center1 := newCenter(t, 7, time.Millisecond, centerCall)
	c := collector(Options{Client: center1.client(), SourceTimeout: 5 * time.Second, NoHistory: true, Verify: liveNames},
		center(pacing{gap: 5 * time.Millisecond, grace: 100 * time.Millisecond}))
	t0 := time.Now()
	payload, _ := run(t, c, context.Background())
	if took := time.Since(t0); took > 3*time.Second {
		t.Errorf("a refused run took %s: the refusal was asked again", took)
	}
	if got := center1.calls.Load(); got != 8 {
		t.Errorf("the service saw %d requests, want 8: seven answered, one refused, none repeated", got)
	}
	row := rowOf(payload, "subdomaincenter")
	if row["calls"] != float64(8) || len(row["rounds"].([]any)) != 7 {
		t.Errorf("row %v: want 8 calls and 7 rounds", row)
	}
	if row["sampling_stopped"] != stopRefused || row["sampling_bounded"] == true {
		t.Errorf("stopped %q (bounded %v): want %q, a finding of the service, not a bound", row["sampling_stopped"], row["sampling_bounded"], stopRefused)
	}
	if note, _ := row["partial"].(string); !strings.Contains(note, "call 8 was refused") || !strings.Contains(note, "530") || !strings.Contains(note, "7 calls") {
		t.Errorf("the note does not say why: %q", note)
	}
	if row["error"] != nil {
		t.Errorf("a refusal after answers is not the source's failure: %v", row["error"])
	}
	if got := len(strs(payload["names"])); got != 7 { // the seven names that resolve
		t.Errorf("%d names kept, want 7: %v", got, payload["names"])
	}
}

// A call that fails for another reason ends the asking the same way, with
// its reason in the note.
func TestSubsAFailedLaterCallEndsTheAskingWithItsReason(t *testing.T) {
	calls := 0
	s := sampled(verified(source{name: "pad", deflt: true, collect: func(context.Context, string, []string, *subscraping.Session) ([]string, error) {
		calls++
		if calls == 3 {
			return nil, fmt.Errorf("unexpected EOF")
		}
		return centerCall(calls), nil
	}}))
	payload, _ := run(t, collector(Options{SourceTimeout: 5 * time.Second, NoHistory: true, Verify: liveNames}, s), context.Background())
	row := rowOf(payload, "pad")
	if row["sampling_stopped"] != stopFailed || !strings.Contains(row["partial"].(string), "call 3 failed (unexpected EOF)") {
		t.Errorf("row %v", row)
	}
}

// A call that adds no name that resolves ends the asking when the names seen
// are most of the pool, and a call made ahead for the next round is not sent
// when the pace has not yet let it go.
func TestSubsAsksSubdomainCenterUntilACallAddsNoNameThatResolves(t *testing.T) {
	pool := func(from, to int) []string {
		var out []string
		for i := from; i < to; i++ {
			out = append(out, fmt.Sprintf("g%03d.example.org", i))
		}
		return out
	}
	// 100 names; the second call repeats 99 of them, adds one, and nothing
	// new resolves: the pool is seen.
	center1 := newCenter(t, 0, time.Millisecond, func(call int) []string { return pool(call-1, call+99) })
	live := func(_ context.Context, _ string, names []string) ([]string, []string) {
		var out []string
		for _, n := range names {
			if n == "g003.example.org" {
				out = append(out, n)
			}
		}
		return out, nil
	}
	c := collector(Options{Client: center1.client(), SourceTimeout: 5 * time.Second, NoHistory: true, Verify: live},
		center(pacing{gap: 200 * time.Millisecond, grace: time.Second}))
	payload, _ := run(t, c, context.Background())
	row := rowOf(payload, "subdomaincenter")
	if row["sampling_stopped"] != stopNoLive || len(row["rounds"].([]any)) != 2 {
		t.Errorf("row %v: want two rounds, stopped %q", row, stopNoLive)
	}
	if got := center1.calls.Load(); got != 2 || row["calls"] != float64(2) {
		t.Errorf("the service saw %d requests, the row counts %v calls: a third was sent after the asking ended", got, row["calls"])
	}
	if got := strs(payload["names"]); len(got) != 1 || got[0] != "g003.example.org" {
		t.Errorf("names %v", got)
	}
}

// The calls' own time does not spend the budget for looking up the names of
// further rounds: a service that takes 100 ms a call is asked as often as a quick one.
func TestSubsSlowCallsDoNotSpendTheLookupBudget(t *testing.T) {
	oldBudget, oldRounds := sampleBudget, sampleRounds
	sampleBudget, sampleRounds = 150*time.Millisecond, 6
	defer func() { sampleBudget, sampleRounds = oldBudget, oldRounds }()
	center1 := newCenter(t, 0, 100*time.Millisecond, centerCall)
	c := collector(Options{Client: center1.client(), SourceTimeout: 5 * time.Second, NoHistory: true, Verify: liveNames}, center(pacing{}))
	payload, _ := run(t, c, context.Background())
	row := rowOf(payload, "subdomaincenter")
	if got := len(row["rounds"].([]any)); got != 6 || row["sampling_stopped"] != stopRounds {
		t.Errorf("%d rounds, stopped %q: want all 6, the lookups took no time", got, row["sampling_stopped"])
	}
}

// 530 is the service's refusal, not a busy server: the transport does not
// ask again, which would add to the count its limit works on.
func TestA530RefusalIsNotAskedAgain(t *testing.T) {
	fastPauses(t)
	var n atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n.Add(1)
		w.WriteHeader(530)
	}))
	defer srv.Close()
	cl := &http.Client{Transport: &retryTransport{next: http.DefaultTransport}}
	req, _ := http.NewRequest("GET", srv.URL, nil)
	resp, err := cl.Do(req)
	if err != nil || resp.StatusCode != 530 || n.Load() != 1 {
		t.Fatalf("%v %v after %d requests", resp, err, n.Load())
	}
	resp.Body.Close()
}

// subdomain.center is the source that is paced, with the constants the
// docs state.
func TestSubdomainCenterIsTheSourceThatIsPaced(t *testing.T) {
	for _, s := range allSources() {
		if (s.pace != pacing{}) != (s.name == "subdomaincenter") {
			t.Errorf("%s: pace %v", s.name, s.pace)
		}
		if s.name == "subdomaincenter" && s.pace != centerPace {
			t.Errorf("subdomaincenter's pace %v, want %v", s.pace, centerPace)
		}
	}
}
