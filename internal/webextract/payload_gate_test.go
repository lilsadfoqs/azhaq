package webextract

import (
	"math/rand"
	"strings"
	"testing"
)

// maybePayload never refuses a text payloadMarks matches: random URLs made
// of the pieces of each mark, of their near misses and of ordinary paths.
func TestPayloadGateNeverRefusesAMark(t *testing.T) {
	pieces := []string{"../", "..\\", "..", "/etc/passwd", "/etc/hosts", "win.ini", "boot.ini", "/proc/self/environ", ";", "|", "&", " ", "%20", "curl", "wget", "id", "cat", "whoami", "ping", "sleep", "uname", "nslookup", "x", "$(", "$( ", "`", "${", "#{", "{{", "<%", "union", "UNION", " select", "/**/", "all", "information_schema.", "from ", "'", " or ", " and ", "1", "2", "=", "sleep(", "benchmark(", "waitfor delay", "xp_cmdshell",
		"<script", "< svg", "<img", "<iframe", "javascript:", "onerror=", " onload=", "/onfocus=", "\"onmouseover=", "alert(", "prompt(", "document.cookie", "oast.live", "interact.sh", "interactsh", "burpcollaborator.net", "oastify.com", "dnslog.cn", "ceye.io", "requestbin.", "pipedream.net", "canarytokens.", "xss.ht",
		"/api/", "products", "a", "b", "?", "q", "-", "_", ".", "/", "K", "K", "ſ", "é", "\xff"}
	r := rand.New(rand.NewSource(21))
	found := 0
	for n := 0; n < 60000; n++ {
		var b strings.Builder
		for i := r.Intn(10); i >= 0; i-- {
			b.WriteString(pieces[r.Intn(len(pieces))])
		}
		s := b.String()
		if payloadMarks.get().MatchString(s) {
			found++
			if !maybePayload(s) {
				t.Fatalf("payloadMarks matches %q and its gate refuses it", s)
			}
		}
	}
	if found < 1500 {
		t.Errorf("only %d of the random texts hold a mark; the test says too little", found)
	}
	for _, s := range []string{"/api/Products/1", "/rest/user/whoami", "/assets/public/images/products/apple_juice.jpg?x=1"} {
		if maybePayload(s) {
			t.Errorf("the gate lets %q through", s)
		}
	}
}
