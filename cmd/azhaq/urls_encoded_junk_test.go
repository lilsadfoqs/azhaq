package main

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
)

// A scanner payload in an encoded query and a URL glued into a path after a
// comma or an encoded space are counted as junk with their reasons, and
// listed nowhere; the URLs that only look like them stay.
func TestURLsDropsEncodedPayloadsAndPathGluedURLs(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"has_next":false,"url_list":[`+
			`{"url":"http://example.com/?%3Fcmd=shell_exec(%27cat%20%2Fetc%2Fissue%27)"},`+
			`{"url":"http://example.com/?%3Fid=1%20AND%20%28SELECT%20halfMD5%28NULL%29%20IS%20NULL%29%20IS%20NULL"},`+
			`{"url":"http://example.com/?%3Fid=1%27%29%3BSELECT%20PG_SLEEP%285%29--"},`+
			`{"url":"http://example.com/?id=1%27%29%3BSELECT%20PG_SLEEP%285%29--"},`+
			`{"url":"http://example.com/%20,%20http://example.com/guestbook.php"},`+
			`{"url":"http://example.com/,http://example.com/cart.php"},`+
			`{"url":"http://example.com/shop?q=select%20a%20size&order=desc"},`+
			`{"url":"http://example.com/run?cmd=start"},`+
			`{"url":"http://example.com/a,b/page%20two.php"},`+
			`{"url":"http://example.com/go?next=http://example.org/x"}]}`)
	}))
	defer srv.Close()
	args := []string{"-d", "example.com", "-providers", "otx", "-urls-pause", "0", "-archive", "otx=" + srv.URL}
	lines, errOut, err := urlsRun(t, append(args, "-json")...)
	if err != nil {
		t.Fatalf("%v\n%s", err, errOut)
	}
	rep := lastReport(t, errOut)
	want := map[string]int{"scanner payload": 4, "another URL glued into the path or query": 2}
	if !reflect.DeepEqual(rep.Junk, want) || rep.Counts["dropped as junk"] != 6 {
		t.Errorf("junk %v counts %v", rep.Junk, rep.Counts)
	}
	got := strings.Join(lines, "\n")
	for _, bad := range []string{"PG_SLEEP", "halfMD5", "shell_exec", "%20,%20", "http://example.com/,http"} {
		if strings.Contains(got, bad) {
			t.Errorf("%s is listed: %s", bad, got)
		}
	}
	// The URLs the glued records held are listed on their own.
	for _, keep := range []string{"example.com/guestbook.php", "example.com/cart.php", "q=select%20a%20size", "cmd=start", "a,b/page%20two.php", "next=http://example.org/x"} {
		if !strings.Contains(got, keep) {
			t.Errorf("%s is not listed: %s", keep, got)
		}
	}
	_, errOut, err = urlsRun(t, args...)
	if err != nil || !strings.Contains(errOut, "6 URLs dropped as junk (4 scanner payload, 2 another URL glued into the path or query; -raw keeps them)") {
		t.Errorf("%v\n%s", err, errOut)
	}
	lines, errOut, err = urlsRun(t, append(args, "-raw")...)
	if err != nil || len(lines) != 10 || strings.Contains(errOut, "dropped as junk") {
		t.Errorf("-raw: %d lines %v\n%s", len(lines), err, errOut)
	}
}
