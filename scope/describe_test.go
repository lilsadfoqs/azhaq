package scope

import "testing"

func TestDescribe(t *testing.T) {
	cases := []struct {
		rule        string
		deny        bool
		kind, ports string
		addrs       uint64
		opens       string
	}{
		{"example.com", false, "domain", "every port", 0, "example.com and every name under it, on every port"},
		{"*.example.com", false, "domain", "every port", 0, "example.com and every name under it, on every port"},
		{"example.com:8443", false, "domain", "port 8443 only", 0, "example.com and every name under it, on port 8443 only"},
		{"=api.example.com", false, "host", "every port", 0, "the host api.example.com only, none of the names under it, on every port"},
		{"=api.example.com:8443", false, "host", "port 8443 only", 0, "the host api.example.com only, none of the names under it, on port 8443 only"},
		{"127.0.0.1:3001", false, "address", "port 3001 only", 0, "the address 127.0.0.1, on port 3001 only"},
		{"192.0.2.7", false, "address", "every port", 0, "the address 192.0.2.7, on every port"},
		{"[::1]:80", false, "address", "port 80 only", 0, "the address ::1, on port 80 only"},
		{"10.0.0.0/24", false, "range", "every port", 256, "256 addresses (10.0.0.0/24), on every port"},
		{"10.0.0.5/24", false, "range", "every port", 256, "256 addresses (10.0.0.0/24), on every port"},
		{"10.0.0.9/32", true, "range", "every port", 1, "1 address (10.0.0.9/32), on every port"},
		{"10.0.0.9", true, "address", "every port", 0, "the address 10.0.0.9, on every port"},
		{"example.com:8443", true, "domain", "every port", 0, "example.com and every name under it, on every port (a -deny entry ignores the port it names)"},
		{"10.0.0.0/99", false, "invalid", "every port", 0, "not a range a run can read: it matches nothing"},
	}
	for _, c := range cases {
		e := Describe(c.rule, c.deny)
		if e.Kind != c.kind || e.Ports != c.ports || e.Addresses != c.addrs || e.Opens != c.opens || e.Rule != c.rule {
			t.Errorf("Describe(%q, deny=%v) = %+v", c.rule, c.deny, e)
		}
	}
}

// What Describe says about ports is what the matcher does.
func TestDescribeAgreesWithTheMatcher(t *testing.T) {
	r := Rules{Allow: []string{"127.0.0.1:3001", "example.com"}}.Compile()
	if !r.AllowsAddr("127.0.0.1", "3001") || r.AllowsAddr("127.0.0.1", "3002") {
		t.Error("an entry with a port allows that port only")
	}
	if !r.AllowsAddr("www.example.com", "1") {
		t.Error("an entry without a port allows every port, and the names under it")
	}
	r = Rules{Allow: []string{"example.com:8443", "=host.test:9000"}}.Compile()
	if !r.AllowsAddr("www.example.com", "8443") || r.AllowsAddr("www.example.com", "443") {
		t.Error("DOMAIN:PORT allows the names under it on that port only")
	}
	if !r.AllowsAddr("host.test", "9000") || r.AllowsAddr("a.host.test", "9000") || r.AllowsAddr("host.test", "80") {
		t.Error("=HOST:PORT allows that host on that port only")
	}
	r = Rules{Deny: []string{"example.com:8443"}}.Compile()
	if r.AllowsAddr("example.com", "80") || r.AllowsAddr("example.com", "8443") {
		t.Error("a -deny entry keeps its host out on every port")
	}
}
