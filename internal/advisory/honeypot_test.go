package advisory

import (
	"testing"

	"github.com/lilsadfoqs/azhaq/types"
)

// A port recognised as a honeypot keeps its row, but its name and version
// are matched against no advisory and given to no verification check.
func TestServicesLeaveOutAHoneypot(t *testing.T) {
	obs := []types.StoredObservation{
		obsOf("azhaq-ports", "ports", map[string]any{"host": "app.test", "ip": "10.0.0.5",
			"services": []map[string]any{
				{"port": 22, "service": "ssh", "product": "OpenSSH", "version": "6.0p1", "honeypot": "Cowrie"},
				{"port": 6379, "service": "redis", "product": "Redis", "version": "7.4.12", "honeypot": "Redis honeypot"},
				{"port": 2222, "service": "ssh", "product": "OpenSSH", "version": "9.6p1"},
			}}),
	}
	for name, got := range map[string][]Service{"Services": Services(obs), "ServicesAnyVersion": ServicesAnyVersion(obs)} {
		if len(got) != 1 || got[0].Port != 2222 {
			t.Errorf("%s: %+v, want only the real service on 2222", name, got)
		}
	}
}
