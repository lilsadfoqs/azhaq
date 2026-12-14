package advisory_test

import (
	"bufio"
	"maps"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/lilsadfoqs/azhaq/internal/advisory"
	"github.com/lilsadfoqs/azhaq/internal/portscan"
)

// A product the port scan names reaches the advisories NVD has for it: the
// name as the scan reports it and a version a record covers give that CVE as
// affected. The version and the CVE are read off the NVD record; the comment
// is the record's own range for the CPE the name maps to.
func TestScanProductsReachTheirAdvisories(t *testing.T) {
	ix, err := advisory.Builtin()
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct{ name, version, id string }{
		{"Apache Hadoop", "2.7.3", "CVE-2016-6811"},          // apache:hadoop, 2.2.0 up to 2.7.3
		{"Asterisk PBX", "10.7.0", "CVE-2012-2186"},          // sangoma:asterisk, up to 1.8.15.0 and up to 10.7.0
		{"Bftpd", "1.6.5", "CVE-2007-2010"},                  // bftpd:bftpd, up to 1.7.2
		{"Bitvise WinSSHD", "8.49", "CVE-2023-48795"},        // bitvise:ssh_server, before 9.32
		{"Cerberus ftpd", "5.0.3.1", "CVE-2012-5301"},        // cerberusftp:ftp_server, up to 5.0.3.1
		{"CommuniGate Pro SMTP", "6.1.4", "CVE-2017-16962"},  // communigate:communigate_pro, before 6.2.1
		{"Courier", "1.6", "CVE-2003-0040"},                  // inter7:courier-imap, 1.6 listed
		{"coturn", "4.5.2", "CVE-2026-27624"},                // coturn_project:coturn, before 4.9.0
		{"Erlang epmd", "15.0", "CVE-2026-42792"},            // erlang:erts, 6.0 up to 15.2.7.11 (the record names epmd)
		{"Gene6 ftpd", "2.0", "CVE-1999-1519"},               // gene6:g6_ftp_server, 2.0 listed
		{"glFTPd", "1.17.2", "CVE-2000-0038"},                // glftpd:glftpd, up to 1.17.2
		{"GNU Inetutils FTPd", "1.9.4", "CVE-2021-40491"},    // gnu:inetutils, before 2.2
		{"INN", "2.4.0", "CVE-2004-0045"},                    // isc:inn, 2.4.0 listed
		{"Lotus Domino smtpd", "8.5.1", "CVE-2015-0117"},     // ibm:domino, 8.5.1 listed
		{"MailEnable smtpd", "1.5016", "CVE-2002-2357"},      // mailenable:mailenable, 1.5015 to 1.5018 listed
		{"Mailpit", "1.28.0", "CVE-2026-21859"},              // axllent:mailpit, before 1.28.1
		{"MikroTik router ftpd", "6.48.6", "CVE-2023-32154"}, // mikrotik:routeros, before 6.48.7
		{"Minecraft", "1.16.5", "CVE-2021-35054"},            // minecraft:minecraft, before 1.17.1
		{"MiniUPnPd", "2.3.3", "CVE-2026-5720"},              // miniupnp_project:miniupnpd, before 2.3.10
		{"NcFTPd", "2.4.0", "CVE-1999-1568"},                 // ncftp:ncftpd_server, before 2.4.1
		{"Net-SNMP", "5.0.8", "CVE-2003-0935"},               // net-snmp:net-snmp, 5.0.1 to 5.0.8 listed
		{"Netatalk", "3.1.11", "CVE-2018-1160"},              // netatalk:netatalk, before 3.1.12
		{"OpenLDAP", "2.0.19", "CVE-2002-0045"},              // openldap:openldap, up to 2.0.19
		{"Oracle TNS Listener", "8.1.6", "CVE-2000-0818"},    // oracle:listener, 8.1.6 listed
		{"Oracle TNS Listener", "19.10", "CVE-2025-30733"},   // oracle:rdbms_listener, 19.3 up to 19.26
		{"Pure-FTPd", "1.0.11", "CVE-2011-0418"},             // pureftpd:pure-ftpd, 1.0.11 listed
		{"Pure-FTPd", "1.0.18", "CVE-2004-0656"},             // pureftpd:pureftpd, 1.0.18 listed
		{"Sambar ftpd", "6.4", "CVE-2006-6624"},              // sambar:sambar_server, 6.4 listed
		{"Titan ftpd", "10.47.1892", "CVE-2022-44215"},       // southrivertech:titan_ftp_server, up to 19.0
		{"WS FTPd", "8.6.0", "CVE-2022-27665"},               // progress:ws_ftp_server, 8.6.0 listed
	} {
		leads, err := advisory.MatchIndex([]advisory.Service{{Host: "h", Port: 21, Product: c.name, Version: c.version}}, ix)
		if err != nil {
			t.Fatal(err)
		}
		found := false
		for _, l := range leads {
			if l.AdvisoryID == c.id {
				found = true
				if l.Label != advisory.LabelAffected {
					t.Errorf("%s %s / %s: %s, want affected", c.name, c.version, c.id, l.Label)
				}
			}
		}
		if !found {
			t.Errorf("%s %s has no %s among %d leads (maps to %v)", c.name, c.version, c.id, len(leads), ix.CPEs(c.name))
		}
	}
}

// mapHeader reads the names the header of the product map gives a reason
// for: `# left-out: NAME: reason` (a version that is not the product's
// release, a hosted service, a protocol), `# no-record: NAME: reason` (NVD
// names no product for it) and `# no-version: NAME: reason` (the name has a
// line, but its greeting states no release).
func mapHeader(t *testing.T) (leftOut, noRecord, noVersion map[string]string) {
	t.Helper()
	f, err := os.Open("cpemap.tsv")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	leftOut, noRecord, noVersion = map[string]string{}, map[string]string{}, map[string]string{}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		for tag, into := range map[string]map[string]string{"# left-out: ": leftOut, "# no-record: ": noRecord, "# no-version: ": noVersion} {
			if rest, ok := strings.CutPrefix(sc.Text(), tag); ok {
				name, reason, _ := strings.Cut(rest, ": ")
				if name == "" || strings.TrimSpace(reason) == "" {
					t.Errorf("header line %q has no name and reason", sc.Text())
				}
				if _, dup := into[name]; dup {
					t.Errorf("header names %q twice", name)
				}
				into[name] = reason
			}
		}
	}
	if err := sc.Err(); err != nil {
		t.Fatal(err)
	}
	return leftOut, noRecord, noVersion
}

// Every product the scan names reaches records of the index (the product map
// has a line for it, and NVD has records under that product) or has a reason
// in the map's header, and the header lists nothing the scan does not name or
// the index reaches.
func TestEveryScanProductHasALineOrAReason(t *testing.T) {
	ix, err := advisory.Builtin()
	if err != nil {
		t.Fatal(err)
	}
	hasLine := func(name string) bool { return len(ix.CPEs(name)) > 0 }
	leftOut, noRecord, noVersion := mapHeader(t)
	names := portscan.ProductNames()
	if len(names) < 60 {
		t.Fatalf("the scan names %d products, the list is too short", len(names))
	}
	for _, name := range names {
		_, left := leftOut[name]
		_, none := noRecord[name]
		switch {
		case hasLine(name) && (left || none):
			t.Errorf("%q reaches records and is also listed as left out", name)
		case !hasLine(name) && !left && !none:
			t.Errorf("%q is named by the scan and has no line that reaches records in the product map and no reason in its header", name)
		}
	}
	// A reason is for a name the scan reports or one the detection templates, wappalyzer
	// rules or catalogue report (TestHeaderReasonsAreForReportedNamesThatReachNothing).
	for _, name := range slices.Collect(maps.Keys(noVersion)) {
		if !slices.Contains(names, name) {
			t.Errorf("the header lists %q, which the scan does not name", name)
		}
	}
	for name := range noVersion {
		if !hasLine(name) {
			t.Errorf("%q is listed as stating no version, but reaches no records", name)
		}
	}
}

// A name of the catalogues that folds to the same key as another and has two
// NVD products reaches neither, so a product the scan names in a form both
// fold to needs a line of its own (Pure-FTPd: the catalogues' "pure-ftpd" and
// "pureftpd" are one key, and each is a different NVD product).
func TestScanNameFoldingTwoCatalogueNamesStillReachesBoth(t *testing.T) {
	ix, err := advisory.Builtin()
	if err != nil {
		t.Fatal(err)
	}
	got := ix.CPEs("Pure-FTPd")
	if !slices.Equal(got, []string{"pureftpd:pure-ftpd", "pureftpd:pureftpd"}) {
		t.Errorf("Pure-FTPd reaches %v, want both NVD products", got)
	}
	for _, n := range []string{"pure-ftpd", "pureftpd"} {
		if g := ix.CPEs(n); !slices.Equal(g, got) {
			t.Errorf("%q reaches %v, want what Pure-FTPd does", n, g)
		}
	}
}
