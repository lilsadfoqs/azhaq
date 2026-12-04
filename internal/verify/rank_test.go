package verify

import "testing"

// Every check has a rank on purpose, and a data store with no credential is
// sent before a console, and a console before the rest.
func TestEveryCheckHasARank(t *testing.T) {
	for _, c := range Checks() {
		if _, ok := ranks[c.Service]; !ok {
			t.Errorf("check %s (%s) is not in the rank table", c.ID, c.Service)
		}
	}
	for svc := range ranks {
		found := false
		for _, c := range Checks() {
			found = found || c.Service == svc
		}
		if !found {
			t.Errorf("rank table names %s, which has no check", svc)
		}
	}
}

func TestRankOrdersStoresThenConsolesThenTheRest(t *testing.T) {
	rank := func(service string) int {
		for _, c := range Checks() {
			if c.Service == service {
				return RankOfCheck(c)
			}
		}
		t.Fatalf("no check for %s", service)
		return -1
	}
	order := []string{"redis", "mongodb", "memcached", "kafka", "zookeeper", "cassandra", "jdwp", "rdp", "smtp", "mysql"}
	for i := 1; i < len(order); i++ {
		if rank(order[i-1]) > rank(order[i]) {
			t.Errorf("%s (rank %d) must not come after %s (rank %d)", order[i-1], rank(order[i-1]), order[i], rank(order[i]))
		}
	}
	if rank("redis") != RankStore || rank("jdwp") != RankConsole || rank("smtp") != RankOther {
		t.Errorf("redis %d, jdwp %d, smtp %d", rank("redis"), rank("jdwp"), rank("smtp"))
	}
	for p, want := range map[string]int{"Elasticsearch": RankStore, "etcd": RankStore, "Apache Spark": RankConsole, "Some Product": RankOther} {
		if got := RankOfProduct(p); got != want {
			t.Errorf("product %s rank %d, want %d", p, got, want)
		}
	}
}
