package verify

import "strings"

// Rank orders the checks of a run when several wait: data stores and brokers
// that answer with no credential first, then consoles (a remote control or
// admin surface), then the rest. A lower rank is sent first.
const (
	RankStore   = 0
	RankConsole = 1
	RankOther   = 2
)

// ranks gives the rank of each check's service. A test holds that every check
// is in it, so a new check is ranked on purpose.
var ranks = map[string]int{
	"redis": RankStore, "mongodb": RankStore, "memcached": RankStore, "zookeeper": RankStore,
	"kafka": RankStore, "cassandra": RankStore, "elasticsearch-transport": RankStore,
	"mqtt": RankStore, "amqp": RankStore, "stomp": RankStore, "beanstalkd": RankStore,

	"jdwp": RankConsole, "java-rmi": RankConsole, "x11": RankConsole, "rdp": RankConsole,
	"adb": RankConsole, "smart-install": RankConsole, "checkmk": RankConsole,

	"postgresql": RankOther, "mssql": RankOther, "mysql": RankOther, "oracle-tns": RankOther,
	"ldap": RankOther, "dns": RankOther, "rtsp": RankOther, "sip": RankOther, "socks5": RankOther,
	"smb": RankOther, "netbios-ssn": RankOther, "afp": RankOther, "minecraft": RankOther,
	"xmpp": RankOther, "smtp": RankOther, "clamav": RankOther, "ganglia": RankOther,
}

// webRanks ranks the products the plain HTTP reads are for, by the lowercase
// product name; any other product is RankOther.
var webRanks = map[string]int{
	"elasticsearch": RankStore, "couchdb": RankStore, "etcd": RankStore, "opentsdb": RankStore,
	"influxdb": RankStore, "apache zookeeper": RankStore, "nats": RankStore, "apache druid": RankStore,
	"hadoop hdfs": RankStore,

	"apache spark": RankConsole, "hadoop yarn": RankConsole, "apache flink": RankConsole,
	"apache zeppelin": RankConsole, "kubernetes": RankConsole, "kubelet": RankConsole,
	"docker engine": RankConsole,
}

// RankOfCheck is the rank of a TCP check.
func RankOfCheck(c Check) int {
	if r, ok := ranks[c.Service]; ok {
		return r
	}
	return RankOther
}

// RankOfProduct is the rank of the plain reads of a web product.
func RankOfProduct(product string) int {
	if r, ok := webRanks[strings.ToLower(strings.TrimSpace(product))]; ok {
		return r
	}
	return RankOther
}
