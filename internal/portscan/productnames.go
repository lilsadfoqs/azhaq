package portscan

import "slices"

// readerProducts are the product names the protocol readers and the UDP
// parsers set from a fixed text, and headerProducts the ones read from a
// header a peer sends (a Server, User-Agent or SOFTWARE value), which no
// table holds. TestProductNamesCoverTheReaders keeps the first list whole.
var readerProducts = []string{
	"Apache Hadoop", "Apache RocketMQ", "Apache ZooKeeper", "ClickHouse", "Elasticsearch", "Erlang epmd",
	"INN", "Java Debug Wire Protocol", "Java RMI", "MariaDB", "memcached", "Microsoft SQL Server",
	"Microsoft SQL Server Browser", "Microsoft Windows Active Directory LDAP", "MongoDB", "MySQL",
	"Netatalk", "Nping echo", "OpenLDAP", "Oracle TNS Listener", "Oracle WebLogic Server", "PostgreSQL",
	"Redis", "Riak", "Samba smbd", "Ubiquiti", "VNC", "vsftpd", "Minecraft",
}

// headerProducts are products a test of this package reads out of a recorded
// answer: SIP's Server header, STUN's SOFTWARE and SSDP's Server header.
var headerProducts = []string{"Asterisk PBX", "coturn", "MiniUPnPd"}

// ProductNames are the product names the scan reports from its own tables
// and readers, sorted: the greeting and SSH tables, the protocol readers and
// the names it reads out of a peer's header that are known (Net-SNMP is the
// one SNMPv3 engine id names). A name the scan takes from a Server header at
// large is not here.
func ProductNames() []string {
	var out []string
	for _, g := range greetings {
		out = append(out, g.product)
	}
	for _, k := range sshKnown {
		out = append(out, k.product)
	}
	out = append(out, "OpenSSH", "Net-SNMP")
	out = append(out, readerProducts...)
	out = append(out, headerProducts...)
	slices.Sort(out)
	return slices.Compact(out)
}
