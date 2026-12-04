package verify

// The plain reads of -verify over HTTP: for a product whose own docs say its
// API or console answers anyone, one GET of the resource that shows it, sent
// with no credential. Like the other checks of -verify it is a read of what
// the service already exposes: no sign-in, no wrong credential and no control
// request is ever sent. Each entry is sourced to the one page that states
// what the resource is.

import (
	"context"
	"fmt"
	"net/http"

	"github.com/lilsadfoqs/azhaq/internal/lazyre"
	"github.com/lilsadfoqs/azhaq/internal/portscan"
	"github.com/lilsadfoqs/azhaq/internal/productname"
)

// UnauthRead is one resource a product's own docs describe, read once with no
// credential.
type UnauthRead struct {
	ID, Product, Path, Source string
	Ports                     []int // the product's documented default ports: default asks them

	// Shown says a response (status, body) shows the product's own content:
	// a signal that would not appear on its sign-in page or a bare refusal.
	Shown func(status int, body []byte) bool

	// Window, when set, gives the part of a body the evidence keeps (the
	// matched key and a short window around it) instead of its start: a
	// configuration read holds secrets beside what it shows.
	Window func(body []byte) string
}

// Check makes u's one GET of origin, with no credential. finding is true only
// when the answer shows u's content (Shown).
func (u UnauthRead) Check(ctx context.Context, d HTTPDoer, origin string) (finding bool, request, evidence string, err error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, origin+u.Path, nil)
	if err != nil {
		return false, "", "", err
	}
	resp, body, err := d.do(ctx, req)
	if err != nil {
		return false, "", "", err
	}
	request = "GET " + u.Path + " with no credential"
	evidence = fmt.Sprintf("unauthenticated: %d %s", resp.StatusCode, u.shown(body))
	return u.Shown(resp.StatusCode, body), request, evidence, nil
}

// shown is the evidence of a body: Window's part of it when it has one, else
// the start of it, with the value of every secret key masked before anything
// is cut, so no cut can leave the front of a value behind.
func (u UnauthRead) shown(body []byte) string {
	s := redactSecrets(string(body))
	if u.Window != nil {
		if w := u.Window([]byte(s)); w != "" {
			s = w
		}
	}
	return excerpt([]byte(s))
}

// secretPair is a JSON member whose key names a secret and its value, or the
// start of a value cut off with the body.
var secretPair = lazyre.New(`(?i)("[^"]*(?:pass|secret|token|key|credential)[^"]*"\s*:\s*)("(?:[^"\\]|\\.)*"|"(?:[^"\\]|\\.)*$|[^,}\]\s]+)`)

// redactSecrets masks the value of every JSON member whose key contains pass,
// secret, token, key or credential.
func redactSecrets(s string) string {
	return secretPair.ReplaceAllString(s, `${1}"[redacted]"`)
}

// init gives the scan the ports of every read, so -p default asks them.
func init() {
	for _, u := range unauthReads {
		portscan.RegisterServicePorts(u.Product, u.Ports...)
	}
}

// UnauthReads is the whole catalog, in the order its checks run.
func UnauthReads() []UnauthRead { return append([]UnauthRead(nil), unauthReads...) }

// ReadsForProduct is the catalog's reads for product, in catalog order.
func ReadsForProduct(product string) []UnauthRead {
	if productname.Key(product) == "" {
		return nil
	}
	var out []UnauthRead
	for _, u := range unauthReads {
		if productname.Same(u.Product, product) {
			out = append(out, u)
		}
	}
	return out
}

func bodyMarker(markers ...string) func(status int, body []byte) bool {
	return func(status int, body []byte) bool { return bodyHasAny(body, markers) }
}

// The windows of OpenTSDB's evidence: the one key (or metric) that was matched
// and its value.
var (
	openTSDBPort = lazyre.New(`"tsd\.network\.port"\s*:\s*"[^"]*"`)
	openTSDBStat = lazyre.New(`"metric"\s*:\s*"tsd\.connectionmgr\.[^"]*"`)
)

var unauthReads = []UnauthRead{
	{
		ID: "spark-master-ui", Product: "Apache Spark", Path: "/",
		// Ports: https://spark.apache.org/docs/latest/security.html (Configuring ports for network security)
		Ports:  []int{8080, 7077, 8081, 4040, 18080},
		Source: "https://spark.apache.org/docs/latest/security.html",
		Shown:  bodyMarker("spark master at", "spark standalone cluster"),
	},
	{
		ID: "yarn-resourcemanager-cluster-info", Product: "Hadoop YARN", Path: "/ws/v1/cluster/info",
		// Ports: https://hadoop.apache.org/docs/stable/hadoop-yarn/hadoop-yarn-common/yarn-default.xml (webapp.address, webapp.https.address)
		Ports:  []int{8088, 8090},
		Source: "https://hadoop.apache.org/docs/stable/hadoop-project-dist/hadoop-common/HttpAuthentication.html",
		Shown:  bodyMarker("resourcemanagerversion", "clusterid"),
	},
	{
		ID: "hdfs-webhdfs-liststatus", Product: "Hadoop HDFS", Path: "/webhdfs/v1/?op=LISTSTATUS",
		// Ports: https://hadoop.apache.org/docs/stable/hadoop-project-dist/hadoop-hdfs/hdfs-default.xml (9870, 9871); 50070 of Hadoop 2: https://hadoop.apache.org/docs/r2.10.2/hadoop-project-dist/hadoop-hdfs/hdfs-default.xml
		Ports:  []int{9870, 9871, 50070},
		Source: "https://hadoop.apache.org/docs/stable/hadoop-project-dist/hadoop-hdfs/WebHDFS.html",
		Shown:  bodyMarker("filestatuses"),
	},
	{
		ID: "flink-rest-overview", Product: "Apache Flink", Path: "/overview",
		// Ports: rest.port of https://nightlies.apache.org/flink/flink-docs-stable/docs/deployment/config/
		Ports:  []int{8081},
		Source: "https://flink.apache.org/what-is-flink/security/",
		Shown:  bodyMarker("flink-version", "taskmanagers"),
	},
	{
		ID: "druid-status", Product: "Apache Druid", Path: "/status",
		// Ports: 8081: the Source page (Coordinator); 8888: https://druid.apache.org/docs/latest/tutorials/ (web console)
		Ports:  []int{8081, 8888},
		Source: "https://druid.apache.org/docs/latest/operations/security-overview/",
		Shown:  bodyMarker("\"modules\"", "\"version\""),
	},
	{
		ID: "zookeeper-adminserver-stat", Product: "Apache ZooKeeper", Path: "/commands/stat",
		// Ports: admin.serverPort 8080 and clientPort 2181 on the Source page
		Ports:  []int{8080, 2181},
		Source: "https://zookeeper.apache.org/doc/current/zookeeperAdmin.html",
		Shown:  bodyMarker("zk_version", "zk_server_state"),
	},
	{
		ID: "elasticsearch-cluster-health", Product: "Elasticsearch", Path: "/_cluster/health",
		// Ports: https://www.elastic.co/guide/en/elasticsearch/reference/current/modules-network.html (http.port 9200-9300)
		Ports:  []int{9200},
		Source: "https://www.elastic.co/guide/en/elasticsearch/reference/7.17/security-minimal-setup.html",
		Shown:  bodyMarker("cluster_name", "\"status\""),
	},
	{
		ID: "influxdb-show-databases", Product: "InfluxDB", Path: "/query?q=SHOW+DATABASES",
		// Ports: https://docs.influxdata.com/influxdb/v1/administration/config/ (http bind-address :8086)
		Ports:  []int{8086},
		Source: "https://docs.influxdata.com/influxdb/v1/administration/authentication_and_authorization/",
		Shown:  bodyMarker("\"results\""),
	},
	{
		ID: "zeppelin-api-version", Product: "Apache Zeppelin", Path: "/api/version",
		// Ports: https://zeppelin.apache.org/docs/latest/quickstart/install.html (127.0.0.1:8080)
		Ports:  []int{8080},
		Source: "https://zeppelin.apache.org/docs/latest/setup/security/shiro_authentication.html",
		Shown:  bodyMarker("\"version\""),
	},
	{
		ID: "kubernetes-api-version", Product: "Kubernetes", Path: "/version",
		// Ports: https://kubernetes.io/docs/reference/networking/ports-and-protocols/
		Ports:  []int{6443},
		Source: "https://kubernetes.io/docs/reference/access-authn-authz/authentication/",
		Shown:  bodyMarker("\"gitversion\""),
	},
	{
		ID: "kubelet-pods", Product: "Kubelet", Path: "/pods",
		// Ports: https://kubernetes.io/docs/reference/networking/ports-and-protocols/
		Ports:  []int{10250},
		Source: "https://kubernetes.io/docs/reference/access-authn-authz/kubelet-authn-authz/",
		Shown:  bodyMarker("\"kind\":\"podlist\""),
	},
	{
		ID: "nats-varz", Product: "NATS", Path: "/varz",
		// Ports: https://docs.nats.io/running-a-nats-service/configuration/monitoring (8222 monitoring, 4222 client)
		Ports:  []int{4222, 8222},
		Source: "https://docs.nats.io/running-a-nats-service/configuration/monitoring",
		Shown:  bodyMarker("\"server_id\""),
	},
	{
		ID: "etcd-health", Product: "etcd", Path: "/health",
		// Ports: https://etcd.io/docs/v3.5/op-guide/configuration/ (client 2379, peer 2380)
		Ports:  []int{2379, 2380},
		Source: "https://etcd.io/docs/v3.5/op-guide/authentication/rbac/",
		Shown:  bodyMarker("\"health\""),
	},
	{
		ID: "docker-engine-version", Product: "Docker Engine", Path: "/version",
		// Ports: 2375, the unencrypted port of the Source page (2376 takes only a client certificate)
		Ports:  []int{2375},
		Source: "https://docs.docker.com/engine/daemon/remote-access/",
		Shown: func(status int, body []byte) bool {
			return status == 200 && bodyHasAny(body, []string{"\"apiversion\""}) && bodyHasAny(body, []string{"\"gitcommit\""})
		},
	},
	{
		ID: "opentsdb-api-config", Product: "OpenTSDB", Path: "/api/config",
		// Ports: the Source pages' example requests: http://localhost:4242
		Ports:  []int{4242},
		Source: "https://opentsdb.net/docs/build/html/api_http/config/index.html",
		Shown: func(status int, body []byte) bool {
			return status == 200 && bodyHasAny(body, []string{"\"tsd.network.port\""})
		},
		Window: func(body []byte) string { return openTSDBPort.FindString(string(body)) },
	},
	{
		ID: "opentsdb-api-stats", Product: "OpenTSDB", Path: "/api/stats",
		Ports:  []int{4242},
		Source: "https://opentsdb.net/docs/build/html/api_http/stats/index.html",
		Shown: func(status int, body []byte) bool {
			return status == 200 && bodyHasAny(body, []string{"\"tsd.connectionmgr."})
		},
		Window: func(body []byte) string { return openTSDBStat.FindString(string(body)) },
	},
}
