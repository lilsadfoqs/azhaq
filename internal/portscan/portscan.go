// Package portscan finds open TCP ports with full connects (no raw
// sockets, no root) at a set rate, reads what a service says first, and
// asks one that says nothing whether it speaks HTTP or TLS.
package portscan

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/lilsadfoqs/azhaq/internal/certfacts"
	"github.com/lilsadfoqs/azhaq/internal/egress"
	"github.com/lilsadfoqs/azhaq/internal/limit"
	"github.com/lilsadfoqs/azhaq/internal/neterr"
)

// Top lists are nmap's most frequent TCP ports, as naabu ships them (MIT,
// projectdiscovery/naabu pkg/runner/ports.go).
const (
	top100  = "7,9,13,21-23,25-26,37,53,79-81,88,106,110-111,113,119,135,139,143-144,179,199,389,427,443-445,465,513-515,543-544,548,554,587,631,646,873,990,993,995,1025-1029,1110,1433,1720,1723,1755,1900,2000-2001,2049,2121,2717,3000,3128,3306,3389,3986,4899,5000,5009,5051,5060,5101,5190,5357,5432,5631,5666,5800,5900,6000-6001,6646,7070,8000,8008-8009,8080-8081,8443,8888,9100,9999-10000,32768,49152-49157"
	top1000 = "1,3-4,6-7,9,13,17,19-26,30,32-33,37,42-43,49,53,70,79-85,88-90,99-100,106,109-111,113,119,125,135,139,143-144,146,161,163,179,199,211-212,222,254-256,259,264,280,301,306,311,340,366,389,406-407,416-417,425,427,443-445,458,464-465,481,497,500,512-515,524,541,543-545,548,554-555,563,587,593,616-617,625,631,636,646,648,666-668,683,687,691,700,705,711,714,720,722,726,749,765,777,783,787,800-801,808,843,873,880,888,898,900-903,911-912,981,987,990,992-993,995,999-1002,1007,1009-1011,1021-1100,1102,1104-1108,1110-1114,1117,1119,1121-1124,1126,1130-1132,1137-1138,1141,1145,1147-1149,1151-1152,1154,1163-1166,1169,1174-1175,1183,1185-1187,1192,1198-1199,1201,1213,1216-1218,1233-1234,1236,1244,1247-1248,1259,1271-1272,1277,1287,1296,1300-1301,1309-1311,1322,1328,1334,1352,1417,1433-1434,1443,1455,1461,1494,1500-1501,1503,1521,1524,1533,1556,1580,1583,1594,1600,1641,1658,1666,1687-1688,1700,1717-1721,1723,1755,1761,1782-1783,1801,1805,1812,1839-1840,1862-1864,1875,1900,1914,1935,1947,1971-1972,1974,1984,1998-2010,2013,2020-2022,2030,2033-2035,2038,2040-2043,2045-2049,2065,2068,2099-2100,2103,2105-2107,2111,2119,2121,2126,2135,2144,2160-2161,2170,2179,2190-2191,2196,2200,2222,2251,2260,2288,2301,2323,2366,2381-2383,2393-2394,2399,2401,2492,2500,2522,2525,2557,2601-2602,2604-2605,2607-2608,2638,2701-2702,2710,2717-2718,2725,2800,2809,2811,2869,2875,2909-2910,2920,2967-2968,2998,3000-3001,3003,3005-3006,3011,3017,3030-3031,3052,3071,3077,3128,3168,3211,3221,3260-3261,3268-3269,3283,3300-3301,3306,3322-3325,3333,3351,3367,3369-3372,3389-3390,3404,3476,3493,3517,3527,3546,3551,3580,3659,3689-3690,3703,3737,3766,3784,3800-3801,3809,3814,3826-3828,3851,3869,3871,3878,3880,3889,3905,3914,3918,3920,3945,3971,3986,3995,3998,4000-4006,4045,4111,4125-4126,4129,4224,4242,4279,4321,4343,4443-4446,4449,4550,4567,4662,4848,4899-4900,4998,5000-5004,5009,5030,5033,5050-5051,5054,5060-5061,5080,5087,5100-5102,5120,5190,5200,5214,5221-5222,5225-5226,5269,5280,5298,5357,5405,5414,5431-5432,5440,5500,5510,5544,5550,5555,5560,5566,5631,5633,5666,5678-5679,5718,5730,5800-5802,5810-5811,5815,5822,5825,5850,5859,5862,5877,5900-5904,5906-5907,5910-5911,5915,5922,5925,5950,5952,5959-5963,5985-5989,5998-6007,6009,6025,6059,6100-6101,6106,6112,6123,6129,6156,6346,6389,6502,6510,6543,6547,6565-6567,6580,6646,6666-6669,6689,6692,6699,6779,6788-6789,6792,6839,6881,6901,6969,7000-7002,7004,7007,7019,7025,7070,7100,7103,7106,7200-7201,7402,7435,7443,7496,7512,7625,7627,7676,7741,7777-7778,7800,7911,7920-7921,7937-7938,7999-8002,8007-8011,8021-8022,8031,8042,8045,8080-8090,8093,8099-8100,8180-8181,8192-8194,8200,8222,8254,8290-8292,8300,8333,8383,8400,8402,8443,8500,8600,8649,8651-8652,8654,8701,8800,8873,8888,8899,8994,9000-9003,9009-9011,9040,9050,9071,9080-9081,9090-9091,9099-9103,9110-9111,9200,9207,9220,9290,9415,9418,9485,9500,9502-9503,9535,9575,9593-9595,9618,9666,9876-9878,9898,9900,9917,9929,9943-9944,9968,9998-10004,10009-10010,10012,10024-10025,10082,10180,10215,10243,10566,10616-10617,10621,10626,10628-10629,10778,11110-11111,11967,12000,12174,12265,12345,13456,13722,13782-13783,14000,14238,14441-14442,15000,15002-15004,15660,15742,16000-16001,16012,16016,16018,16080,16113,16992-16993,17877,17988,18040,18101,18988,19101,19283,19315,19350,19780,19801,19842,20000,20005,20031,20221-20222,20828,21571,22939,23502,24444,24800,25734-25735,26214,27000,27352-27353,27355-27356,27715,28201,30000,30718,30951,31038,31337,32768-32785,33354,33899,34571-34573,35500,38292,40193,40911,41511,42510,44176,44442-44443,44501,45100,48080,49152-49161,49163,49165,49167,49175-49176,49400,49999-50003,50006,50300,50389,50500,50636,50800,51103,51493,52673,52822,52848,52869,54045,54328,55055-55056,55555,55600,56737-56738,57294,57797,58080,60020,60443,61532,61900,62078,63331,64623,64680,65000,65129,65389"
)

// Ports parses a comma-separated list whose parts are each a name
// (top-100, top-1000, full), a port or a range: "top-100,8888-8890". "none"
// alone is no ports; an empty spec is the first pass of the default scan (DefaultPorts).
// Compact writes ports as Ports reads them, runs as ranges: 1-1000,8080.
func Compact(ports []int) string {
	ps := slices.Clone(ports)
	slices.Sort(ps)
	ps = slices.Compact(ps)
	var b strings.Builder
	for i := 0; i < len(ps); {
		j := i
		for j+1 < len(ps) && ps[j+1] == ps[j]+1 {
			j++
		}
		if b.Len() > 0 {
			b.WriteByte(',')
		}
		if j > i {
			fmt.Fprintf(&b, "%d-%d", ps[i], ps[j])
		} else {
			fmt.Fprintf(&b, "%d", ps[i])
		}
		i = j + 1
	}
	return b.String()
}

func Ports(spec string) ([]int, error) {
	return parseList(spec, DefaultName, func(w string) (string, bool) {
		switch w {
		case DefaultName:
			return Compact(DefaultPorts()), true
		case "top-100", "top100":
			return top100, true
		case "top-1000", "top1000":
			return top1000, true
		case "full", "all", "-":
			return "1-65535", true
		}
		return "", false
	}, "TCP takes default, top-100, top-1000 or full", map[string]string{"top": "the UDP list", "top-udp": "the UDP list"})
}

// parseList reads a port spec for Ports and UDPPorts: def stands for an
// empty spec, name expands a list name, and other names the lists of the
// other protocol, so a mistake between the two says what to use.
func parseList(spec, def string, name func(string) (string, bool), takes string, other map[string]string) ([]int, error) {
	spec = strings.ToLower(strings.TrimSpace(spec))
	switch spec {
	case "":
		spec = def
	case "none":
		return nil, nil
	}
	seen := map[int]bool{}
	var out []int
	for _, part := range strings.Split(spec, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if list, ok := name(part); ok {
			part = list
		} else if what, ok := other[part]; ok {
			return nil, fmt.Errorf("bad port %q: %s (%s is %s)", part, takes, part, what)
		}
		for _, r := range strings.Split(part, ",") {
			lo, hi, isRange := strings.Cut(r, "-")
			a, err := strconv.Atoi(lo)
			if err != nil {
				return nil, fmt.Errorf("bad port %q", r)
			}
			b := a
			if isRange {
				if b, err = strconv.Atoi(hi); err != nil {
					return nil, fmt.Errorf("bad port range %q", r)
				}
			}
			if a < 1 || b > 65535 || a > b {
				return nil, fmt.Errorf("bad port range %q", r)
			}
			for p := a; p <= b; p++ {
				if !seen[p] {
					seen[p] = true
					out = append(out, p)
				}
			}
		}
	}
	sort.Ints(out)
	return out, nil
}

// Open is one open port and what its service said, if anything. A
// service that speaks TLS gives the names of its certificate: the
// subject's common name and its alternative names, as httpx calls them.
type Open struct {
	Port      int      `json:"port"`
	Service   string   `json:"service,omitempty"`
	Banner    string   `json:"banner,omitempty"`
	Product   string   `json:"product,omitempty"`
	Title     string   `json:"title,omitempty"` // the HTML title of GET /, when the answer names no product
	Version   string   `json:"version,omitempty"`
	Extra     string   `json:"extrainfo,omitempty"` // what the answer says beside product and version: a Server header's runtime, an SSH comment
	TLS       bool     `json:"tls,omitempty"`
	TLSVers   string   `json:"tls_version,omitempty"` // tls10 to tls13, what the handshake negotiated
	Cipher    string   `json:"cipher,omitempty"`      // the suite it negotiated
	SubjectCN string   `json:"subject_cn,omitempty"`
	SubjectAN []string `json:"subject_an,omitempty"`
	// Cert is what the certificate of the handshake states, judged for the host asked.
	Cert    *certfacts.Facts `json:"certificate,omitempty"`
	Scripts []Script         `json:"scripts,omitempty"` // an imported nmap scan's script output for the port

	// VersionRange is what an answer's features allow (the majors that speak one protocol
	// version) and VersionBasis the answer it was read from: an inference, never a version.
	// Version is only what the service states, and advisories are not matched on a range.
	VersionRange string `json:"version_range,omitempty"`
	VersionBasis string `json:"version_range_basis,omitempty"`

	// Honeypot names the decoy whose signature the answers match. The
	// identification stays as the decoy stated it, but advisories and
	// -verify are not run on it.
	Honeypot string `json:"honeypot,omitempty"`

	// Usual is the registered name of the port, kept when -detect none leaves
	// Service empty: it only tells a web port from another, and is not output.
	Usual string `json:"-"`

	again bool // a server-first port that said nothing: asked once more after the pass

	rpc *rpcListing // what an rpcbind port listed, to name the ports it lists
}

// Script is what one nmap script printed for a port: kept as it was, as
// evidence of what nmap said, not as a finding.
type Script struct {
	ID     string `json:"id"`
	Output string `json:"output,omitempty"`
}

// Scanner connects to ports at a set total rate.
type Scanner struct {
	Rate    float64       // connection attempts per second, all hosts together, a fixed ceiling; 0 is the adaptive pace from DefaultRate to Ceiling (pace.go), loopback unpaced
	Workers int           // connects in flight; 0 means 100
	Timeout time.Duration // per connect; 0 means 1.5 s
	Banner  time.Duration // how long to wait for a service to speak (and, with Timeout, for the answer to a probe); 0 means 1.5 s; <0 skips both
	// MinRate is the least the adaptive pace backs off to (0: 200), Ceiling the
	// most it rises to (0: AdaptiveCeiling, never under DefaultRate). A given
	// Rate is touched by neither.
	MinRate, Ceiling float64
	// Take, when set, is asked before each connect, the TLS probe's
	// included; an error stops the scan and is returned (the run's
	// request budget is spent).
	Take func() error
	// Give, when set, gives back what Take counted for a connect that was
	// not made after all (a stop came between the count and the connect).
	Give func()
	// Opened, when set, hears of each port that accepted a connection, before
	// the port is asked what it is.
	Opened func(ip string, port int)
	// UserAgent goes on the HTTP probe: a CDN's bot manager may hold a
	// request without a browser's open.
	UserAgent string
	// Retries is how many more times a port that neither accepted nor
	// refused is asked: 0 is the default policy (once, when few did not
	// answer), n is n more passes over all of them, negative is never.
	Retries int
	// Order is the order the ports of an address are asked in; Seed makes a
	// shuffled order repeat (0: a new one each run).
	Order Order
	Seed  int64
	// Threshold stops asking an address after this many open ports (0: no
	// limit): a host that answers every port is a tarpit or a SYN proxy.
	Threshold int
	// Unnamed is how many open ports of an address no probe could name
	// before its other silent ports are no longer run down the protocol
	// list: 0 is 6, below 0 no limit.
	Unnamed int
	// Detect is how much is asked of an open port; the default asks it all.
	Detect Detect
	// SourceIP is the local address connects are made from (0: the
	// system's choice); a target of the other family is asked from the
	// system's.
	SourceIP net.IP
	// Payload is sent on each open connection before anything is read.
	Payload []byte
	// Proxy is a SOCKS5 proxy (host:port) the TCP connects go through;
	// ProxyAuth is "user:password" for it. The service probes of Detect
	// DetectAll dial on their own, so a scan through a proxy asks no more
	// than DetectBanner does (the caller lowers it).
	Proxy, ProxyAuth string

	once       sync.Once
	limiter    *limit.Limiter
	loopPaced  bool
	paceLoop   bool          // tests: pace loopback too, to try the adaptive pace on it
	pacer      *pacer        // the adaptive connect pace (nil: Rate holds)
	conns      chan struct{} // connections in flight, over every address
	udpWorkers int
	pd         *egress.PortDialer // every connect of the scan is made by it
	runSeed    int64

	mu      sync.Mutex
	unnamed map[string]int // per address: open ports no probe could name
	skipped map[string]int // per address: ports not run down the ladder after that
	stop    error          // the budget error a probe of a service met
	dead    error          // the proxy failed: no port is answered while it does
}

// Detect says how much a scan asks of a port that accepted.
type Detect int

const (
	// DetectAll reads what the service says, asks one that says nothing
	// for HTTP, TLS and the other protocols it knows, and looks again at a
	// greeter that was late: at most maxProbes connects after the first.
	DetectAll Detect = iota
	// DetectBanner reads what the service says on the one connection, and
	// sends nothing.
	DetectBanner
	// DetectNone closes the connection at once: an open port is one that
	// accepted, as in naabu without -sV.
	DetectNone
)

// Order says how a scan lists the ports of an address.
type Order int

const (
	// OrderAscending is by number.
	OrderAscending Order = iota
	// OrderTiered asks the most common ports first (nmap's top 100, then
	// the rest of its top 1000, then the others), each tier in a random
	// order: a scan cut short has covered the likeliest ports, and the
	// connects of a sweep do not arrive in a row.
	OrderTiered
)

// DefaultRate is the connects per second a scan that sets none starts at:
// naabu's for a connect scan. Its pace then follows the answers (pace.go).
const DefaultRate = 1500

func (s *Scanner) init() {
	s.once.Do(func() {
		s.loopPaced = s.Rate > 0 || s.paceLoop
		// Through a proxy the round trip is the proxy's: the pace is fixed.
		adaptive := s.Rate <= 0 && s.Proxy == ""
		if s.Rate <= 0 {
			s.Rate = DefaultRate
		}
		ceil := s.Rate
		if adaptive {
			ceil = AdaptiveCeiling
			if s.Ceiling > 0 {
				ceil = s.Ceiling
			}
			s.pacer = newPacer(s.Rate, max(s.MinRate, paceFloor), ceil)
			ceil = s.pacer.ceil
		}
		s.udpWorkers = 100
		if s.Workers > 0 {
			s.udpWorkers = s.Workers
		}
		if s.Workers <= 0 {
			// As many in flight as the rate can use: a host that drops
			// connects holds each for the whole timeout.
			s.Workers = min(max(int(ceil), 100), 20000)
		}
		s.Workers = min(s.Workers, fdBudget())
		s.conns = make(chan struct{}, s.Workers)
		s.runSeed = s.Seed
		if s.runSeed == 0 {
			s.runSeed = time.Now().UnixNano()
		}
		waitAdapts := s.Timeout <= 0 // not asked for: the wait follows the round trip
		if s.Timeout <= 0 {
			s.Timeout = 1500 * time.Millisecond
		}
		if s.Banner == 0 {
			s.Banner = 1500 * time.Millisecond
		}
		// A rate given is a ceiling in every second of the ledger: the bucket
		// holds 4% of a second (a batch at least), not a tenth to spend at
		// once. It is the same for the other rates a user gives, and it lets
		// a stall of a few tens of ms be made up, so that a scan is not left
		// under its rate.
		burst := max(1, int(s.Rate/10))
		if s.pacer == nil {
			burst = max(s.batch(), int(s.Rate/25))
		}
		s.limiter = limit.New(s.Rate, burst)
		s.pd = egress.NewPortDialer(s.Timeout, s.SourceIP, s.Proxy, s.ProxyAuth)
		if waitAdapts {
			s.pd.Adapt()
		}
	})
}

// Scan connects to each port of ip and returns the open ones.
func (s *Scanner) Scan(ctx context.Context, host, ip string, ports []int) ([]Open, error) {
	r, err := s.ScanEach(ctx, host, ip, ports)
	return r.Open, err
}

// Report is what one address's scan found.
type Report struct {
	Open []Open
	// Silent are the ports that neither accepted nor refused a connect
	// (a timeout, an ICMP unreachable): filtered, or dropped on the way.
	Silent []int
	// Unprobed counts the open ports whose protocol was not asked for
	// after several others on the address could not be named.
	Unprobed int
	// Asked is how many ports were asked before the scan ended; fewer than
	// the list when Threshold stopped it.
	Asked int
	// Threshold is set when the address had as many open ports as the
	// scanner's Threshold, and its other ports were left unasked.
	Threshold bool
}

// ScanEach connects to each port of ip and says which are open and
// which never answered. host is the name the probes of silent ports ask
// for (the Host header, the TLS server name); empty, ip. A port that did
// not answer is asked again after the others (see Scanner.Retries): by
// default once, when few did not answer, as a loaded or lossy host drops a
// SYN now and then, while a firewall that drops nearly everything would
// only double the scan. A port whose service greets first and said
// nothing gets a second connection too.
func (s *Scanner) ScanEach(ctx context.Context, host, ip string, ports []int) (Report, error) {
	return s.ScanEachFn(ctx, host, ip, ports, nil)
}

// ScanEachFn is ScanEach that tells found each open port as soon as it is
// named, while the rest of the address is still being asked. found is called
// from the scan's own goroutines, so it must be safe to call at once. A
// server-first port that said nothing is not told: the second look names it
// in the report.
func (s *Scanner) ScanEachFn(ctx context.Context, host, ip string, ports []int, found func(Open)) (Report, error) {
	s.init()
	var r Report
	var err error
	ports = s.ordered(ip, ports)
	var asked, slow int
	var lost []int
	backoffs := s.backoffs()
	r.Open, r.Silent, lost, asked, slow, err = s.pass(ctx, host, ip, ports, found, true, 0)
	r.Asked = asked
	r.Threshold = s.Threshold > 0 && len(r.Open) >= s.Threshold
	answers := asked - len(r.Silent) // what the address has answered: open or refused
	for try := 0; err == nil && !r.Threshold && len(r.Silent) > 0; try++ {
		again := r.Silent
		if !s.again(try, len(r.Silent), len(ports)) {
			// Too many to ask all again, but the pace backed off for timeouts
			// of this address's ports: those were lost to it, and are asked,
			// until none is.
			if s.Retries != 0 || len(lost) == 0 || s.backoffs() == backoffs || try >= maxLossPasses {
				break
			}
			again = lost
		}
		if slow > 0 {
			err = s.settle(ctx)
			if err != nil {
				break
			}
		}
		var more []Open
		var left []int
		var n int
		more, left, lost, n, slow, err = s.pass(ctx, host, ip, again, found, false, answers)
		answers += n - len(left)
		r.Open = append(r.Open, more...)
		// What was not asked again stays silent with what still is.
		if len(again) < len(r.Silent) {
			left = append(left, subtract(r.Silent, again)...)
		}
		r.Silent = left
	}
	if err == nil {
		err = s.secondLook(ctx, host, ip, r.Open)
	}
	nameFromRPCBind(r.Open)
	sort.Slice(r.Open, func(i, j int) bool { return r.Open[i].Port < r.Open[j].Port })
	sort.Ints(r.Silent)
	s.mu.Lock()
	r.Unprobed = s.skipped[ip]
	if err == nil {
		err = s.stop
	}
	s.mu.Unlock()
	return r, err
}

// settle waits a connect timeout before the silent ports are asked again:
// a listener whose accept queue is full makes Linux drop the SYN, and the
// connect gets in only once the service has drained it. Capped, so a long
// timeout does not stall a scan.
func (s *Scanner) settle(ctx context.Context) error {
	t := time.NewTimer(min(s.Timeout, settleMax))
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// settleMax caps the wait before a pass over the silent ports.
const settleMax = 3 * time.Second

// again says whether another pass over the silent ports follows try
// earlier ones.
func (s *Scanner) again(try, silent, ports int) bool {
	switch {
	case s.Retries < 0:
		return false
	case s.Retries > 0:
		return try < s.Retries
	}
	return try == 0 && silent <= max(retryFloor, ports/10)
}

// wait paces a connect. This machine's loopback is not paced unless a rate
// was given, the scan's own or the run's -rate: no network to spare (a full
// scan of 127.0.0.1 took 218 s at 300/s).
//
// Every connect counts against the pace the user's ceiling holds: the probes of
// an open port and a second look go through the adaptive pace's bucket as the
// connects of a pass do, not through a bucket of their own.
func (s *Scanner) wait(ctx context.Context, ip string) error { return s.waitConnects(ctx, ip, 1) }

// waitN paces n connects at once: one wake-up of the timer for all of them.
// The run's -rate paces them too, as it does every request to a target, so
// that the connects and the requests share it.
func (s *Scanner) waitN(ctx context.Context, ip string, n int) error {
	return s.waitOn(ctx, s.limiter, ip, n)
}

// waitConnects is waitN for connects: at the adaptive pace when the scan has
// one. The datagrams keep the start rate.
func (s *Scanner) waitConnects(ctx context.Context, ip string, n int) error {
	if s.pacer == nil {
		return s.waitN(ctx, ip, n)
	}
	return s.waitOn(ctx, s.pacer.lim, ip, n)
}

// paces says the connects to ip are held to the pace: loopback is not unless
// a rate was given.
func (s *Scanner) paces(ip string) bool {
	a := net.ParseIP(ip)
	return a == nil || !a.IsLoopback() || s.loopPaced
}

func (s *Scanner) waitOn(ctx context.Context, lim *limit.Limiter, ip string, n int) error {
	if s.paces(ip) {
		if err := lim.WaitN(ctx, "", n); err != nil {
			return err
		}
	}
	if egress.Rate() > 0 {
		return egress.PaceN(ctx, n)
	}
	return ctx.Err()
}

// batch is how many connects of a pass have their ledger lines written
// together: none beyond one below a rate of 1,000 a second, where a write
// for each costs the scan nothing that matters.
func (s *Scanner) batch() int {
	r := s.Rate
	if s.pacer != nil {
		r = s.pacer.ceil // the pace may rise to it
	}
	if r < 1000 {
		return 1
	}
	return min(int(r/500), 32)
}

// backoffs is how many times the adaptive pace has backed off so far.
func (s *Scanner) backoffs() int {
	if s.pacer == nil {
		return 0
	}
	return s.pacer.Backoffs()
}

// subtract is the ints of all that are not in some.
func subtract(all, some []int) []int {
	in := make(map[int]bool, len(some))
	for _, p := range some {
		in[p] = true
	}
	var out []int
	for _, p := range all {
		if !in[p] {
			out = append(out, p)
		}
	}
	return out
}

// retryFloor: up to this many silent ports are asked again whatever
// share of the scan they are.
const retryFloor = 64

// maxLossPasses is how many times the ports lost to a pace that was too high
// are asked again.
const maxLossPasses = 3

// pass connects once to each port, at the scanner's rate, and says how
// many it asked (all of them unless the threshold of open ports stopped it)
// and how many of the silent ones timed out rather than failed at once. lost
// are those of the silent that timed out while the address answered others:
// what a pace that was too high costs. With track set, the Progress function
// of ctx hears what is finished while it goes. answers is how many the address
// gave in earlier passes.
func (s *Scanner) pass(ctx context.Context, host, ip string, ports []int, found func(Open), track bool, answers int) (open []Open, silent, lost []int, asked, slow int, err error) {
	var mu sync.Mutex
	var wg sync.WaitGroup
	var stop error
	var pc *passPace // tells the adaptive pace what the answers say
	if s.pacer != nil && s.paces(ip) {
		// Only the first pass moves the pace: a pass over ports a high pace
		// lost is asked at the pace it came to.
		pc = &passPace{p: s.pacer, feed: track}
		pc.ans.Store(int32(answers))
	}
	full := func() bool {
		mu.Lock()
		defer mu.Unlock()
		return s.Threshold > 0 && len(open) >= s.Threshold
	}
	var prog *progress
	if fn, _ := ctx.Value(progressKey{}).(func(Progress)); fn != nil && track {
		prog = &progress{fn: fn, ports: ports, state: make([]uint8, len(ports)), opens: map[int]Open{}}
	}
	// The connects go out in small batches, their ledger lines written
	// together (before any of them goes): at 10,000 a second a write for
	// each line was a tenth of the scan's CPU.
	k := s.batch()
	var bmu sync.Mutex // guards batch: a timer starts a batch the loop is slow to fill
	var batch []int    // indexes into ports
	var flush *time.Timer
	jobs := make(chan int)
	// record notes what a connect found, and frees its place.
	record := func(i int, o Open, state portState) {
		defer func() { <-s.conns }()
		if state == portOpen && found != nil && !o.again {
			found(o)
		}
		mu.Lock()
		switch state {
		case portOpen:
			open = append(open, o)
		case portSilent, portTimedOut:
			silent = append(silent, ports[i])
			if state == portTimedOut {
				slow++
				if pc.timedOut() {
					lost = append(lost, ports[i])
				}
			} else {
				pc.unanswered()
			}
		}
		if prog != nil {
			prog.done(i, state, o, ctx.Err() != nil)
		}
		mu.Unlock()
	}
	work := func(i int) {
		o, state, rtt := s.probe(ctx, host, ip, ports[i])
		if (state == portOpen || state == portClosed) && ctx.Err() == nil {
			pc.answered(rtt)
		}
		record(i, o, state)
	}
	// batched: the batch is connected by one poll on one goroutine, and only
	// a port that accepted gets a goroutine of its own, to be named.
	batched := k > 1 && s.pd.CanBatch(ip)
	connect := func(idx []int, addrs []string) {
		ps := make([]int, len(idx))
		for j, i := range idx {
			ps[j] = ports[i]
		}
		var closed []int // refused: nothing to keep but the progress, noted once below
		s.pd.TCPBatchAddrs(ctx, host, ip, ps, addrs, func(j int, c net.Conn, rtt time.Duration, err error) {
			i := idx[j]
			if err != nil {
				state := s.failed(ctx, err)
				if state == portClosed && ctx.Err() == nil {
					pc.answered(rtt) // refused: an answer
				}
				if state == portClosed && prog != nil {
					closed = append(closed, i)
					<-s.conns
				} else if state == portClosed {
					<-s.conns // nothing else is kept of a closed port
				} else {
					record(i, Open{}, state)
				}
				return
			}
			pc.answered(rtt)
			wg.Add(1)
			go func() {
				defer wg.Done()
				o, state := s.probeConn(ctx, host, ip, ps[j], c, rtt)
				record(i, o, state)
			}()
		})
		if len(closed) > 0 {
			mu.Lock()
			for _, i := range closed {
				prog.done(i, portClosed, Open{}, ctx.Err() != nil)
			}
			mu.Unlock()
		}
	}
	// launchLocked starts the batch (the caller holds bmu).
	launchLocked := func() {
		if flush != nil {
			flush.Stop()
			flush = nil
		}
		if len(batch) == 0 {
			return
		}
		var addrs []string
		if k > 1 {
			addrs = make([]string, len(batch))
			for j, i := range batch {
				addrs[j] = net.JoinHostPort(ip, strconv.Itoa(ports[i]))
			}
			s.pd.Reserve(ctx, host, addrs)
		}
		if batched {
			idx := slices.Clone(batch)
			wg.Add(1)
			go func() {
				defer wg.Done()
				connect(idx, addrs)
			}()
			batch = batch[:0]
			return
		}
		for _, i := range batch {
			// An idle worker takes it, else a new one starts: a goroutine's
			// stack grows once, not for each connect.
			select {
			case jobs <- i:
			default:
				wg.Add(1)
				go func(i int) {
					defer wg.Done()
					for ok := true; ok; i, ok = <-jobs {
						work(i)
					}
				}(i)
			}
		}
		batch = batch[:0]
	}
	launch := func() {
		bmu.Lock()
		launchLocked()
		bmu.Unlock()
	}
	add := func(i int) {
		bmu.Lock()
		defer bmu.Unlock()
		batch = append(batch, i)
		switch {
		case len(batch) >= k:
			launchLocked()
		case len(batch) == 1:
			// A wait or a count that blocks must not hold a connect back for long.
			flush = time.AfterFunc(2*time.Millisecond, launch)
		}
	}
	stopTicks := func() {}
	if prog != nil {
		stopTicks = prog.every(&mu, func() int { return asked })
	}
	paid := 0 // connects whose place in the pace is already taken
	for i := range ports {
		if full() {
			break
		}
		if stop = s.proxyDead(); stop != nil {
			break
		}
		if paid == 0 {
			// The pace is taken for the next batch at once: one wake-up of the
			// timer for all of them, not one each.
			paid = min(k, len(ports)-i)
			if err := s.waitConnects(ctx, ip, paid); err != nil {
				stop = paceStop(err)
				break
			}
		}
		paid--
		if s.Take != nil {
			if stop = s.Take(); stop != nil {
				break
			}
		}
		got := true
		select {
		case s.conns <- struct{}{}:
		default:
			launch() // never wait for a worker while holding ones not yet started
			select {
			case <-ctx.Done():
				got = false
			case s.conns <- struct{}{}:
			}
		}
		if ctx.Err() != nil {
			if got {
				<-s.conns
			}
			s.give() // counted, never connected
			break
		}
		mu.Lock()
		asked++
		mu.Unlock()
		add(i)
	}
	launch()
	close(jobs)
	wg.Wait()
	stopTicks()
	if prog != nil {
		prog.last(&mu, asked, ctx.Err() != nil)
	}
	if stop == nil {
		stop = s.proxyDead()
	}
	if stop != nil {
		return open, silent, lost, asked, slow, stop
	}
	return open, silent, lost, asked, slow, ctx.Err()
}

// paceStop is a refused wait for the pace that ends the scan: the kill file
// or the budget. A context ending is reported by the scan's own ctx.Err.
func paceStop(err error) error {
	if errors.Is(err, neterr.ErrBudget) {
		return err
	}
	return nil
}

// proxyDead is the failure of the proxy a connect met, which ends the scan:
// the ports it left unasked are not closed.
func (s *Scanner) proxyDead() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.dead
}

type portState int

const (
	portClosed portState = iota // refused: nothing listens
	portOpen
	portSilent   // no answer either way, and an error at once (unreachable)
	portTimedOut // no answer either way within the timeout
)

// selfConnect says a dial connected the socket to itself: a connect from
// the ephemeral range to a closed local port can pick that port as its
// source and meet itself (simultaneous open). Nothing listens there.
func selfConnect(c net.Conn) bool {
	l, r := c.LocalAddr(), c.RemoteAddr()
	return l != nil && r != nil && l.String() == r.String()
}

// refused says a failed dial was an answer: nothing listens. Through a
// proxy the refusal is the proxy's text.
func refused(err error) bool {
	if err == egress.ErrRefused {
		return true // the batch's own: unwrapping it allocated twice for each port
	}
	var pe *egress.ProxyError
	if errors.As(err, &pe) {
		return false // the proxy was not reached: nothing was asked of the port
	}
	return errors.Is(err, syscall.ECONNREFUSED) || strings.Contains(err.Error(), "connection refused")
}

// probe is one connect, with how long it took to be answered.
func (s *Scanner) probe(ctx context.Context, host, ip string, port int) (Open, portState, time.Duration) {
	addr := net.JoinHostPort(ip, strconv.Itoa(port))
	t0 := time.Now()
	conn, err := s.pd.TCP(ctx, host, addr)
	rtt := time.Since(t0)
	if err != nil {
		return Open{}, s.failed(ctx, err), rtt
	}
	o, state := s.probeConn(ctx, host, ip, port, conn, rtt)
	return o, state, rtt
}

// failed is what a connect that did not connect says of its port: refused
// (closed), no answer within the timeout, or no answer either way.
func (s *Scanner) failed(ctx context.Context, err error) portState {
	if err == egress.ErrRefused {
		return portClosed
	}
	var pe *egress.ProxyError
	if errors.As(err, &pe) && ctx.Err() == nil {
		s.mu.Lock()
		if s.dead == nil {
			s.dead = pe
		}
		s.mu.Unlock()
		return portSilent
	}
	if refused(err) || ctx.Err() != nil {
		return portClosed
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return portTimedOut
	}
	return portSilent
}

// probeConn is probe once the port has accepted: what it says, and what it
// answers, name its service. It closes conn.
func (s *Scanner) probeConn(ctx context.Context, host, ip string, port int, conn net.Conn, rtt time.Duration) (Open, portState) {
	defer conn.Close() //nolint:errcheck // Best-effort resource teardown.
	if selfConnect(conn) {
		return Open{}, portClosed
	}
	o := Open{Port: port}
	if s.Opened != nil {
		s.Opened(ip, port)
	}
	if s.Detect != DetectNone && s.Banner > 0 {
		if len(s.Payload) > 0 {
			_ = conn.SetWriteDeadline(time.Now().Add(s.Timeout))
			label(conn, "payload")
			_, _ = conn.Write(s.Payload)
		}
		_ = conn.SetReadDeadline(time.Now().Add(s.Banner))
		buf := make([]byte, 512)
		n, err := conn.Read(buf)
		var ne net.Error
		var silentGreeter bool
		if n == 0 && errors.As(err, &ne) && ne.Timeout() && speaksFirst(port) {
			// sshd, an FTP or mail server greets first, late when
			// loaded: wait for it rather than ask it HTTP.
			_ = conn.SetReadDeadline(time.Now().Add(s.Timeout + s.Banner))
			n, err = conn.Read(buf)
			silentGreeter = n == 0 && errors.As(err, &ne) && ne.Timeout()
		}
		o.Banner = bannerOf(buf[:n])
		s.greeted(&o, buf[:n])
		if n > 0 && o.Product == "" && s.Detect == DetectAll { // banner sends nothing
			switch bannerService(o.Banner) {
			case "ftp-or-smtp":
				s.settle220(conn, &o)
			case "ftp":
				// Already known to be FTP: SYST alone, no EHLO guess.
				label(conn, "ftp")
				ftpSYSTProduct(s.talk(conn, []byte("SYST\r\n"), nil, s.Banner), &o)
			}
		}
		if n > 0 {
			honeypotFirst(&o, buf[:n])
			if o.Honeypot == "" && s.Detect == DetectAll {
				s.honeypotAsk(ctx, &o, host, ip, rtt)
			}
		}
		// Still open after the wait, the service waits to be asked. One
		// that closed the connection says nothing to anyone (tcpwrapped).
		if s.Detect == DetectAll && n == 0 && errors.As(err, &ne) && ne.Timeout() && !rawData(port) {
			s.identify(ctx, &o, conn, host, ip, rtt)
		} else if n == 0 && err != nil && !errors.As(err, &ne) && !speaksFirst(port) {
			// Accepted and closed with nothing said: a TCP wrapper or an
			// access list answers so, to anyone it does not know.
			o.Service = "tcpwrapped"
		}
		// Nothing, not even an answer to the HEAD: sshd drops or delays
		// its greeting when many connects arrive at once.
		o.again = s.Detect == DetectAll && silentGreeter && o.Banner == "" && o.Service == ""
	}
	if o.Service == "" {
		if s.Detect == DetectNone {
			o.Usual = guess(port, "") // nothing was asked: no row names the port's service
		} else {
			o.Service = guess(port, o.Banner)
		}
	}
	return o, portOpen
}

// lateGreeting is how long a connect that sends nothing waits for a greeting:
// twice the connect and banner wait, six seconds by default, as long as nmap's
// first probe listens. A server that looks the client up before it greets is
// slow by that lookup.
func (s *Scanner) lateGreeting() time.Duration { return 2 * (s.Timeout + s.Banner) }

// secondLook connects once more to each server-first port that said
// nothing, and waits longer for its greeting. Each connect is paced,
// counted and recorded like any other; what the first one found stands
// when this one hears nothing either.
func (s *Scanner) secondLook(ctx context.Context, host, ip string, open []Open) error {
	var wg sync.WaitGroup
	var stop error
	for i := range open {
		if !open[i].again {
			continue
		}
		open[i].again = false
		if stop != nil || ctx.Err() != nil {
			continue // the flag is still cleared for the rest
		}
		if err := s.wait(ctx, ip); err != nil {
			stop = paceStop(err)
			continue
		}
		if s.Take != nil {
			if stop = s.Take(); stop != nil {
				continue
			}
		}
		got := true
		select {
		case <-ctx.Done():
			got = false
		case s.conns <- struct{}{}:
		}
		if ctx.Err() != nil {
			if got {
				<-s.conns
			}
			s.give()
			continue
		}
		wg.Add(1)
		go func(o *Open) {
			defer wg.Done()
			defer func() { <-s.conns }()
			s.greetAgain(ctx, host, ip, o)
		}(&open[i])
	}
	wg.Wait()
	if stop != nil {
		return stop
	}
	return ctx.Err()
}

func (s *Scanner) greetAgain(ctx context.Context, host, ip string, o *Open) {
	addr := net.JoinHostPort(ip, strconv.Itoa(o.Port))
	conn, err := s.pd.TCP(ctx, host, addr)
	if err != nil || selfConnect(conn) {
		if err == nil {
			conn.Close() //nolint:errcheck // Best-effort resource teardown.
		}
		return
	}
	defer conn.Close() //nolint:errcheck // Best-effort resource teardown.
	_ = conn.SetReadDeadline(time.Now().Add(s.lateGreeting()))
	buf := make([]byte, 256)
	n, _ := conn.Read(buf)
	if n == 0 {
		return
	}
	o.Banner = printable(buf[:n])
	s.greeted(o, buf[:n])
	if g := guess(o.Port, o.Banner); g != "" && (o.Service == "" || strings.HasSuffix(o.Service, "?")) {
		o.Service = g
	}
	honeypotFirst(o, buf[:n])
	if o.Honeypot == "" && s.Detect == DetectAll {
		s.honeypotAsk(ctx, o, host, ip, 0)
	}
}

// honeypotAsk is the decoy check of a port that greeted: no identification
// ran, so its one connect is its own.
func (s *Scanner) honeypotAsk(ctx context.Context, o *Open, host, ip string, rtt time.Duration) {
	if host == "" {
		host = ip
	}
	id := &ident{s: s, ctx: ctx, o: o, host: host, ip: ip, left: &probeBudget{n: 1}, rtt: rtt}
	id.honeypot()
}

// speaksFirst: ports whose usual service greets before it is asked.
var speaksFirst = func(port int) bool {
	switch port {
	case 21, 22, 23, 25, 110, 143, 587, 2222, 3306, 5900:
		return true
	}
	return false
}

// rawData: ports that take whatever they are sent as a job (JetDirect
// printing on 9100–9107, as nmap leaves them out of its probes): asking
// them anything would print it.
func rawData(port int) bool { return port >= 9100 && port <= 9107 }

// ask sends HEAD / and returns the head of the answer, if any.
func (s *Scanner) ask(conn net.Conn, host string, port, defaultPort int) []byte {
	// The time of a connect and of a banner: a remote server's answer
	// takes a round trip more than its silence.
	return s.talk(conn, s.httpRequest("HEAD", host, port, defaultPort), headFrame, s.Timeout+s.Banner)
}

// httpRequest is method / over HTTP/1.0, the Host header naming the port
// unless it is the scheme's own.
func (s *Scanner) httpRequest(method, host string, port, defaultPort int) []byte {
	switch {
	case port != defaultPort:
		host = net.JoinHostPort(host, strconv.Itoa(port))
	case strings.Contains(host, ":"):
		host = "[" + host + "]"
	}
	req := method + " / HTTP/1.0\r\nHost: " + host + "\r\n"
	if s.UserAgent != "" {
		req += "User-Agent: " + s.UserAgent + "\r\n"
	}
	return []byte(req + "Accept: */*\r\n\r\n")
}

// headFrame ends the read of an HTTP head at its blank line, and lets any
// other answer stop at a pause.
func headFrame(b []byte) int {
	if !bytes.HasPrefix(b, []byte("HTTP/")) && !bytes.HasPrefix(b, []byte("ICY ")) {
		return 0
	}
	if i := bytes.Index(b, []byte("\r\n\r\n")); i >= 0 {
		return i + 4
	}
	if len(b) >= 4096 {
		return len(b)
	}
	return len(b) + 1 // more is coming
}

// httpAnswer reads the head of an HTTP answer: its status, and what to
// show of it, the Server header or else the status line.
func httpAnswer(head []byte) (status int, banner string, ok bool) {
	if !bytes.HasPrefix(head, []byte("HTTP/")) {
		return 0, "", false
	}
	lines := strings.Split(string(head), "\n")
	first := strings.TrimSpace(lines[0])
	if f := strings.Fields(first); len(f) > 1 {
		status, _ = strconv.Atoi(f[1])
	}
	for _, l := range lines[1:] {
		k, v, found := strings.Cut(strings.TrimSpace(l), ":")
		if !found {
			break // the end of the head
		}
		if strings.EqualFold(k, "server") {
			banner = printable([]byte(strings.TrimSpace(v)))
		}
	}
	if banner == "" {
		banner = printable([]byte(first))
	}
	return status, banner, true
}

// printable keeps the first line of a text banner; a service that speaks
// binary is marked as such.
func printable(b []byte) string {
	if len(b) == 0 {
		return ""
	}
	text := 0
	for _, c := range b {
		if c >= 0x20 && c < 0x7f || c == '\r' || c == '\n' || c == '\t' {
			text++
		}
	}
	if text*10 < len(b)*8 {
		return "(binary)"
	}
	line := strings.SplitN(string(b), "\n", 2)[0]
	var out strings.Builder
	for i := 0; i < len(line); i++ {
		if c := line[i]; c >= 0x20 && c < 0x7f {
			out.WriteByte(c)
		}
	}
	return strings.TrimSpace(out.String())
}

// Web is true for an open port worth an HTTP probe: one that said nothing
// or answered like HTTP, and is not a known non-web service.
func (o Open) Web() bool {
	name := o.Service
	if name == "" {
		name = o.Usual
	}
	if o.Service == "ipp" {
		return true // CUPS and printers serve a web page on the same port
	}
	switch strings.TrimSuffix(name, "?") {
	case "", "http", "https", "tls", "elasticsearch", "docker", "kubernetes", "http-proxy":
		return true // tls: a handshake answered, HTTP inside it may be slow
	}
	return false
}

// give gives back one connect Take counted and the scan did not make.
func (s *Scanner) give() {
	if s.Take != nil && s.Give != nil {
		s.Give()
	}
}
