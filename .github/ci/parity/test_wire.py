"""Tests for wire.py and wire.sh: no iptables, no docker, no network.
    python3 -m unittest discover -s .github/ci/parity
A stand-in for sudo records the commands; a ledger is a CSV in the columns of `azhaq ledger -csv`.
"""
import contextlib
import csv
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import summary  # noqa: E402
import wire  # noqa: E402

NET = "127.31.0.0/24"
DNS = "127.0.0.1:5301"
COLS = ["seq", "time", "class", "kind", "method", "target", "host", "rule", "collector", "hash", "proto", "not_sent"]


def rows(**n):
    """Ledger rows: tcp=N lines to the range, http=N plain requests, tls=N https requests, ..."""
    out = []

    def add(kind, cls="target", method="", target="", proto=""):
        out.append({"seq": str(len(out) + 1), "class": cls, "kind": kind, "method": method, "target": target, "proto": proto})
    for i in range(n.get("tcp", 0)):
        add("tcp", target="127.31.0.%d:%d" % (20 + i % 5, 1000 + i))
    for i in range(n.get("http", 0)):
        add("http", method="GET", target="http://app.acme.test/p%d" % i)
    for i in range(n.get("tls", 0)):
        add("http", method="GET", target="https://app.acme.test/p%d" % i)
    for i in range(n.get("probe", 0)):
        add("probe", target="127.31.0.21:80", proto="http")
    for i in range(n.get("dns", 0)):
        add("dns", cls="dns", method="A", target=DNS)
    for i in range(n.get("udp", 0)):
        add("udp", target="127.31.0.22:161")
    for i in range(n.get("source", 0)):
        add("http", cls="source", method="GET", target="https://rdap.example.com/x")
    for i in range(n.get("elsewhere", 0)):
        add("tcp", target="127.0.0.1:%d" % (7000 + i))
    if n.get("seal", True):
        add("seal")
    return out


def read(*parts):
    with open(os.path.join(*parts)) as f:
        return f.read()


def to_csv(rs):
    b = io.StringIO()
    w = csv.DictWriter(b, COLS, restval="")
    w.writeheader()
    w.writerows(rs)
    return b.getvalue()


def counters(syn=0, udp=0, http=0, dns_udp=0, dns_syn=0, outside=0, ipv6=1):
    """Counters as end() reads them: the total goes on one address, the rest are zero."""
    c = {"syn_127.31.0.20": syn, "udp_127.31.0.20": udp, "pkt_127.31.0.20": syn + udp + http, "pkt_127.31.0.21": 0,
         "http_GET": http, "http_POST": 0, "dns-udp": dns_udp, "dns-syn": dns_syn, "outside": outside, "ipv6": ipv6}
    return c


def check(rs, **kw):
    return wire.compare(counters(**kw), wire.ledger_counts(rs, NET, DNS))


class Rules(unittest.TestCase):
    def setUp(self):
        self.text = wire.restore_text(NET, DNS)
        self.lines = self.text.splitlines()

    def test_a_restore_file_for_the_filter_table(self):
        self.assertEqual((self.lines[0], self.lines[-1]), ("*filter", "COMMIT"))

    def test_the_only_way_in_is_a_cgroup_match_and_it_comes_last(self):
        jumps = [l for l in self.lines if l.startswith("-I OUTPUT")]
        self.assertEqual(jumps, ["-I OUTPUT 1 -m cgroup --path azq-parity -j AZQ-COUNT"])
        self.assertEqual(self.lines[-2], jumps[0])  # the chains are filled before the jump lets packets in

    def test_every_chain_is_declared_and_used(self):
        declared = {l[1:].split()[0] for l in self.lines if l.startswith(":")}
        self.assertEqual(declared, set(wire.chains(NET)))
        self.assertEqual(len(declared), 3 + 16)
        for c in declared - {"AZQ-COUNT"}:
            self.assertIn("-j %s" % c, self.text)

    def test_each_address_has_a_syn_a_udp_and_a_packet_counter(self):
        for i in (0, 1, 99, 255):
            a = "127.31.0.%d" % i
            for kind in ("syn", "udp", "pkt"):
                self.assertEqual(self.text.count("--comment %s_%s\n" % (kind, a)), 1, (kind, a))
        self.assertEqual(sum(1 for l in self.lines if "--comment syn_" in l), 256)

    def test_a_syn_is_a_syn_without_ack_rst_or_fin(self):
        for l in self.lines:
            if "--comment syn_" in l or "--comment dns-syn" in l:
                self.assertIn("-p tcp --syn", l)

    def test_requests_are_read_from_the_first_four_bytes_of_the_payload(self):
        u = [l for l in self.lines if "-m u32" in l]
        self.assertEqual(len(u), len(wire.METHODS))
        self.assertIn('"0>>22&0x3C@12>>26&0x3C@0=0x47455420" -m comment --comment http_GET', "\n".join(u))
        self.assertTrue(all(l.startswith("-A AZQ-HTTP -p tcp") for l in u))

    def test_the_resolver_is_counted_apart_and_everything_else_is_outside(self):
        self.assertIn("-A AZQ-COUNT -d 127.0.0.1/32 -p udp --dport 5301 -m comment --comment dns-udp", self.text)
        self.assertEqual(self.lines[self.lines.index("-A AZQ-COUNT -m comment --comment outside")].count("-d"), 0)
        # the outside rule is the last of the chain: the range and the resolver return before it
        mine = [l for l in self.lines if l.startswith("-A AZQ-COUNT")]
        self.assertEqual(mine[-1], "-A AZQ-COUNT -m comment --comment outside")
        self.assertIn("-A AZQ-COUNT -d 127.31.0.0/24 -j RETURN", mine)

    def test_a_small_range_and_what_the_counters_refuse(self):
        t = wire.restore_text("127.31.0.8/30", DNS)
        self.assertEqual(sum(1 for l in t.splitlines() if "--comment syn_" in l), 4)
        self.assertIn("-d 127.31.0.8/30 -j AZQ-B0", t)
        for bad in ("10.0.0.0/16", "fd00::/64"):
            with self.assertRaises(ValueError):
                wire.restore_text(bad, DNS)

    def test_the_removal_takes_the_jump_out_before_the_chains(self):
        cmds = wire.remove_commands(NET)
        self.assertEqual(cmds[0], ["-D", "OUTPUT", "-m", "cgroup", "--path", "azq-parity", "-j", "AZQ-COUNT"])
        flushed = [c[1] for c in cmds if c[0] == "-F"]
        deleted = [c[1] for c in cmds if c[0] == "-X"]
        self.assertEqual(sorted(flushed), sorted(deleted))
        self.assertEqual(len(flushed), 19)
        self.assertLess(max(i for i, c in enumerate(cmds) if c[0] == "-F"), min(i for i, c in enumerate(cmds) if c[0] == "-X"))


SAVE = """# Generated by iptables-save
*filter
:INPUT ACCEPT [0:0]
:AZQ-COUNT - [5:300]
[7:420] -A OUTPUT -j AZQ
[40:2400] -A AZQ-B0 -d 127.31.0.20/32 -p tcp -m tcp --tcp-flags FIN,SYN,RST,ACK SYN -m comment --comment "syn_127.31.0.20"
[90:7000] -A AZQ-B0 -d 127.31.0.20/32 -m comment --comment "pkt_127.31.0.20"
[3:200] -A AZQ-B0 -d 127.31.0.21/32 -p udp -m comment --comment "udp_127.31.0.21"
[11:900] -A AZQ-HTTP -p tcp -m u32 --u32 "0>>22&0x3C@12>>26&0x3C@0=0x47455420" -m comment --comment http_GET
[0:0] -A AZQ-COUNT -m comment --comment outside
[12:100] -A INPUT -m comment --comment pkt_not_ours
COMMIT
"""


class Counters(unittest.TestCase):
    def test_parse_reads_only_the_chains_of_this_file(self):
        c = wire.parse_saved(SAVE)
        self.assertEqual(c["syn_127.31.0.20"], 40)
        self.assertEqual(c["http_GET"], 11)
        self.assertEqual(c["outside"], 0)
        self.assertNotIn("pkt_not_ours", c)
        t = wire.wire_counts(c)
        self.assertEqual((t["syn"], t["udp"], t["packets"], t["http"], t["destinations"]), (40, 3, 90, 11, 1))

    def test_outside_counts_ipv4_and_ipv6(self):
        self.assertEqual(wire.wire_counts({"outside": 2, "outside6": 3})["outside"], 5)


class Runner:
    """A stand-in for sudo: records each call, answers from a table."""

    def __init__(self, fail=(), save=SAVE):
        self.calls, self.fail, self.save = [], set(fail), save

    def __call__(self, args, **kw):
        self.calls.append((args, kw.get("input")))
        rc = 1 if args[0] in self.fail else 0
        out = self.save if args[0] in ("iptables-save", "ip6tables-save") else ""
        return subprocess.CompletedProcess(args, rc, stdout=out, stderr="boom" if rc else "")


class Lifecycle(unittest.TestCase):
    def test_begin_loads_one_restore_file_and_counts_ipv6_when_it_can(self):
        r = Runner()
        self.assertEqual(wire.begin(NET, DNS, run=r), (True, True))
        self.assertEqual([c[0] for c in r.calls], [["iptables-restore", "-n"], ["ip6tables-restore", "-n"]])
        self.assertEqual(r.calls[0][1], wire.restore_text(NET, DNS))

    def test_begin_retries_the_lock_and_then_gives_up(self):
        r = Runner(fail={"iptables-restore"})
        self.assertEqual(wire.begin(NET, DNS, run=r, sleep=lambda s: None), (False, False))
        self.assertEqual(len(r.calls), 5)

    def test_begin_without_ip6tables_is_still_ok_but_says_so(self):
        self.assertEqual(wire.begin(NET, DNS, run=Runner(fail={"ip6tables-restore"})), (True, False))

    def test_end_reads_before_it_removes(self):
        r = Runner()
        c = wire.end(NET, DNS, run=r)
        names = [a[0] for a, _ in r.calls]
        self.assertEqual(names[0], "iptables-save")
        self.assertLess(names.index("iptables-save"), names.index("iptables"))
        self.assertEqual(c["syn_127.31.0.20"], 40)
        self.assertEqual(c["ipv6"], 1)

    def test_end_without_counters_says_none_and_still_removes(self):
        r = Runner(fail={"iptables-save"})
        self.assertIsNone(wire.end(NET, DNS, run=r))
        self.assertIn("iptables", [a[0] for a, _ in r.calls])


class Ledger(unittest.TestCase):
    def test_lines_are_sorted_by_what_the_wire_can_show(self):
        c = wire.ledger_counts(rows(tcp=10, http=5, tls=3, probe=2, dns=4, udp=1, source=2, elsewhere=1), NET, DNS)
        self.assertEqual((c["tcp"], c["http"], c["http_plain"], c["probe_http"], c["dns"], c["udp"]), (10, 8, 5, 2, 4, 1))
        self.assertEqual((c["source_lines"], c["outside_lines"]), (2, 1))
        self.assertEqual(c["lines"], 10 + 8 + 2 + 4 + 1 + 2 + 1)  # the seal is not a line

    def test_a_connect_to_a_tunnel_is_not_a_request(self):
        rs = rows()
        rs.insert(0, {"class": "target", "kind": "http", "method": "CONNECT", "target": "127.31.0.20:443"})
        self.assertEqual(wire.ledger_counts(rs, NET, DNS)["http"], 0)

    def test_a_line_not_sent_is_no_request_and_may_be_a_syn(self):
        rs = rows(http=5)
        rs.insert(0, {"class": "target", "kind": "http", "method": "GET", "target": "http://127.31.0.20/x",
                      "not_sent": "true"})
        c = wire.ledger_counts(rs, NET, DNS)
        self.assertEqual((c["http"], c["http_plain"], c["not_sent"]), (5, 5, 1))
        # Five requests on the wire, and six SYNs: one for each request and one for the line not sent.
        r = wire.compare(counters(http=5, syn=6), c)
        self.assertTrue(r["ok"], r["failures"])

    def test_lines_outside_the_scope_are_counted_by_kind(self):
        rs = rows(elsewhere=2) + [{"class": "target", "kind": "tcp", "target": "db.example.com:5432"},
                                  {"class": "target", "kind": "tcp", "target": "[2001:db8::1]:22"}]
        c = wire.ledger_counts(rs, NET, DNS)
        self.assertEqual(c["outside_kinds"], {"tcp address": 2, "tcp name": 1, "tcp ipv6": 1})
        out = wire.table(wire.compare(counters(), c))
        self.assertIn("to addresses outside the scope 4 (tcp address 2, tcp ipv6 1, tcp name 1)", out)

    def test_a_ledger_with_no_class_column_reads_as_targets(self):
        rs = [{"kind": "tcp", "class": "", "target": "127.31.0.20:22"}]
        self.assertEqual(wire.ledger_counts(rs, NET, DNS)["tcp"], 1)


class Compare(unittest.TestCase):
    def test_equal_counts_are_ok(self):
        r = check(rows(http=100, probe=10, tcp=900, dns=50, udp=10), syn=900 + 40, http=110, udp=10, dns_udp=50)
        self.assertTrue(r["ok"], r["failures"])
        self.assertEqual((r["requests"]["pct"], r["datagrams"]["pct"]), (0, 0))
        self.assertEqual(r["connections"]["http_implied"], 40)

    def test_within_one_percent_passes(self):
        r = check(rows(http=1000, tcp=900, dns=0), syn=900, http=991)  # 0.9%
        self.assertEqual(r["requests"]["pct"], 0.9)
        self.assertTrue(r["ok"], r["failures"])

    def test_above_one_percent_fails_and_names_the_row(self):
        r = check(rows(http=1000, tcp=900), syn=900, http=980)  # 2%
        self.assertFalse(r["ok"])
        self.assertEqual(r["requests"]["pct"], 2.0)
        self.assertIn("requests: the ledger and the wire differ by 2.00%", r["failures"][0])

    def test_requests_that_the_ledger_does_not_hold_fail(self):
        r = check(rows(http=200, tcp=900), syn=901, http=230)
        self.assertFalse(r["ok"])
        self.assertTrue(any(f.startswith("requests:") for f in r["failures"]))

    def test_packets_outside_the_scope_fail_even_when_the_rest_matches(self):
        r = check(rows(http=100, tcp=50), syn=50, http=100, outside=1)
        self.assertFalse(r["ok"])
        self.assertEqual(r["failures"], ["1 packets went to addresses outside the scope"])

    def test_fewer_syns_than_tcp_lines_fail(self):
        r = check(rows(http=10, tcp=1000), syn=980, http=10)  # 2% of the lines never left
        self.assertFalse(r["ok"])
        self.assertEqual(r["connections"]["pct"], 2.0)

    def test_more_connections_than_the_http_lines_can_explain_fail(self):
        r = check(rows(http=10, tcp=1000), syn=1100, http=10)  # 100 extra connections, 10 requests
        self.assertFalse(r["ok"])
        self.assertEqual(r["connections"]["http_implied"], 100)
        self.assertTrue(any(f.startswith("connections:") for f in r["failures"]))

    def test_a_kept_alive_connection_is_many_requests_and_one_syn(self):
        r = check(rows(http=500, tcp=100), syn=105, http=500)
        self.assertTrue(r["ok"], r["failures"])

    def test_zero_ledger_lines_fail(self):
        r = check([], syn=0, http=0)
        self.assertFalse(r["ok"])
        self.assertEqual(r["failures"], ["the ledger has no lines"])
        r = check([{"kind": "seal"}], syn=5)
        self.assertIn("the ledger has no lines", r["failures"])

    def test_zero_ledger_lines_and_traffic_on_the_wire_fail_on_the_difference_too(self):
        r = check([], syn=0, http=40)
        self.assertEqual(r["requests"]["pct"], 100.0)
        self.assertEqual(len(r["failures"]), 2)

    def test_the_resolver_datagrams_and_the_range_datagrams_are_one_count(self):
        r = check(rows(tcp=10, dns=30, udp=5, http=1), syn=10, udp=5, dns_udp=30, http=1)
        self.assertEqual((r["datagrams"]["ledger"], r["datagrams"]["wire"]), (35, 35))
        self.assertTrue(r["ok"], r["failures"])

    def test_the_table_has_the_numbers_and_the_verdict(self):
        t = wire.table(check(rows(http=1000, tcp=900), syn=900, http=980))
        self.assertIn("requests, clear-text HTTP", t)
        self.assertIn("FAILED", t)
        self.assertIn("packets outside the scope: 0", t)
        t = wire.table(check(rows(http=10, tcp=9), syn=9, http=10, ipv6=0))
        self.assertIn("result: ok, within 1%", t)
        self.assertIn("IPv6 not counted", t)

    def test_the_output_names_no_address_host_or_path(self):
        t = wire.table(check(rows(http=10, tcp=9, source=3), syn=9, http=10))
        for s in ("127.", "acme", "example.com", "/p1"):
            self.assertNotIn(s, t)
            self.assertNotIn(s, json.dumps(check(rows(http=10, tcp=9), syn=9, http=10)))

    def test_a_forced_leak_is_large_enough_to_fail(self):
        led = wire.ledger_counts(rows(http=2000, probe=40, tcp=900), NET, DNS)
        n = wire.leak_size(led)
        self.assertEqual(n, 102 + 10)
        r = wire.compare(counters(syn=900 + 5 + 1, http=2040 + n), led)
        self.assertFalse(r["ok"])
        self.assertGreater(r["requests"]["pct"], 1.0)
        # and the same run without the leak is clean
        self.assertTrue(wire.compare(counters(syn=905, http=2040), led)["ok"])


class Cli(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(__import__("shutil").rmtree, self.d)

    def path(self, name, text):
        p = os.path.join(self.d, name)
        with open(p, "w") as f:
            f.write(text)
        return p

    def check(self, rs, c, *extra):
        argv = ["check", "--net", NET, "--dns", DNS, "--counters", self.path("c.json", json.dumps(c)),
                "--ledger", self.path("l.csv", to_csv(rs)), "--out", os.path.join(self.d, "w.json")] + list(extra)
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            rc = wire.main(argv)
        return rc, out.getvalue()

    def test_exit_0_and_the_counts_in_the_summaries(self):
        s1, s2 = self.path("summary.json", '{"version": 1}'), self.path("summary-worklist.json", '{"version": 1}')
        rc, out = self.check(rows(http=10, tcp=9), counters(syn=9, http=10), "--summary", s1, s2)
        self.assertEqual(rc, 0, out)
        for p in (s1, s2):
            w = json.loads(read(p))["wire"]
            self.assertEqual((w["requests"]["ledger"], w["requests"]["wire"], w["connections"]["wire"], w["outside_packets"], w["ok"]),
                             (10, 10, 9, 0, True))
        self.assertTrue(json.loads(read(self.d, "w.json"))["ok"])

    def test_exit_1_when_it_does_not_hold(self):
        rc, out = self.check(rows(http=10, tcp=9), counters(syn=9, http=10, outside=4))
        self.assertEqual(rc, 1)
        self.assertIn("4 packets went to addresses outside the scope", out)

    def test_an_empty_ledger_file_fails(self):
        rc, _ = self.check([], counters())
        self.assertEqual(rc, 1)

    def test_leak_size_prints_a_number(self):
        argv = ["leak-size", "--net", NET, "--dns", DNS, "--ledger", self.path("l.csv", to_csv(rows(http=100)))]
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(wire.main(argv), 0)
        self.assertEqual(out.getvalue().strip(), "15")

    def test_a_range_too_wide_is_refused(self):
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            self.assertEqual(wire.main(["begin", "--net", "10.0.0.0/16", "--dns", DNS]), 2)


class SummaryRows(unittest.TestCase):
    def test_the_wire_numbers_are_columns_of_the_table(self):
        s = {"version": 1, "wire": {"requests": {"ledger": 100, "wire": 99, "pct": 1.0},
                                    "connections": {"ledger": 50, "wire": 60, "pct": 0.0},
                                    "datagrams": {"pct": 0.0}, "outside_packets": 0}}
        t = summary.table(summary.agg([s, s]))
        for label in ("wire: ledger connections", "wire: counted SYNs", "wire: connections diff %", "wire: requests diff %",
                      "wire: packets outside scope"):
            self.assertIn(label, t)
        n = summary.numbers(s)
        self.assertEqual((n["wire_syns"], n["wire_ledger_requests"], n["wire_outside_packets"]), (60, 100, 0))

    def test_a_summary_without_them_has_none(self):
        self.assertIsNone(summary.numbers({"version": 1})["wire_syns"])


class Scripts(unittest.TestCase):
    def test_wire_sh_parses(self):
        self.assertEqual(subprocess.run(["bash", "-n", os.path.join(HERE, "wire.sh")]).returncode, 0)

    def test_wire_sh_refuses_an_unknown_word(self):
        r = subprocess.run(["bash", os.path.join(HERE, "wire.sh"), "nope"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 2)

    def test_the_cgroup_is_entered_before_the_user_is_restored(self):
        text = read(HERE, "wire.sh")
        self.assertLess(text.index("cgroup.procs"), text.index("setpriv"))


class Workflow(unittest.TestCase):
    def setUp(self):
        self.text = read(HERE, "..", "..", "workflows", "parity.yml")

    def test_the_tag_word_is_read_checked_and_passed_on(self):
        for s in ("ledger-leak=", "leak=${leak:-0}", "leak: ${{ steps.p.outputs.leak }}", "LEAK: ${{ needs.params.outputs.leak }}",
                  "WIRE_LEAK_TO"):
            self.assertIn(s, self.text)
        self.assertIn("it is 0 or 1", self.text)

    def test_the_replay_runs_under_wire_sh_and_the_check_runs_before_publish(self):
        self.assertIn("parity/wire.sh run", self.text)
        replay = self.text.split("- name: replay")[1].split("- name: pair")[0]
        self.assertNotIn("replay.sh", replay.replace("# ", ""))  # it is wire.sh that starts it
        order = [self.text.index("- name: %s\n" % n) for n in ("replay", "pair", "stack", "grade", "wire", "publish")]
        self.assertEqual(order, sorted(order))

    def test_the_check_still_runs_when_an_earlier_step_failed_and_the_files_are_still_published(self):
        step = self.text.split("- name: wire\n")[1].split("- name: publish")[0]
        self.assertIn("!cancelled()", step)
        self.assertIn("wire.py check", step)
        self.assertIn("always()", self.text.split("- name: publish")[1])
        self.assertIn("graded-worklist wire stack pair; do", self.text)

    def test_the_log_gets_counts_only(self):
        step = self.text.split("- name: wire\n")[1].split("- name: publish")[0]
        self.assertNotIn("cat ", step)


if __name__ == "__main__":
    unittest.main()
