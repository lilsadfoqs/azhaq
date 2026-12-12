"use strict";
// azhaq ui: the saved runs, their summaries and graphs.
// Every number shown is the run's own summary or a count of its workspace and ledger.

const $ = (id) => document.getElementById(id);
const el = (tag, cls, text) => {
  const e = document.createElement(tag);
  if (cls) e.className = cls;
  if (text != null) e.textContent = text;
  return e;
};
const getJSON = async (url) => {
  const r = await fetch(url);
  const body = await r.json();
  if (!r.ok) throw new Error(body.error || r.statusText);
  return body;
};
const plural = (n, one, many) => `${n} ${n === 1 ? one : many || one + "s"}`;

// Columns, left to right: who owns it, the names, the addresses, the services, what they serve.
const RANK = {
  Organization: 0, ASN: 0, Prefix: 1, Domain: 2, Hostname: 3, IPAddress: 4, Port: 5,
  Application: 6, URL: 6, Certificate: 6, Email: 6, CloudAccount: 6,
};
const TYPE_NAME = {
  Organization: "organizations", ASN: "ASNs", Prefix: "prefixes", Domain: "domains", Hostname: "hosts",
  IPAddress: "addresses", Port: "ports", Application: "web services", URL: "routes", Certificate: "certificates",
  Email: "emails", CloudAccount: "cloud accounts",
};
const TYPE_ONE = {
  Organization: "organization", ASN: "ASN", Prefix: "prefix", Domain: "domain", Hostname: "host",
  IPAddress: "address", Port: "port", Application: "web service", URL: "route", Certificate: "certificate",
  Email: "email", CloudAccount: "cloud account",
};
const FOLD_OVER = 8; // a host with more routes than this shows them as one node until opened
const NODE_H = 32, ROW_GAP = 46;
let NODE_W = 220, COL_GAP = 304;

let current = null; // { id, graph, nodes, edges, expanded:Set, layout }
let view = { s: 1, x: 40, y: 40 };
let hover = null, searchHits = new Set(), selectedGraph = null, graphMode = "results", executionNodes = [];

// ---------- saved runs ----------
const compact = matchMedia("(max-width:860px)");
const dateOptions = { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit", hourCycle: "h23" };
const shortDate = new Intl.DateTimeFormat("en-US", dateOptions);
const longDate = new Intl.DateTimeFormat("en-US", { ...dateOptions, year: "numeric" });
const count = new Intl.NumberFormat("en-US");
let selection = 0;

function badge(status) {
  const tone = {ok:"ok", running:"running", "exit 3":"warn", "exit 4":"warn"}[status] || "bad";
  const label = {ok:"Completed", running:"Running", "did not finish":"Stopped"}[status] || status;
  const b = el("span", "badge " + tone, label);
  b.title = status;
  return b;
}

function runTitle(r) {
  return r.target || (r.args?.includes("-demo") ? "Demo run" : "azhaq " + r.command);
}

function message(title, text, retry) {
  $("empty").hidden = false;
  $("empty").replaceChildren(el("h2", null, title), el("p", null, text));
  if (retry) {
    const button = el("button", null, "Try again");
    button.onclick = retry;
    $("empty").append(button);
  }
}

async function loadRuns() {
  let data;
  try {
    data = await getJSON("/api/runs");
  } catch (e) {
    $("target").textContent = "Run history unavailable";
    message("Could not load runs", e.message, loadRuns);
    return;
  }
  const home = data.home || "";
  const parts = home.split("/").filter(Boolean);
  $("home").textContent = parts.length > 2 ? "…/" + parts.slice(-2).join("/") : home;
  $("home").title = home;
  $("total").textContent = data.runs.length;
  const ol = $("runlist");
  ol.replaceChildren();
  if (!data.runs.length) {
    $("target").textContent = "No saved runs";
    message("This folder is empty", "Saved runs will appear here. Refresh after saving a run.", loadRuns);
    return;
  }
  for (const r of data.runs) {
    const li = el("li");
    const button = el("button");
    button.dataset.id = r.id;
    const title = el("span", "run-name", runTitle(r));
    const time = el("small", null, [r.command, shortDate.format(new Date(r.started)), r.time].join(" · "));
    const sent = r.requests === "not recorded" ? "Requests not recorded" : count.format(r.requests) + (Number(r.requests) === 1 ? " request" : " requests");
    const tally = el("small", "tally", sent + (r.got === "not recorded" ? "" : " · " + r.got));
    button.title = [runTitle(r), longDate.format(new Date(r.started)), tally.textContent].join("\n");
    button.append(title, badge(r.status), time, tally);
    button.onclick = () => {
      if (compact.matches) toggleHistory(false);
      selectRun(button);
    };
    li.append(button);
    ol.append(li);
  }
  window.onhashchange = () => {
    const buttons = [...ol.querySelectorAll("button")];
    const button = buttons.find(b => encodeURIComponent(b.dataset.id) === location.hash.slice(1)) || buttons[0];
    if (!button.hasAttribute("aria-current")) selectRun(button, false);
  };
  window.onhashchange();
}

async function selectRun(button, push = true) {
  const ticket = ++selection;
  const id = button.dataset.id;
  const hash = "#" + encodeURIComponent(id);
  if (hash !== location.hash) history[push ? "pushState" : "replaceState"](null, "", hash);
  $("runlist").querySelector("[aria-current]")?.removeAttribute("aria-current");
  button.setAttribute("aria-current", "true");
  button.scrollIntoView({block:"nearest"});
  $("graph-focus").textContent = "";
  current = null;
  changeMode(graphMode);
  searchHits.clear();
  $("search").value = $("matches").textContent = "";
  $("story").replaceChildren();
  $("started").textContent = "";
  $("target").title = $("target").textContent = button.firstChild.textContent;
  $("status").hidden = $("details").hidden = $("collapse-story").hidden = $("toolbar").hidden = true;
  message("Loading run…", "");
  const url = "/api/runs/" + encodeURIComponent(id);
  try {
    const [run, graph] = await Promise.all([getJSON(url), getJSON(url + "/graph")]);
    if (ticket !== selection) return;
    current = { id, run, graph, expanded: new Set() };
    $("toolbar").hidden = $("details").hidden = $("collapse-story").hidden = false;
    renderSummary(run, graph, button);
    relayout(true);
  } catch (e) {
    if (ticket !== selection) return;
    message("Could not open this run", e.message, () => selectRun(button));
  }
}

function renderSummary(run, graph, button) {
  const rec = run.record;
  const name = runTitle(rec);
  document.title = name + " · Azhaq";
  $("target").title = $("target").textContent = button.firstChild.textContent = name;
  button.title = [name, longDate.format(new Date(rec.started)), button.lastChild.textContent].join("\n");
  const status = badge(run.status);
  status.id = "status";
  status.title = run.exit_meaning || run.status;
  $("status").replaceWith(status);
  $("started").dateTime = rec.started;
  $("started").textContent = longDate.format(new Date(rec.started));

  function row(label, value) {
    const line = el("div");
    line.append(el("dt", null, label), value);
    summary.append(line);
  }
  const summary = el("dl");
  const command = el("dd", "command", ["azhaq", rec.command, ...(rec.args || [])].join(" "));
  command.title = command.textContent;
  row("Asked", command);

  function counts(parts) {
    const values = el("dd");
    for (const [value, label] of parts) {
      const item = el("span");
      if (value == null) item.append(label + " · Not recorded");
      else item.append(el("b", null, count.format(value)), " " + label);
      values.append(item);
    }
    return values;
  }
  const ledger = run.ledger?.by_class;
  const sent = ledger ? ledger.target || 0 : rec.summary?.requests;
  const activity = [[sent, sent === 1 ? "target request" : "target requests"]];
  if (ledger?.source) activity.push([ledger.source, "to third parties"]);
  const dns = ledger ? ledger.dns : rec.summary?.dns_queries;
  if (dns) activity.push([dns, dns === 1 ? "DNS query" : "DNS queries"]);
  const did = counts(activity);
  if (run.time !== "-") did.append(el("span", null, "in " + run.time));
  row("Did", did);
  const nodes = graph.note && !graph.nodes.length ? null : graph.nodes;
  const leads = nodes?.filter(n => n.lead).length;
  const hints = nodes?.filter(n => n.hint && !n.lead).length;
  row("Got", counts([
    [nodes?.length, nodes?.length === 1 ? "entity" : "entities"],
    [leads, leads === 1 ? "finding or lead" : "findings or leads"],
    [hints, hints === 1 ? "map hint" : "map hints"]
  ]));
  $("story").append(summary);
}

$("details").onclick = () => {
  selectedGraph = null;
  draw();
  const box = showPanel("Run details");
  renderStory(current.run, current.graph, box);
};

// ---------- the three sentences ----------
function renderStory(run, graph, box) {
  const rec = run.record;
  const s = rec.summary || null;

  box.replaceChildren();
  const line = (label, text) => {
    box.append(el("h3", null, label), el(label === "Asked" ? "pre" : "p", null, text));
  };
  line("Asked", `azhaq ${rec.command} ${(rec.args || []).join(" ")}`.trim() + (rec.target ? ` (pointed at ${rec.target})` : ""));

  let did;
  const L = run.ledger;
  if (L) {
    const parts = [];
    parts.push(plural(L.by_class.target || 0, "request") + ` to ${plural(L.hosts.length, "target host")}`);
    if (L.by_class.source) parts.push(`${L.by_class.source} to ${plural(L.sources.length, "third-party source")}`);
    if (L.by_class.dns) parts.push(plural(L.by_class.dns, "DNS query", "DNS queries"));
    did = parts.join(", ");
  } else if (s) {
    did = (s.requests == null ? "requests not recorded" : plural(s.requests, "request") + " to targets") + (s.dns_queries ? `, ${plural(s.dns_queries, "DNS query", "DNS queries")}` : "") + " (the summary's count; no ledger kept)";
  } else {
    did = "what it sent was not recorded";
  }
  did += run.time === "-" ? ". " : ` in ${run.time}. `;
  did += run.status === "ok" ? "Completed (exit 0). " + (run.exit_meaning || "") :
    run.status === "running" ? "It is still running." :
    run.status === "did not finish" ? "It did not finish: the process stopped before it could say how it ended." :
    `It ended with ${run.status}: ${run.exit_meaning || ""}`;
  line("Did", did);

  const nodes = graph.nodes || [];
  if (nodes.length) {
    const by = {}, fresh = {};
    let leads = 0;
    for (const n of nodes) {
      by[n.type] = (by[n.type] || 0) + 1;
      if (n.new) fresh[n.type] = (fresh[n.type] || 0) + 1;
      if (n.lead) leads++;
    }
    const order = Object.keys(by).sort((a, b) => (RANK[a] ?? 9) - (RANK[b] ?? 9));
    const got = order.map((t) => `${by[t]} ${by[t] === 1 ? TYPE_ONE[t] || t : TYPE_NAME[t] || t}` + (fresh[t] && fresh[t] !== by[t] ? ` (${fresh[t]} new)` : ""));
    if (nodes.every((n) => n.new)) got.push("all first seen in this run");
    const hints = nodes.filter((n) => n.hint && !n.lead).length;
    got.push(plural(leads, "finding or lead", "findings or leads"));
    if (hints) got.push(plural(hints, "map hint"));
    line("Got", got.join(" · "));
  } else if (s && s.counts) {
    line("Got", Object.entries(s.counts).map(([k, v]) => `${v} ${k}`).join(", ") + (graph.note ? ` (${graph.note})` : ""));
  } else {
    line("Got", graph.note || "nothing recorded");
  }
  if (rec.error) box.append(el("p", "muted", "Error: " + rec.error));

  function group(title, rows, open = false) {
    if (!rows.length) return;
    const section = el("details");
    section.open = open;
    const list = el("ul");
    for (const row of rows) list.append(el("li", null, row));
    section.append(el("summary", null, title), list);
    box.append(section);
  }
  group("Failures", (s?.failed || []).map(f => f.collector + " · " + f.error + (f.count > 1 ? " (×" + f.count + ")" : "")), true);
  const files = ["Folder · " + run.dir];
  if (rec.workspace) files.push("Workspace · " + rec.workspace);
  for (const path of rec.wrote || []) files.push("Wrote · " + path);
  group("Files", files);
  if (L) {
    const purposes = Object.entries(L.by_purpose).sort((a, b) => b[1] - a[1]);
    group("Requests by purpose", purposes.map(([k, v]) => count.format(v) + " · " + k));
    const hosts = L.hosts.slice(0, 20).map(h => count.format(h.count) + " · " + h.name);
    if (L.hosts.length > 20) hosts.push("… and " + (L.hosts.length - 20) + " more hosts");
    group("Requests by host", hosts);
    group("Third-party sources", L.sources.map(h => count.format(h.count) + " · " + h.name));
  } else if (run.ledger_error) box.append(el("p", "muted", run.ledger_error));
  group("Notes", s?.notes || []);
  group("Next commands", s?.next || []);
}

// ---------- graph model: folding and layout ----------
function hostOfURL(u) {
  try { return new URL(u).hostname; } catch { return ""; }
}

function buildModel() {
  const { graph, expanded } = current;
  const nodes = new Map();
  for (const n of graph.nodes) nodes.set(n.id, { ...n });
  const adj = new Map();
  const link = (a, b) => {
    if (!adj.has(a)) adj.set(a, new Set());
    if (!adj.has(b)) adj.set(b, new Set());
    adj.get(a).add(b); adj.get(b).add(a);
  };
  for (const e of graph.edges) if (nodes.has(e.from) && nodes.has(e.to)) link(e.from, e.to);

  // The routes of a host: a URL's neighbour that is a host, address or web service, else its own host name.
  const keyIndex = new Map();
  for (const n of nodes.values()) keyIndex.set(n.type + "\0" + n.key, n.id);
  // A route's parent is the host its own URL names; a link from another host is not its parent.
  const parentOf = (u) => {
    const h = hostOfURL(u.key).replace(/^\[|\]$/g, "");
    return keyIndex.get("Hostname\0" + h) || keyIndex.get("IPAddress\0" + h) || "";
  };
  const groups = new Map();
  for (const n of nodes.values()) {
    if (n.type !== "URL") continue;
    const p = parentOf(n) || "host:" + hostOfURL(n.key);
    if (!groups.has(p)) groups.set(p, []);
    groups.get(p).push(n);
  }
  // Many routes in all: fold every host's routes past two, so the hosts stay readable.
  const urlCount = [...nodes.values()].filter((n) => n.type === "URL").length;
  const foldOver = urlCount > 60 ? 2 : FOLD_OVER;
  const replace = new Map(); // node id -> fold node id
  const folds = [];
  for (const [p, list] of groups) {
    const noise = list.filter((n) => [401, 403, 404, 410].includes(n.status) && !n.lead);
    const rest = list.filter((n) => !noise.includes(n));
    const fold = (members, kind) => {
      const id = `fold:${kind}:${p}`;
      if (expanded.has(id) || members.length === 0) return;
      const leads = members.filter((m) => m.lead).length;
      const fresh = members.filter((m) => m.new).length;
      const host = nodes.has(p) ? nodes.get(p).key : p.replace(/^host:/, "");
      const label = (kind === "noise" ?
        `${members.length} forbidden or not found` :
        `${plural(members.length, "route")}` + (leads ? `, ${leads} lead` : "") + (fresh && fresh !== members.length ? `, ${fresh} new` : "")) +
        (host ? ` · ${host}` : "");
      folds.push({ id, type: "URL", key: label, fold: true, noise: kind === "noise", members: members.map((m) => m.id),
        lead: leads ? "lead" : "", new: fresh > 0, parent: p });
      for (const m of members) replace.set(m.id, id);
    };
    if (noise.length > 1) fold(noise, "noise");
    if (rest.length > foldOver) fold(rest, "routes");
  }
  // Names that led nowhere in this run (no address, nothing served) fold per domain.
  const leadsSomewhere = (n) => [...(adj.get(n.id) || [])].some((m) => ["IPAddress", "URL", "Application", "Port"].includes(nodes.get(m).type));
  const dead = new Map();
  for (const n of nodes.values()) {
    if (n.type !== "Hostname" || n.lead || leadsSomewhere(n)) continue;
    const dom = [...(adj.get(n.id) || [])].find((m) => nodes.get(m).type === "Domain") || "";
    if (!dead.has(dom)) dead.set(dom, []);
    dead.get(dom).push(n);
  }
  for (const [dom, list] of dead) {
    const id = "fold:dead:" + dom;
    if (list.length < 4 || expanded.has(id)) continue;
    folds.push({ id, type: "Hostname", key: `${list.length} names without an address`, fold: true, noise: true,
      members: list.map((m) => m.id), lead: "", new: list.some((m) => m.new), passive: list.every((m) => m.passive), parent: dom });
    for (const m of list) replace.set(m.id, id);
  }
  for (const f of folds) nodes.set(f.id, f);
  for (const id of replace.keys()) nodes.delete(id);
  const edgeSet = new Set();
  const edges = [];
  const addEdge = (a, b) => {
    a = replace.get(a) || a; b = replace.get(b) || b;
    if (a === b || !nodes.has(a) || !nodes.has(b)) return;
    const k = a < b ? a + "\0" + b : b + "\0" + a;
    if (edgeSet.has(k)) return;
    edgeSet.add(k);
    edges.push([a, b]);
  };
  for (const e of graph.edges) addEdge(e.from, e.to);
  for (const f of folds) if (nodes.has(f.parent)) addEdge(f.parent, f.id);
  return { nodes, edges };
}

function layout(model) {
  const cols = new Map();
  for (const n of model.nodes.values()) {
    const r = RANK[n.type] ?? 7;
    if (!cols.has(r)) cols.set(r, []);
    cols.get(r).push(n);
  }
  const ranks = [...cols.keys()].sort((a, b) => a - b);
  const nb = new Map();
  for (const [a, b] of model.edges) {
    if (!nb.has(a)) nb.set(a, []);
    if (!nb.has(b)) nb.set(b, []);
    nb.get(a).push(b); nb.get(b).push(a);
  }
  const pos = new Map();
  ranks.forEach((r, ci) => {
    cols.get(r).sort((a, b) => a.key.localeCompare(b.key));
    cols.get(r).forEach((n, i) => pos.set(n.id, { col: ci, row: i }));
  });
  // Barycenter sweeps: order each column by the mean row of its neighbours in the others.
  for (let pass = 0; pass < 4; pass++) {
    const seq = pass % 2 ? [...ranks].reverse() : ranks;
    for (const r of seq) {
      const col = cols.get(r);
      const bary = new Map();
      for (const n of col) {
        const rows = (nb.get(n.id) || []).map((m) => pos.get(m)).filter((p) => p && p.col !== pos.get(n.id).col).map((p) => p.row);
        bary.set(n.id, rows.length ? rows.reduce((a, b) => a + b, 0) / rows.length : pos.get(n.id).row);
      }
      col.sort((a, b) => bary.get(a.id) - bary.get(b.id) || a.key.localeCompare(b.key));
      col.forEach((n, i) => (pos.get(n.id).row = i));
    }
  }
  // Each column centred on the tallest one.
  const tallest = Math.max(1, ...ranks.map((r) => cols.get(r).length));
  for (const r of ranks) {
    const col = cols.get(r);
    const off = ((tallest - col.length) * ROW_GAP) / 2;
    for (const n of col) {
      const p = pos.get(n.id);
      n.x = p.col * COL_GAP;
      n.y = off + p.row * ROW_GAP;
    }
  }
  return { cols: ranks.length, height: tallest * ROW_GAP };
}

function relayout(fit) {
  const model = buildModel();
  const box = layout(model);
  current.model = model;
  // When everything is new (a workspace with one run), the outline would say nothing.
  current.allNew = current.graph.nodes.length > 0 && current.graph.nodes.every((n) => n.new);
  current.box = box;
  current.adj = new Map();
  for (const [a, b] of model.edges) {
    if (!current.adj.has(a)) current.adj.set(a, new Set());
    if (!current.adj.has(b)) current.adj.set(b, new Set());
    current.adj.get(a).add(b); current.adj.get(b).add(a);
  }
  syncControls();
  if (fit) fitView();
  draw();
}

// ---------- drawing ----------
const canvas = $("canvas");
const ctx = canvas.getContext("2d");
const css = (name) => getComputedStyle(document.documentElement).getPropertyValue(name).trim();

let lastSize;
function resize() {
  const r = canvas.getBoundingClientRect();
  const d = window.devicePixelRatio || 1;
  const narrow = r.width < 550;
  const newWidth = narrow ? 152 : 220;
  if (newWidth !== NODE_W) {
    NODE_W = newWidth;
    COL_GAP = narrow ? 194 : 304;
    if (current?.model) current.box = layout(current.model);
    autoFit = true;
  }
  if (autoFit) fitView(fitAll);
  else if (lastSize) {
    view.x += (r.width - lastSize.width) / 2;
    view.y += (r.height - lastSize.height) / 2;
  }
  lastSize = r;
  canvas.width = Math.max(1, r.width * d);
  canvas.height = Math.max(1, r.height * d);
  draw();
}

// Keep the initial labels readable on a small screen. Fit explicitly shows the whole graph.
let autoFit = true, fitAll = false;
function fitView(all = false) {
  autoFit = true;
  fitAll = all;
  if (!current || !current.box) return;
  const r = canvas.getBoundingClientRect();
  const w = Math.max(1, current.box.cols * COL_GAP - (COL_GAP - NODE_W));
  const h = current.box.height + 28;
  const pad = r.width < 550 ? 50 : 75;
  const fit = Math.min((r.width - pad) / w, (r.height - 40) / h);
  const s = Math.min(1.25, Math.max(all ? 0.001 : 0.85, fit));
  const x = Math.max(16, (r.width - w * s) / 2);
  const y = (r.height - h * s) / 2 + 36 * s;
  view = { s, x, y };
}

function label(n) {
  let t = n.fold ? n.key : n.type === "URL" ? shortURL(n.key) : n.key;
  if (n.type === "Port" && !n.fold) t = "port " + t;
  return t;
}
function shortURL(u) {
  try { const x = new URL(u); return (x.pathname + x.search) || "/"; } catch { return u; }
}

function draw() {
  if (graphMode === "execution") { drawExecution(); return; }
  $("scale").textContent = view.s < .01 ? "<1%" : Math.round(view.s * 100) + "%";
  const d = window.devicePixelRatio || 1;
  ctx.setTransform(1, 0, 0, 1, 0, 0);
  ctx.clearRect(0, 0, canvas.width, canvas.height);
  if (!current || !current.model) return;
  ctx.setTransform(view.s * d, 0, 0, view.s * d, view.x * d, view.y * d);
  const C = { fg: css("--fg"), muted: css("--muted"), line: css("--line"), card: css("--card"), accent: css("--accent"),
    lead: css("--lead"), leadbg: css("--leadbg"), border: css("--border"), sel: css("--sel"),  edge: css("--edge"), hi: css("--hi") };
  const r = canvas.getBoundingClientRect();
  const vx0 = -view.x / view.s - NODE_W, vy0 = -view.y / view.s - NODE_H;
  const vx1 = (r.width - view.x) / view.s, vy1 = (r.height - view.y) / view.s;
  const inView = (n) => n.x >= vx0 && n.x <= vx1 && n.y >= vy0 && n.y <= vy1;
  const { nodes, edges } = current.model;
  const near = hover ? current.adj.get(hover) || new Set() : null;

  ctx.lineWidth = 1 / Math.max(view.s, 0.5);
  for (const [a, b] of edges) {
    const A = nodes.get(a), B = nodes.get(b);
    if (!inView(A) && !inView(B)) continue;
    const L = A.x <= B.x ? A : B, R = A.x <= B.x ? B : A;
    const lit = hover && (a === hover || b === hover);
    ctx.strokeStyle = lit ? C.accent : C.edge;
    ctx.globalAlpha = hover && !lit ? 0.25 : 1;
    ctx.beginPath();
    const x1 = L.x + NODE_W, y1 = L.y + NODE_H / 2, x2 = R.x, y2 = R.y + NODE_H / 2;
    if (L.x === R.x) { ctx.moveTo(L.x + NODE_W, y1); ctx.bezierCurveTo(x1 + 28, y1, x1 + 28, y2, x1, y2); } else {
      const mx = (x1 + x2) / 2;
      ctx.moveTo(x1, y1); ctx.bezierCurveTo(mx, y1, mx, y2, x2, y2);
    }
    ctx.stroke();
  }
  ctx.globalAlpha = 1;
  const small = view.s < 0.4;
  const line = 1 / Math.max(view.s, 0.5);
  const rect = (x,y,w,h,r) => {
    ctx.beginPath();
    ctx.roundRect(x,y,w,h,r);
  };
  const font = NODE_W < 180 ? "12px monospace" : "13px monospace";
  ctx.textBaseline = "middle";
  const headings = new Map();
  for (const n of nodes.values()) {
    if (!headings.has(n.x)) headings.set(n.x, new Set());
    headings.get(n.x).add(TYPE_NAME[n.type] || n.type);
    if (!inView(n)) continue;
    const dim = hover && n.id !== hover && !near.has(n.id);
    ctx.globalAlpha = dim ? 0.45 : 1;
    const active = n.id === selectedGraph || n.id === hover;
    const tone = n.lead ? C.lead : n.fold ? C.accent : C.fg;
    ctx.fillStyle = n.lead ? C.leadbg : n.fold ? C.sel : C.card;
    ctx.strokeStyle = active ? C.accent : n.lead ? C.lead : n.passive ? C.muted : C.border;
    ctx.lineWidth = (active ? 2 : 1) * line;
    ctx.setLineDash(n.passive ? [4, 3] : []);
    rect(n.x, n.y, NODE_W, NODE_H, 3);
    ctx.fill(); ctx.stroke();
    ctx.setLineDash([]);
    if (n.new && !current.allNew) {
      ctx.fillStyle = C.accent;
      rect(n.x+2, n.y+6, 3, NODE_H-12, 2);
      ctx.fill();
    }
    if (n.id === selectedGraph || searchHits.has(n.id)) {
      ctx.strokeStyle = searchHits.has(n.id) ? C.hi : C.accent;
      ctx.lineWidth = 2 * line;
      rect(n.x-3, n.y-3, NODE_W+6, NODE_H+6, 4);
      ctx.stroke();
    }
    const cy = n.y + NODE_H/2;
    let left = n.x + 10, right = n.x + NODE_W - 9;
    if (n.hint && !n.lead) {
      ctx.fillStyle = C.hi;
      ctx.beginPath(); ctx.arc(right-3, cy, 3.5, 0, 7); ctx.fill();
      right -= 14;
    }
    if (small) continue;
    const caps = (n.capabilities || []).filter(id => CAP_PATHS[id]);
    if (n.fold) {
      ctx.font = "600 17px system-ui";
      ctx.fillStyle = tone;
      ctx.fillText("+", left, cy);
      left += 19;
    } else if (caps.length) {
      ctx.save();
      ctx.translate(left-2, cy-8); ctx.scale(.58,.58);
      ctx.strokeStyle = active ? C.accent : C.muted; ctx.lineWidth = 2;
      ctx.stroke(new Path2D(CAP_PATHS[caps[0]]));
      ctx.restore();
      left += 18;
    }
    if (n.status && !n.fold) {
      ctx.fillStyle = n.status >= 200 && n.status < 300 ? C.accent : C.muted;
      ctx.font = "12px monospace";
      ctx.fillText(String(n.status), right-22, cy);
      right -= 28;
    }
    if (caps.length > 1) {
      ctx.fillStyle = C.muted;
      ctx.font = "12px system-ui";
      ctx.fillText("+" + (caps.length - 1), right-18, cy);
      right -= 23;
    }
    ctx.fillStyle = n.noise ? C.muted : tone;
    ctx.font = font;
    let text = label(n);
    if (text.length > 40 || ctx.measureText(text).width > right-left) {
      text = text.slice(0, 40);
      while (text && ctx.measureText(text + "…").width > right-left) text = text.slice(0,-1);
      text += "…";
    }
    ctx.fillText(text, left, cy);
  }
  ctx.globalAlpha = 1;
  if (!small) {
    ctx.font = "600 11px Hubot, sans-serif";
    ctx.fillStyle = C.muted;
    for (const [x, types] of headings) ctx.fillText([...types].join(" · ").toUpperCase(), x+2, -21, NODE_W);
  }
}


// ---------- interaction ----------
function at(ev) {
  const r = canvas.getBoundingClientRect();
  if (graphMode === 'execution') { const x=ev.clientX-r.left,y=ev.clientY-r.top; return executionNodes.find(n=>Math.hypot(x-n.x,y-n.y)<n.radius)||null; }
  const x = (ev.clientX - r.left - view.x) / view.s, y = (ev.clientY - r.top - view.y) / view.s;
  if (!current || !current.model) return null;
  for (const n of current.model.nodes.values()) if (x >= n.x && x <= n.x + NODE_W && y >= n.y && y <= n.y + NODE_H) return n;
  return null;
}
let drag = null;
function clearHover() {
  canvas.classList.remove("over");
  canvas.title = "";
  if (hover) { hover = null; draw(); }
}
canvas.addEventListener("pointerdown", ev => {
  if (!ev.isPrimary || ev.button !== 0) return;
  $("legend-toggle").setAttribute("aria-expanded", "false");
  canvas.setPointerCapture(ev.pointerId);
  drag = { x: ev.clientX, y: ev.clientY, vx: view.x, vy: view.y, moved: false };
});
canvas.addEventListener("pointerup", ev => {
  if (!ev.isPrimary || !drag) return;
  if (!drag.moved) {
    const n = at(ev);
    if (n) openNode(n);
  }
  drag = null;
  canvas.classList.remove("drag");
});
canvas.addEventListener("pointercancel", () => { drag = null; canvas.classList.remove("drag"); });
canvas.addEventListener("pointerleave", clearHover);
canvas.addEventListener("pointermove", ev => {
  if (!ev.isPrimary) return;
  if (drag) {
    const dx = ev.clientX - drag.x, dy = ev.clientY - drag.y;
    if (Math.abs(dx) + Math.abs(dy) > 4) drag.moved = true;
    if (!drag.moved || graphMode === "execution") return;
    autoFit = false;
    canvas.classList.add("drag");
    view.x = drag.vx + dx; view.y = drag.vy + dy; draw();
    return;
  }
  const n = at(ev);
  const id = n?.id || null;
  canvas.classList.toggle("over", !!n);
  canvas.title = n ? (n.fold ? n.key + " (click to open)" : n.type + ": " + n.key) : "";
  if (id !== hover) { hover = id; draw(); }
});

function zoom(k, mx = canvas.clientWidth/2, my = canvas.clientHeight/2) {
  autoFit = false;
  const s = Math.min(3, Math.max(0.001, view.s * k));
  view.x = mx - ((mx - view.x) * s) / view.s;
  view.y = my - ((my - view.y) * s) / view.s;
  view.s = s;
  draw();
}
canvas.addEventListener("wheel", ev => {
  if (graphMode !== "results" || ev.ctrlKey) return;
  ev.preventDefault();
  const r = canvas.getBoundingClientRect();
  zoom(Math.exp(-ev.deltaY * 0.0015), ev.clientX-r.left, ev.clientY-r.top);
}, { passive: false });
$("minus").onclick = () => zoom(.8);
$("plus").onclick = () => zoom(1.25);
$("fit").onclick = () => { fitView(true); draw(); };
$("unfold").onclick = () => {
  if (!current) return;
  if ($("unfold").dataset.action === "fold") {
    current.expanded.clear();
    $("search").value = $("matches").textContent = "";
    searchHits.clear();
    selectedGraph = null;
    closePanel();
  } else {
    for (const n of current.model.nodes.values()) if (n.fold) current.expanded.add(n.id);
  }
  relayout(true);
};

$("search").addEventListener("input", (ev) => {
  const q = ev.target.value.trim().toLowerCase();
  searchHits = new Set();
  if (q && current) {
    for (const n of current.graph.nodes) {
      if (!n.key.toLowerCase().includes(q)) continue;
      // A hit inside a folded group opens that group.
      for (const f of current.model.nodes.values()) if (f.fold && f.members.includes(n.id)) current.expanded.add(f.id);
      searchHits.add(n.id);
    }
    relayout(false);
    const first = [...searchHits].map((id) => current.model.nodes.get(id)).find(Boolean);
    if (first) {
      autoFit = false;
      const r = canvas.getBoundingClientRect();
      view.x = r.width / 2 - (first.x + NODE_W / 2) * view.s; view.y = r.height / 2 - first.y * view.s;
    }
  }
  $("matches").textContent = q ? (searchHits.size ? count.format(searchHits.size) : "No matches") : "";
  draw();
});

// ---------- side panel ----------
let panelRevision = 0, returnFocus;
function showPanel(title) {
  panelRevision++;
  if (!$("panel").contains(document.activeElement)) returnFocus = document.activeElement;
  $("ptitle").textContent = title;
  $("panel").hidden = false;
  $("panel").scrollTop = 0;
  $("close").focus({preventScroll:true});
  $("pbody").replaceChildren();
  return $("pbody");
}
function closePanel() {
  panelRevision++;
  const restore = $("panel").contains(document.activeElement);
  $("panel").hidden = true;
  if (restore) returnFocus?.focus({preventScroll:true});
  draw();
}
$("close").onclick = closePanel;

async function openNode(n) {
  if (n.execution) { showExecution(n); return; }
  selectedGraph = n.id;
  if (n.fold) {
    selectedGraph = hover = null;
    current.expanded.add(n.id);
    relayout(true);
    return;
  }
  const body = showPanel(n.key);
  const revision = panelRevision;
  draw();
  body.replaceChildren(el("p", "muted", "Reading…"));
  let data;
  try {
    data = await getJSON(`/api/runs/${encodeURIComponent(current.id)}/node/${encodeURIComponent(n.id)}`);
  } catch (e) {
    if (revision === panelRevision) body.replaceChildren(el("p", null, e.message));
    return;
  }
  if (revision !== panelRevision) return;
  body.replaceChildren();
  const e = data.entity;
  const facts = [
    ["Type", e.type],
    ["First seen", new Date(e.first_seen).toLocaleString()],
    ["Last seen", new Date(e.last_seen).toLocaleString()],
    ["In this run", n.new ? "new: first seen while this run ran" : "seen before this run"],
  ];
  if (n.lead) facts.push(["Label", n.lead]);
  if (n.hint) facts.push(["Map hint", n.hint + " (a place to look, not a finding)"]);
  if (n.status) facts.push(["Status", String(n.status)]);
  for (const [k, v] of facts) {
    const p = el("p", "fact");
    p.append(el("b", null, k), el("span", null, v));
    body.append(p);
  }
  if (data.curl) {
    body.append(el("p", null, "Check it by hand:"));
    body.append(el("pre", null, data.curl));
  }
  const obs = data.observations || [];
  const attributed=[...new Set(obs.map(o=>COLLECTOR_CAP[o.collector]).filter(Boolean))].sort((a,b)=>CAPABILITIES.findIndex(c=>c.id===a)-CAPABILITIES.findIndex(c=>c.id===b));
  if(attributed.length){ n.capabilities=attributed; const graphNode=current.graph.nodes.find(x=>x.id===n.id);if(graphNode)graphNode.capabilities=attributed;draw(); }
  body.append(el("p", "muted", `${plural(obs.length, "observation")}: what saw it, from where, and what it recorded (secrets masked).`));
  for (const o of obs) {
    const d = el("div", "obs");
    d.append(el("div", null, `${o.collector} · ${o.kind}${o.passive ? " · third-party source" : ""}`));
    d.append(el("div", "muted", `${o.source} · ${new Date(o.observed_at).toLocaleString()}`));
    d.append(el("pre", null, JSON.stringify(o.payload, null, 2)));
    body.append(d);
  }
}


// Capability attribution is read from observations or explicit node metadata; never infer it from an entity type.
const CAPABILITIES = [{"id":"sources","name":"Sources","description":"Query public sources for names, archived URLs, ownership and search records.","description_words":11,"replaces":["subfinder","gau"],"replacement_scope":"Only the capability described; no claim of full feature parity.","glyph":{"viewBox":"0 0 28 28","path":"M4 5h4v4H4Z M4 19h4v4H4Z M20 12h4v4h-4Z M8 7h5l5 7h2 M8 21h5l5-7","fill":"none","stroke":"currentColor","strokeWidth":2,"strokeLinecap":"square","strokeLinejoin":"miter"},"concept":"Converging sources","collectors":["subdomains","urls","rdap","search"],"commands":["subs","urls"],"capability_color":null},{"id":"names","name":"Names","description":"Resolve names; expand subdomains; find ASN prefixes and reverse DNS names.","description_words":11,"replaces":["dnsx","asnmap"],"replacement_scope":"Only the capability described; no claim of full feature parity.","glyph":{"viewBox":"0 0 28 28","path":"M11 3h6v6h-6Z M4 19h6v6H4Z M18 19h6v6h-6Z M14 9v5 M7 19v-5h14v5","fill":"none","stroke":"currentColor","strokeWidth":2,"strokeLinecap":"square","strokeLinejoin":"miter"},"concept":"Name hierarchy","collectors":["dns","dns-brute","permute","asn","prefix","ptr"],"commands":["dns","asn","subs -live"],"capability_color":null},{"id":"web","name":"Web","description":"Inspect HTTP and TLS; find routes in pages, scripts and API specs.","description_words":12,"replaces":["httpx","katana","jsluice"],"replacement_scope":"Only the capability described; no claim of full feature parity.","glyph":{"viewBox":"0 0 28 28","path":"M4 4h16l4 4v16H4Z M4 10h20 M9 7h1 M8 17h4l3-3h5 M12 17l3 4h5","fill":"none","stroke":"currentColor","strokeWidth":2,"strokeLinecap":"square","strokeLinejoin":"miter"},"concept":"Browser and branching routes","collectors":["http","paths","crawl","js","render","tls","openapi","graphql","graphql-schema"],"commands":["run","probe","crawl"],"capability_color":null},{"id":"ports","name":"Ports","description":"Find open TCP and UDP ports and identify their services.","description_words":10,"replaces":["naabu","nmap (port and service discovery)"],"replacement_scope":"Only the capability described; no claim of full feature parity.","glyph":{"viewBox":"0 0 28 28","path":"M4 5h20v7H4Z M4 17h20v7H4Z M9 8v1 M19 8v1 M9 20v1 M19 20v1","fill":"none","stroke":"currentColor","strokeWidth":2,"strokeLinecap":"square","strokeLinejoin":"miter"},"concept":"Paired service sockets","collectors":["ports"],"commands":["ports"],"capability_color":null},{"id":"fuzz","name":"Fuzz","description":"Discover directories and parameters from wordlists; fold catch-all responses.","description_words":9,"replaces":["ffuf","arjun"],"replacement_scope":"Only the capability described; no claim of full feature parity.","glyph":{"viewBox":"0 0 28 28","path":"M4 5h8 M4 11h8 M4 17h8 M4 23h8 M16 4v20 M16 14h8 M21 11l3 3-3 3","fill":"none","stroke":"currentColor","strokeWidth":2,"strokeLinecap":"square","strokeLinejoin":"miter"},"concept":"Wordlist through a gate","collectors":["dirs","params"],"commands":["dirs","fuzz","params"],"capability_color":null},{"id":"shots","name":"Shots","description":"Take screenshots of web services and group visually similar images.","description_words":10,"replaces":["gowitness"],"replacement_scope":"Only the capability described; no claim of full feature parity.","glyph":{"viewBox":"0 0 28 28","path":"M4 10V4h6 M18 4h6v6 M24 18v6h-6 M10 24H4v-6 M14 9l5 5-5 5-5-5Z","fill":"none","stroke":"currentColor","strokeWidth":2,"strokeLinecap":"square","strokeLinejoin":"miter"},"concept":"Capture frame","collectors":["shots"],"commands":["shots","gallery"],"capability_color":null},{"id":"roles","name":"Roles","description":"Replay requests across signed-in roles to compare read and write access.","description_words":11,"replaces":["manual work","Autorize"],"replacement_scope":"Only the capability described; no claim of full feature parity.","glyph":{"viewBox":"0 0 28 28","path":"M6 4h5l2 2v5l-2 2H6l-2-2V6Z M17 15h5l2 2v5l-2 2h-5l-2-2v-5Z M15 7h5v5 M13 21H8v-5","fill":"none","stroke":"currentColor","strokeWidth":2,"strokeLinecap":"square","strokeLinejoin":"miter"},"concept":"Cross-role replay","commands":["roles","report"],"capability_color":null,"stages":["the roles stages"]},{"id":"verify","name":"Verify","description":"Match versions to advisories and label results by available evidence.","description_words":10,"replaces":["manual work"],"replacement_scope":"Only the capability described; no claim of full feature parity.","glyph":{"viewBox":"0 0 28 28","path":"M17 4H8L4 8v9l4 4h9l4-4V8Z M20 20l5 5 M9 12h7 M9 16h4","fill":"none","stroke":"currentColor","strokeWidth":2,"strokeLinecap":"square","strokeLinejoin":"miter"},"concept":"Inspect evidence, without a proof checkmark","commands":["run -advisories","run -verify"],"capability_color":null,"stages":["advisories","verify"]}];
const CAP_PATHS = {"sources":"M4 5h4v4H4Z M4 19h4v4H4Z M20 12h4v4h-4Z M8 7h5l5 7h2 M8 21h5l5-7","names":"M11 3h6v6h-6Z M4 19h6v6H4Z M18 19h6v6h-6Z M14 9v5 M7 19v-5h14v5","web":"M4 4h16l4 4v16H4Z M4 10h20 M9 7h1 M8 17h4l3-3h5 M12 17l3 4h5","ports":"M4 5h20v7H4Z M4 17h20v7H4Z M9 8v1 M19 8v1 M9 20v1 M19 20v1","fuzz":"M4 5h8 M4 11h8 M4 17h8 M4 23h8 M16 4v20 M16 14h8 M21 11l3 3-3 3","shots":"M4 10V4h6 M18 4h6v6 M24 18v6h-6 M10 24H4v-6 M14 9l5 5-5 5-5-5Z","roles":"M6 4h5l2 2v5l-2 2H6l-2-2V6Z M17 15h5l2 2v5l-2 2h-5l-2-2v-5Z M15 7h5v5 M13 21H8v-5","verify":"M17 4H8L4 8v9l4 4h9l4-4V8Z M20 20l5 5 M9 12h7 M9 16h4"};
const COLLECTORS = [{"name":"azhaq-asn","kind":"passive","inputs":["ASN"],"outputs":["prefixes"]},{"name":"azhaq-crawl","kind":"touch","after":"azhaq-http","inputs":["URL"],"outputs":["url"]},{"name":"azhaq-dirs","kind":"active","flag":"dirs","after":"azhaq-http","inputs":["URL"],"outputs":["url"]},{"name":"azhaq-dns","kind":"passive","inputs":["Hostname"],"outputs":["dns"],"batch":true},{"name":"azhaq-dns-brute","kind":"active","flag":"dns-brute","inputs":["Domain"],"outputs":["subdomains"]},{"name":"azhaq-graphql","kind":"touch","after":"azhaq-http","inputs":["URL"],"outputs":["graphql"]},{"name":"azhaq-graphql-schema","kind":"active","flag":"graphql","after":"azhaq-graphql","inputs":["URL"],"outputs":["graphql"]},{"name":"azhaq-http","kind":"touch","after":"azhaq-dns","inputs":["URL","Hostname","IPAddress"],"outputs":["application"]},{"name":"azhaq-js","kind":"touch","after":"azhaq-http","inputs":["URL"],"outputs":["url"]},{"name":"azhaq-openapi","kind":"touch","after":"azhaq-http","inputs":["URL"],"outputs":["api","url"]},{"name":"azhaq-params","kind":"active","flag":"params","after":"azhaq-http","inputs":["URL"],"outputs":["params"]},{"name":"azhaq-paths","kind":"touch","after":"azhaq-http","inputs":["URL"],"outputs":["url"]},{"name":"azhaq-permute","kind":"active","flag":"permute","after":"azhaq-dns","inputs":["Hostname"],"outputs":["subdomains"]},{"name":"azhaq-ports","kind":"active","flag":"ports","after":"azhaq-dns","inputs":["Hostname","IPAddress","Prefix"],"outputs":["ports"]},{"name":"azhaq-prefix","kind":"passive","inputs":["Prefix"],"outputs":["addresses"]},{"name":"azhaq-ptr","kind":"passive","inputs":["IPAddress"],"outputs":["ptr"],"batch":true},{"name":"azhaq-rdap","kind":"passive","inputs":["Domain","Organization"],"outputs":["rdap","organization","domain"]},{"name":"azhaq-render","kind":"touch","after":"azhaq-http","inputs":["URL"],"outputs":["url"]},{"name":"azhaq-search","kind":"passive","inputs":["Domain"],"outputs":["services"]},{"name":"azhaq-shots","kind":"touch","after":"azhaq-http","inputs":["URL","Hostname","IPAddress"],"outputs":["screenshot"]},{"name":"azhaq-subdomains","kind":"passive","inputs":["Domain"],"outputs":["subdomains"]},{"name":"azhaq-tls","kind":"touch","after":"azhaq-dns","inputs":["Hostname","IPAddress"],"outputs":["certificate"]},{"name":"azhaq-urls","kind":"passive","inputs":["Domain"],"outputs":["url"]}];
const COLLECTOR_CAP = {"azhaq-subdomains":"sources","azhaq-urls":"sources","azhaq-rdap":"sources","azhaq-search":"sources","azhaq-dns":"names","azhaq-dns-brute":"names","azhaq-permute":"names","azhaq-asn":"names","azhaq-prefix":"names","azhaq-ptr":"names","azhaq-http":"web","azhaq-paths":"web","azhaq-crawl":"web","azhaq-js":"web","azhaq-render":"web","azhaq-tls":"web","azhaq-openapi":"web","azhaq-graphql":"web","azhaq-graphql-schema":"web","azhaq-ports":"ports","azhaq-dirs":"fuzz","azhaq-params":"fuzz","azhaq-shots":"shots"};
let focusCapability = null;
function collectorFacts(name) {
  const summary = current?.run?.record?.summary || {};
  const entries = (summary.cost?.stages || []).flatMap(stage => (stage.collectors || []).filter(c => c.collector === name).map(c => ({stage: stage.stage, ...c})));
  const failures = (summary.failed || []).filter(f => f.collector === name);
  const ledger = current?.run?.ledger || {};
  // API variants may expose lines as entries or pre-aggregated by_collector.
  const lines = Array.isArray(ledger.entries) ? ledger.entries.filter(e => e.collector === name).length : null;
  const aggregate = ledger.by_collector?.[name];
  const ledgerCount = typeof aggregate === 'number' ? aggregate : typeof aggregate?.count === 'number' ? aggregate.count : lines;
  // A collector can work without sending: crawl and js read the pages http fetched.
  const observations = current?.graph?.observations_by_collector?.[name] ?? 0;
  const used = entries.some(e => Object.hasOwn(e, 'actual') && e.actual != null) || (ledgerCount != null && ledgerCount > 0) || observations > 0;
  return {entries, failures, ledgerCount, observations, used};
}
function appendCollectorFacts(body, name) {
  const facts = collectorFacts(name);
  const units = {requests: 'requests', dns_queries: 'DNS queries', source_queries: 'source queries', connects: 'connections'};
  let hasRequests = false;
  for (const entry of facts.entries) {
    for (const [key, unit] of Object.entries(units)) {
      const actual = entry.actual?.[key], estimate = entry.estimate?.[key];
      if (typeof actual !== 'number' && typeof estimate !== 'number') continue;
      if (typeof actual === 'number' && actual > 0) hasRequests = true;
      let sentence = typeof actual === 'number' ? `${key === 'requests' ? 'Sent' : 'Recorded'} ${actual} ${unit}` : `${unit}: not recorded`;
      if (typeof estimate === 'number') sentence += ` (estimated ${estimate})`;
      if (entry.stage) sentence += ` · ${entry.stage}`;
      body.append(el('p', null, sentence));
    }
  }
  if (!hasRequests && !(facts.ledgerCount > 0)) body.append(el('p', 'muted', facts.observations > 0 ? 'Sent no request of its own: it read what other collectors fetched.' : 'No request recorded for this collector in this run.'));
  if (facts.observations > 0) body.append(el('p', null, `Produced ${facts.observations} ${facts.observations === 1 ? 'observation' : 'observations'}`));
  if (facts.ledgerCount != null && facts.ledgerCount > 0) body.append(el('p', null, `${facts.ledgerCount} ledger lines recorded for this collector`));
  for (const failure of facts.failures) {
    const reason = String(failure.error || 'failure');
    const count = typeof failure.count === 'number' ? failure.count : null;
    body.append(el('p', null, count == null ? reason : `${count} ${reason === 'timeout' ? (count === 1 ? 'timeout' : 'timeouts') : reason}`));
  }
}
function drawExecution() {
  const d=window.devicePixelRatio||1, r=canvas.getBoundingClientRect();
  ctx.textBaseline="alphabetic";ctx.setTransform(d,0,0,d,0,0);ctx.clearRect(0,0,r.width,r.height);executionNodes=[];if(!current)return;
  const cx = r.width / 2, cy = r.height / 2 - 6;
  const rx = Math.max(40, Math.min(300, (r.width - 150) / 2));
  const ry = Math.max(40, Math.min(180, (r.height - 94) / 2));
  const radius = Math.min(28, ry / 3, rx / 4);
  const focused=CAPABILITIES.find(c=>c.id===focusCapability), caps=focused?[focused]:CAPABILITIES;
  const nodes=[];
  if(focused) {
    nodes.push({id:'cap:'+focused.id,key:focused.name,type:'Capability',execution:true,capability:focused,x:cx,y:cy,radius:radius+3});
    const own=(focused.collectors||[]).map(name=>'azhaq-'+name), external=[];
    for(const name of own){const parent=COLLECTORS.find(c=>c.name===name)?.after;if(parent&&!own.includes(parent)&&!external.includes(parent))external.push(parent)}
    [...own,...external].forEach((name,i,all)=>{const a=-Math.PI/2+i*Math.PI*2/all.length;nodes.push({id:'collector:'+name,key:name,type:'Collector',execution:true,collector:name,capability:focused,external:!own.includes(name),x:cx+rx*Math.cos(a),y:cy+ry*Math.sin(a),radius:radius-3})});
  } else {
    ctx.strokeStyle=css('--line');ctx.lineWidth=1;ctx.beginPath();ctx.ellipse(cx,cy,rx,ry,0,0,Math.PI*2);ctx.stroke();
    ctx.fillStyle=css('--fg');ctx.font='600 26px Display, sans-serif';ctx.textAlign='center';ctx.fillText('azhaq',cx,cy+8);
    caps.forEach((cap,i)=>{const a=-Math.PI/2+i*Math.PI/4;nodes.push({id:'cap:'+cap.id,key:cap.name,type:'Capability',execution:true,capability:cap,x:cx+rx*Math.cos(a),y:cy+ry*Math.sin(a),radius})});
  }
  const nodeMap=new Map(nodes.filter(n=>n.collector).map(n=>[n.collector,n]));
  if(focused)for(const n of nodes.filter(n=>n.collector)) {
    const meta=COLLECTORS.find(c=>c.name===n.collector), parent=meta?.after&&nodeMap.get(meta.after);
    if(!parent)continue;
    const dx=n.x-parent.x,dy=n.y-parent.y,len=Math.hypot(dx,dy)||1,ux=dx/len,uy=dy/len,ex=n.x-ux*n.radius,ey=n.y-uy*n.radius;ctx.strokeStyle=css('--muted');ctx.fillStyle=css('--muted');ctx.globalAlpha=.45;ctx.lineWidth=1;ctx.beginPath();ctx.moveTo(parent.x+ux*parent.radius,parent.y+uy*parent.radius);ctx.lineTo(ex,ey);ctx.stroke();ctx.beginPath();ctx.moveTo(ex,ey);ctx.lineTo(ex-ux*7-uy*3,ey-uy*7+ux*3);ctx.lineTo(ex-ux*7+uy*3,ey-uy*7-ux*3);ctx.closePath();ctx.fill();ctx.globalAlpha=1;
  }
  ctx.textAlign='center';
  for(const n of nodes) {
    const active=selectedGraph===n.id || hover===n.id, used=n.collector?collectorFacts(n.collector).used:(n.capability.collectors||[]).some(name=>collectorFacts('azhaq-'+name).used);
    n.used=used;executionNodes.push(n);ctx.fillStyle=css(used?'--sel':'--card');ctx.strokeStyle=active||used?css('--accent'):css('--border');ctx.lineWidth=active?2:1;
    ctx.beginPath();ctx.roundRect(n.x-n.radius,n.y-n.radius,n.radius*2,n.radius*2,3);ctx.fill();ctx.stroke();
    if(used){ctx.strokeStyle=css('--fg');ctx.lineWidth=2;ctx.beginPath();ctx.moveTo(n.x-n.radius,n.y-8);ctx.lineTo(n.x-n.radius,n.y+8);ctx.stroke()}
    if(n.collector){const meta=COLLECTORS.find(c=>c.name===n.collector);ctx.fillStyle=used?css('--fg'):css('--muted');ctx.font='12px Arial,sans-serif';ctx.fillText(meta?.kind==='passive'?'○':meta?.kind==='touch'?'●':'◇',n.x,n.y+4)}
    else{ctx.save();ctx.translate(n.x-14,n.y-14);ctx.strokeStyle=used?css('--accent'):css('--muted');ctx.lineWidth=2;ctx.stroke(new Path2D(CAP_PATHS[n.capability.id]));ctx.restore()}
    ctx.fillStyle=used?css('--fg'):css('--muted');ctx.font='12px Hubot,sans-serif';ctx.fillText(n.collector?n.key.replace('azhaq-','')+(n.external?' · external':''):n.key,n.x,n.y+n.radius+16);
  }
  ctx.textAlign='start';
}
function showExecution(node) {
  selectedGraph=node.id;
  if(!node.collector) focusCapability=focusCapability===node.capability.id?null:node.capability.id;
  $('execution-back').hidden=!focusCapability;
  const body = showPanel(node.key);
  if(node.collector) {
    const meta=COLLECTORS.find(c=>c.name===node.collector)||{};
    body.append(el('p',null,'Kind: '+(meta.kind||'not recorded')),el('p',null,'Inputs: '+(meta.inputs?.join(', ')||'not recorded')),el('p',null,'Outputs: '+(meta.outputs?.join(', ')||'not recorded')),el('p',null,'Declared after: '+(meta.after||'none')));
    appendCollectorFacts(body,node.collector);
    body.append(el('p','muted','Attempt reason, actual inputs, times and fed-by: not recorded.'));
  } else {
    const names=node.capability.collectors||[];
    if(!names.length) body.append(el('p','muted','Stage details: not recorded.'));
    for(const short of names) {const full='azhaq-'+short,meta=COLLECTORS.find(c=>c.name===full)||{},item=el('div','obs');item.append(el('strong',null,full),el('p','muted',(meta.kind||'not recorded')+' · '+(collectorFacts(full).used?'Used':'Available')));appendCollectorFacts(item,full);body.append(item)}
  }
  draw();
}
canvas.addEventListener("keydown", event => {
  if (!current?.model) return;
  const nodes = graphMode === "execution" ? executionNodes : [...current.model.nodes.values()];
  const selected = nodes.find(n => n.id === selectedGraph);
  if ((event.key === "Enter" || event.key === " ") && selected) {
    event.preventDefault();
    openNode(selected);
    return;
  }
  const vector = {ArrowRight:[1,0], ArrowLeft:[-1,0], ArrowDown:[0,1], ArrowUp:[0,-1]}[event.key];
  if (!vector) return;
  event.preventDefault();
  let next = selected ? null : nodes[0];
  if (selected) {
    let best = Infinity;
    for (const n of nodes) {
      const dx = n.x - selected.x, dy = n.y - selected.y;
      const forward = dx * vector[0] + dy * vector[1];
      const side = Math.abs(dx * vector[1] - dy * vector[0]);
      const score = forward + 2 * side;
      if (forward > 0 && score < best) {
        best = score;
        next = n;
      }
    }
  }
  if (!next) return;
  selectedGraph = hover = next.id;
  if (graphMode === "results") {
    autoFit = false;
    view.x = canvas.clientWidth/2 - (next.x + NODE_W/2) * view.s;
    view.y = canvas.clientHeight/2 - (next.y + NODE_H/2) * view.s;
  }
  $("graph-focus").textContent = next.key;
  draw();
});

function syncControls() {
  const results = graphMode === "results";
  const visible = !!current?.model?.nodes.size;
  $("tools").hidden = $("controls").hidden = !results || !visible;
  $("empty").hidden = !results || visible;
  if (!current) return;
  if (!visible && results) message("No graph to display", current.graph.note || "This run saved no entities.");
  const folded = [...current.model.nodes.values()].some(n => n.fold);
  $("unfold").hidden = !folded && !current.expanded.size;
  $("unfold").dataset.action = folded ? "unfold" : "fold";
  $("unfold").lastElementChild.textContent = folded ? "Unfold all" : "Fold all";
}

function changeMode(mode) {
  graphMode = mode;
  focusCapability = selectedGraph = hover = null;
  $("legend-toggle").setAttribute("aria-expanded", "false");
  $("execution-back").hidden = true;
  for (const id of ["results","execution"]) $(id).setAttribute("aria-pressed", String(mode === id));
  closePanel();
  syncControls();
  draw();
}
$("results").onclick = () => changeMode("results");
$("execution").onclick = $("execution-back").onclick = () => changeMode("execution");
const legend = $("legend-toggle");
legend.onclick = () => legend.setAttribute("aria-expanded", String(legend.getAttribute("aria-expanded") !== "true"));

function toggleHistory(open) {
  document.body.classList.toggle("mobile-runs", open && compact.matches);
  document.body.classList.toggle("runs-collapsed", !open && !compact.matches);
  $("scrim").hidden = !(open && compact.matches);
  $("collapse-runs").setAttribute("aria-expanded", String(open));
  document.querySelector("main").inert = !$("scrim").hidden;
  $("panel").inert = !$("scrim").hidden;
  if (compact.matches && open) $("dismiss-runs").focus();
  if (compact.matches && !open && $("runs").contains(document.activeElement)) $("collapse-runs").focus();
}
$("collapse-runs").onclick = () => toggleHistory($("collapse-runs").getAttribute("aria-expanded") !== "true");
$("dismiss-runs").onclick = $("scrim").onclick = () => toggleHistory(false);
compact.onchange = () => toggleHistory(!compact.matches);
$("collapse-runs").setAttribute("aria-expanded", String(!compact.matches));
$("collapse-story").onclick = () => {
  $("story").hidden = !$("story").hidden;
  $("collapse-story").setAttribute("aria-expanded", String(!$("story").hidden));
};
const shallow = matchMedia("(max-height:500px)");
function adaptSummary() {
  $("story").hidden = shallow.matches;
  $("collapse-story").setAttribute("aria-expanded", String(!shallow.matches));
}
shallow.onchange = adaptSummary;
adaptSummary();
document.addEventListener("keydown", event => {
  if (event.key !== "Escape") return;
  if (!$("scrim").hidden) toggleHistory(false);
  else if (!$("panel").hidden) closePanel();
  else if (legend.getAttribute("aria-expanded") === "true") legend.click();
});

const systemDark = matchMedia("(prefers-color-scheme:dark)");
function applyTheme() {
  const choice = $("theme").value;
  document.documentElement.dataset.theme = choice === "system" ? (systemDark.matches ? "dark" : "light") : choice;
  draw();
}
try {
  const saved = localStorage.getItem("azhaq-ui-theme");
  if (["light", "dark", "system"].includes(saved)) $("theme").value = saved;
} catch {}
$("theme").onchange = () => {
  try { localStorage.setItem("azhaq-ui-theme", $("theme").value); } catch {}
  applyTheme();
};
systemDark.onchange = applyTheme;
applyTheme();
new ResizeObserver(resize).observe(canvas.parentElement);
resize();
document.fonts.ready.then(draw);
loadRuns();
