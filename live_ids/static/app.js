const $ = s => document.querySelector(s);
const el = (tag, props = {}, ...kids) => {
  const node = Object.assign(document.createElement(tag), props);
  node.append(...kids);
  return node;
};

async function api(path, options = {}) {
  const res = await fetch(path, { ...options, headers: { "X-IDS": "1", ...options.headers } });
  const body = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(typeof body.detail === "string" ? body.detail : `request failed (${res.status})`);
  return body;
}

const pct = v => `${(v * 100).toFixed(2)}%`;
const fmt = n => Number(n).toLocaleString();
const when = t => new Date(t * 1000).toLocaleTimeString();
const proto = p => (p === 6 ? "TCP" : p === 17 ? "UDP" : "—");
const tag = v => el("span", { className: `tag ${v}`, textContent: v });
const row = (...cells) => el("tr", {}, ...cells.map(c => el("td", {}, c)));
const fill = (body, rows, cols, text) =>
  body.replaceChildren(...(rows.length ? rows : [el("tr", {}, el("td", { colSpan: cols, className: "empty", textContent: text }))]));
const setText = (sel, text) => { const n = $(sel); if (n) n.textContent = text; };

let modelState = "offline";
async function checkHealth() {
  let text = "Server offline";
  modelState = "offline";
  try {
    const h = await api("/health");
    modelState = h.model;
    text = { ready: "Model ready", loading: "Model loading…", failed: "Model failed to load" }[h.model];
    document.querySelectorAll(".api").forEach(n => n.title = h.error || h.mode);
  } catch { /* server not reachable */ }
  document.querySelectorAll(".api").forEach(n => n.textContent = text);
  document.querySelectorAll(".dot").forEach(n => n.className = `dot ${modelState}`);
  const banner = $("#banner");
  if (banner) {
    const msg = {
      loading: "The model is loading (about a minute; the first run ever takes longer). You can start capturing now: flows are scored as soon as it is ready.",
      failed: "The model failed to load. Hover the status at the bottom left for the reason, or see the server window.",
      offline: "Cannot reach the server. Is the server window still open?",
    }[modelState];
    banner.hidden = !msg;
    banner.className = `banner ${modelState}`;
    banner.textContent = msg || "";
  }
}

/* ---------- homepage status card ---------- */
async function homeStatus() {
  try {
    const [s, st] = await Promise.all([api("/status"), api("/stats")]);
    setText("#h-cap", s.capturing ? "capturing" : "stopped");
    setText("#h-pkts", fmt(s.packets_seen));
    setText("#h-flows", fmt(st.flows));
    setText("#h-good", fmt(st.verdicts.good));
    setText("#h-alerts", fmt(st.verdicts.suspicious + st.verdicts.bad));
  } catch { /* offline */ }
}

/* ---------- dashboard ---------- */
const VIEWS = ["monitor", "demo", "analyzer", "activity"];
const GROUPS = {
  "TIMING": ["Fwd IAT Std", "Bwd IAT Min", "Flow IAT Min", "Flow IAT Max", "Flow IAT Std", "Flow IAT Mean", "Fwd IAT Max", "Fwd IAT Total", "Bwd IAT Std"],
  "PACKET SIZES": ["Bwd Packet Length Std", "Bwd Packet Length Mean", "Bwd Packet Length Max", "Avg Bwd Segment Size", "Packet Length Std", "Max Packet Length", "Packet Length Variance", "Average Packet Size", "Packet Length Mean", "Min Packet Length", "Subflow Fwd Bytes"],
  "FLAGS & STATE": ["Flow Duration", "FIN Flag Count", "PSH Flag Count", "ACK Flag Count", "Active Mean", "Active Min", "Active Std", "Idle Mean", "Idle Min", "Idle Max"],
};
const INFO = {
  "BENIGN": "Normal activity.", "DDoS": "Flood from many sources.", "PortScan": "Probing for open ports.",
  "Bot": "Talking to a botnet controller.", "FTP-Patator": "FTP password guessing.", "SSH-Patator": "SSH password guessing.",
  "DoS Hulk": "High-volume HTTP flood.", "DoS GoldenEye": "Keep-alive exhaustion.", "DoS slowloris": "Slow partial requests.",
  "DoS Slowhttptest": "Slow headers or bodies.", "Infiltration": "Intruder inside the network.", "Heartbleed": "OpenSSL memory leak exploit.",
  "Web Attack - Brute Force": "Repeated web logins.", "Web Attack - XSS": "Script injection.", "Web Attack - Sql Injection": "Database query injection.",
};
let view = "monitor";

function show(v) {
  view = VIEWS.includes(v) ? v : "monitor";
  for (const id of VIEWS) $(`#${id}`).hidden = id !== view;
  document.querySelectorAll("[data-view]").forEach(b => b.classList.toggle("on", b.dataset.view === view));
  if (location.hash.slice(1) !== view) history.replaceState(null, "", `#${view}`);
  refresh();
}

function renderResult(r) {
  const probs = Object.entries(r.probabilities).sort((a, b) => b[1] - a[1]).filter(([, p]) => p >= 0.0001);
  $("#result").replaceChildren(
    el("small", { className: "mono", textContent: `VERDICT · ${r.verdict.toUpperCase()}` }),
    el("div", { className: `verdict-name ${r.verdict}`, textContent: r.prediction }),
    el("p", { className: "mono", textContent: `${pct(r.confidence)} confidence` }),
    el("div", { className: "bar" }, el("i", { className: r.verdict, style: `width:${pct(r.confidence)}` })),
    el("p", { className: "muted", textContent: INFO[r.prediction] || "" }),
    el("table", { className: "table compact" }, el("tbody", {}, ...probs.map(([name, p]) => row(name, el("span", { className: "mono", textContent: pct(p) }))))));
}

function renderMix(st) {
  const total = st.flows;
  const v = st.verdicts;
  $("#mixbar").replaceChildren(...(total ? ["good", "suspicious", "bad"].filter(k => v[k]).map(k =>
    el("i", { className: k, style: `width:${(v[k] / total) * 100}%`, title: `${k}: ${v[k]}` })) : []));
  const labels = Object.entries(st.labels).slice(0, 8);
  $("#labels").replaceChildren(...(labels.length ? labels.map(([name, n]) =>
    el("div", { className: "lab" },
      el("span", { className: name === "BENIGN" ? "good" : "bad", textContent: name }),
      el("span", { className: "track" }, el("i", { className: name === "BENIGN" ? "good" : "bad", style: `width:${(n / total) * 100}%` })),
      el("b", { className: "mono", textContent: fmt(n) }))) : [el("p", { className: "empty", textContent: "No flows scored yet." })]));
}

async function refresh() {
  try {
    const s = await api("/status");
    $("#start").hidden = s.capturing;
    $("#stop").hidden = !s.capturing;
    $("#iface").disabled = s.capturing;
    $("#pulse").classList.toggle("on", s.capturing);
    $("#capstate").textContent = s.capturing
      ? `Capturing · ${fmt(s.open_flows)} open flows${modelState === "loading" ? " · waiting for the model to score them" : ""}`
      : "Not capturing";
    $("#caperr").textContent = s.error || "";
    $("#t-pkts").textContent = fmt(s.packets_seen);

    if (view === "monitor") {
      const [st, pk, flows] = await Promise.all([api("/stats"), api("/packets"), api("/flows?limit=100")]);
      $("#t-flows").textContent = fmt(st.flows);
      $("#t-good").textContent = fmt(st.verdicts.good);
      $("#t-alerts").textContent = fmt(st.verdicts.suspicious + st.verdicts.bad);
      renderMix(st);
      if (pk.length) {
        $("#packets").replaceChildren(...pk.slice(0, 40).map(p => el("div", { className: "pkt" },
          el("span", { className: "t", textContent: when(p.time) }),
          el("span", { className: `p ${proto(p.proto)}`, textContent: proto(p.proto) }),
          el("span", { className: "a", textContent: `${p.src}:${p.sport} → ${p.dst}:${p.dport}` }),
          el("span", { className: "b", textContent: `${fmt(p.bytes)} B` }))));
      }
      fill($("#live"), flows.filter(f => f.source === "live").map(f =>
        row(when(f.time), `${f.src}:${f.sport}`, `${f.dst}:${f.dport}`, proto(f.proto),
          el("span", { className: "num", textContent: f.packets }), f.label,
          el("span", { className: "mono", textContent: pct(f.confidence) }), tag(f.verdict))),
        8, s.capturing ? "Capturing… the first flows appear when they close (up to 30 s)." : "No live flows yet.");
    }
    if (view === "activity") {
      const flows = await api("/flows?limit=200");
      fill($("#history"), flows.map(f => row(when(f.time), f.source, f.label, el("span", { className: "mono", textContent: pct(f.confidence) }), tag(f.verdict))), 5, "Nothing analysed yet.");
    }
    const all = await api("/stats");
    $("#count").textContent = all.flows ? fmt(all.flows) : "";
  } catch { /* the banner shows the problem */ }
}

async function initDashboard() {
  for (const [title, names] of Object.entries(GROUPS)) {
    $("#groups").append(el("div", { className: "group", textContent: `${title} · ${names.length}` }),
      el("div", { className: "fields" }, ...names.map(n =>
        el("label", {}, n, el("input", { type: "number", step: "any", name: n, value: "0", required: true })))));
  }
  const inputs = () => document.querySelectorAll("#groups input");
  const clearPills = () => document.querySelectorAll("#presets button").forEach(b => b.classList.remove("on"));
  $("#reset").onclick = () => { inputs().forEach(i => i.value = "0"); clearPills(); };
  $("#filter").oninput = e => {
    const q = e.target.value.toLowerCase();
    inputs().forEach(i => i.parentElement.hidden = !i.name.toLowerCase().includes(q));
  };
  document.querySelectorAll("[data-view]").forEach(b => b.onclick = () => show(b.dataset.view));
  addEventListener("hashchange", () => show(location.hash.slice(1)));

  $("#form").onsubmit = async e => {
    e.preventDefault();
    const features = Object.fromEntries([...inputs()].map(i => [i.name, Number(i.value)]));
    try {
      renderResult(await api("/predict", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(features) }));
    } catch (err) {
      $("#result").replaceChildren(el("p", { className: "err", textContent: err.message }));
    }
  };

  const capture = async path => {
    $("#caperr").textContent = "";
    try { await api(path, { method: "POST" }); } catch (err) { $("#caperr").textContent = err.message; }
    refresh();
  };
  $("#start").onclick = () => capture(`/capture/start?interface=${encodeURIComponent($("#iface").value)}`);
  $("#stop").onclick = () => capture("/capture/stop");
  $("#clear").onclick = async () => {
    if (!confirm("Delete all stored results?")) return;
    await api("/flows/clear", { method: "POST" }).catch(() => {});
    $("#packets").replaceChildren(el("p", { className: "empty", textContent: "History cleared." }));
    refresh();
  };

  $("#replay").onclick = async () => {
    $("#replay").disabled = true;
    $("#demostate").textContent = "Scoring recorded flows…";
    try {
      const r = await api("/demo/replay", { method: "POST" });
      fill($("#replayed"), r.results.map(x =>
        row(x.actual, x.label, el("span", { className: "mono", textContent: pct(x.confidence) }), tag(x.verdict),
          el("span", { className: x.actual === x.label ? "good" : "bad", textContent: x.actual === x.label ? "✓ correct" : "✗ wrong" }))), 5, "No samples.");
      $("#demostate").textContent = `${r.correct} of ${r.total} match the recorded label.`;
    } catch (err) {
      $("#demostate").textContent = err.message;
    }
    $("#replay").disabled = false;
  };

  $("#pcap").onchange = async e => {
    if (!e.target.files.length) return;
    const body = new FormData();
    body.append("file", e.target.files[0]);
    $("#pcapstate").textContent = " analysing…";
    try {
      const r = await api("/analyze-pcap", { method: "POST", body });
      $("#pcapstate").textContent = ` ${r.flows} flows, ${r.not_good.length} flagged. See History.`;
    } catch (err) {
      $("#pcapstate").textContent = ` ${err.message}`;
    }
    e.target.value = "";
  };

  show(location.hash.slice(1));
  setInterval(refresh, 1500);

  try {
    const ifaces = await api("/interfaces");
    // adapters with a real address first; the PC's main adapter is preselected
    ifaces.sort((a, b) => (b.default - a.default) || (!!b.ip - !!a.ip));
    $("#iface").append(...ifaces.map(i =>
      el("option", { value: i.name, selected: i.default, textContent: `${i.description || i.name}${i.ip ? ` (${i.ip})` : ""}` })));
    for (const [name, values] of Object.entries(await api("/presets"))) {
      const button = el("button", { className: "pill", type: "button", textContent: name });
      button.onclick = () => {
        inputs().forEach(i => i.value = Number(values[i.name].toFixed(4)));
        clearPills();
        button.classList.add("on");
      };
      $("#presets").append(button);
    }
  } catch (err) {
    $("#caperr").textContent = err.message;
  }
}

checkHealth();
setInterval(checkHealth, 4000);
if ($("#form")) initDashboard();
else { homeStatus(); setInterval(homeStatus, 3000); }
