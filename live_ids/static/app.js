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

async function checkHealth() {
  let state = "offline", text = "API offline";
  try {
    const h = await api("/health");
    state = h.model;
    text = { ready: "Model ready", loading: "Model loading…", failed: "Model failed to load" }[state];
    document.querySelectorAll(".api").forEach(n => n.title = h.error || h.mode);
  } catch { /* server not reachable */ }
  document.querySelectorAll(".api").forEach(n => n.textContent = text);
  document.querySelectorAll(".dot").forEach(n => n.className = `dot ${state}`);
}
checkHealth();
setInterval(checkHealth, 5000);

const GROUPS = {
  "TIMING": ["Fwd IAT Std", "Bwd IAT Min", "Flow IAT Min", "Flow IAT Max", "Flow IAT Std", "Flow IAT Mean", "Fwd IAT Max", "Fwd IAT Total", "Bwd IAT Std"],
  "PACKET SIZES": ["Bwd Packet Length Std", "Bwd Packet Length Mean", "Bwd Packet Length Max", "Avg Bwd Segment Size", "Packet Length Std", "Max Packet Length", "Packet Length Variance", "Average Packet Size", "Packet Length Mean", "Min Packet Length", "Subflow Fwd Bytes"],
  "FLAGS & STATE": ["Flow Duration", "FIN Flag Count", "PSH Flag Count", "ACK Flag Count", "Active Mean", "Active Min", "Active Std", "Idle Mean", "Idle Min", "Idle Max"],
};
const INFO = {
  "BENIGN": "Normal user activity.", "DDoS": "Coordinated flood from many sources.", "PortScan": "Probing for open ports and services.",
  "Bot": "Host talking to a botnet controller.", "FTP-Patator": "Password guessing against FTP.", "SSH-Patator": "Password guessing against SSH.",
  "DoS Hulk": "High-volume HTTP flood.", "DoS GoldenEye": "HTTP keep-alive exhaustion.", "DoS slowloris": "Slow partial requests holding connections.",
  "DoS Slowhttptest": "Slow headers or bodies holding connections.", "Infiltration": "Intruder moving inside the network.", "Heartbleed": "OpenSSL memory disclosure exploit.",
  "Web Attack - Brute Force": "Repeated web login attempts.", "Web Attack - XSS": "Script injection against web users.", "Web Attack - Sql Injection": "Database query injection.",
};
const pct = v => `${(v * 100).toFixed(2)}%`;
const when = t => new Date(t * 1000).toLocaleTimeString();
const tag = v => el("span", { className: `tag ${v}`, textContent: v });
const row = (...cells) => el("tr", {}, ...cells.map(c => el("td", {}, c)));
const fill = (body, rows, cols, text) =>
  body.replaceChildren(...(rows.length ? rows : [el("tr", {}, el("td", { colSpan: cols, textContent: text }))]));

function show(view) {
  if (!["analyzer", "monitor", "demo", "activity"].includes(view)) view = "analyzer";
  for (const id of ["analyzer", "monitor", "demo", "activity"]) $(`#${id}`).hidden = id !== view;
  document.querySelectorAll("[data-view]").forEach(b => b.classList.toggle("on", b.dataset.view === view));
  $("#crumb").textContent = view;
  $("#filter").hidden = $("#run-top").hidden = view !== "analyzer";
  history.replaceState(null, "", `#${view}`);
  refresh();
}

function renderResult(r) {
  const probs = Object.entries(r.probabilities).sort((a, b) => b[1] - a[1]).filter(([, p]) => p >= 0.0001);
  $("#result").replaceChildren(
    el("small", { className: "mono", textContent: `VERDICT — ${r.verdict}` }),
    el("div", { className: "verdict-name", textContent: r.prediction }),
    el("p", { className: "num", textContent: `${pct(r.confidence)} confidence` }),
    el("div", { className: "bar" }, el("i", { className: r.verdict, style: `width:${pct(r.confidence)}` })),
    el("p", { textContent: INFO[r.prediction] || "" }),
    el("table", { className: "table" }, el("tbody", {}, ...probs.map(([name, p]) =>
      row(el("div", {}, el("b", { textContent: name }), el("br"), el("small", { textContent: INFO[name] || "" })), pct(p))))));
}

async function refresh() {
  try {
    const flows = await api("/flows?limit=200");
    $("#count").textContent = flows.length;
    fill($("#history"), flows.map(f => row(when(f.time), f.source, f.label, pct(f.confidence), tag(f.verdict))), 5, "Nothing analysed yet.");
    fill($("#live"), flows.filter(f => f.source === "live").map(f =>
      row(when(f.time), `${f.src}:${f.sport}`, `${f.dst}:${f.dport}`, f.proto === 6 ? "TCP" : "UDP", f.label, pct(f.confidence), tag(f.verdict))), 7, "No live flows yet. A flow appears once it ends.");
    const s = await api("/status");
    $("#capstate").textContent = s.capturing ? `capturing · ${s.packets_seen} packets · ${s.open_flows} open flows` : "stopped";
    $("#start").disabled = s.capturing;
    $("#stop").disabled = !s.capturing;
    if (s.error) $("#caperr").textContent = s.error;
  } catch { /* health indicator already shows the problem */ }
}

async function initConsole() {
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
  addEventListener("keydown", e => {
    if ((e.ctrlKey || e.metaKey) && e.key === "k") { e.preventDefault(); show("analyzer"); $("#filter").focus(); }
  });
  document.querySelectorAll("[data-view]").forEach(b => b.onclick = () => show(b.dataset.view));

  $("#form").onsubmit = async e => {
    e.preventDefault();
    const features = Object.fromEntries([...inputs()].map(i => [i.name, Number(i.value)]));
    try {
      renderResult(await api("/predict", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(features) }));
      refresh();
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
  $("#replay").onclick = async () => {
    $("#replay").disabled = true;
    $("#demostate").textContent = "running…";
    try {
      const r = await api("/demo/replay", { method: "POST" });
      fill($("#replayed"), r.results.map(x =>
        row(x.actual, x.label, pct(x.confidence), tag(x.verdict), x.actual === x.label ? "✓" : "✗ wrong")), 5, "No samples.");
      $("#demostate").textContent = `${r.correct} of ${r.total} match the recorded label`;
    } catch (err) {
      $("#demostate").textContent = err.message;
    }
    $("#replay").disabled = false;
    refresh();
  };
  $("#pcap").onchange = async e => {
    if (!e.target.files.length) return;
    const body = new FormData();
    body.append("file", e.target.files[0]);
    $("#pcapstate").textContent = "analysing…";
    try {
      const r = await api("/analyze-pcap", { method: "POST", body });
      $("#pcapstate").textContent = `${r.flows} flows, ${r.not_good.length} flagged. See Activity.`;
    } catch (err) {
      $("#pcapstate").textContent = err.message;
    }
    e.target.value = "";
    refresh();
  };

  show(location.hash.slice(1));
  setInterval(refresh, 3000);

  try {
    for (const [name, values] of Object.entries(await api("/presets"))) {
      const button = el("button", { className: "pill", type: "button", textContent: name });
      button.onclick = () => {
        inputs().forEach(i => i.value = Number(values[i.name].toFixed(4)));
        clearPills();
        button.classList.add("on");
      };
      $("#presets").append(button, " ");
    }
    $("#iface").append(...(await api("/interfaces")).map(i =>
      el("option", { value: i.name, selected: i.default, textContent: `${i.description || i.name} (${i.ip || "no IP"})` })));
  } catch (err) {
    $("#caperr").textContent = err.message;
  }
}
if ($("#form")) initConsole();
