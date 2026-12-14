// ThreatLens frontend — vanilla JS, talks to Netlify Functions under /api/*.

const $ = (id) => document.getElementById(id);
const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]);

const THREAT_TYPES = [
  "Credential / OTP Phishing", "Payment / UPI / Bank Fraud", "Account Takeover", "Malware / Trojan", "Ransomware",
  "Tech-Support Scam", "SIM Swap", "Identity Theft / KYC Fraud", "Sextortion / Blackmail", "Spyware / Stalkerware",
  "Data Breach", "Investment / Crypto / Job Scam", "Impersonation / CEO Fraud", "Rogue Wi-Fi / MitM",
  "Browser Hijack / Adware", "Prize / Delivery Scam",
];

// Anonymous per-browser id so history stays private to this visitor.
const CLIENT_ID = (() => {
  let id = localStorage.getItem("tl-client");
  if (!id) {
    id = crypto.randomUUID ? crypto.randomUUID() : `${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 12)}`;
    localStorage.setItem("tl-client", id);
  }
  return id;
})();

async function api(path, options = {}) {
  const res = await fetch(path, {
    ...options,
    headers: { "Content-Type": "application/json", "X-ThreatLens-Client": CLIENT_ID, ...(options.headers || {}) },
  });
  let data = null;
  try { data = await res.json(); } catch { /* empty body */ }
  if (!res.ok) throw new Error(data?.detail || `Request failed (${res.status})`);
  return data;
}

const sevClass = (lvl) => `sev-${String(lvl || "low").toLowerCase()}`;
const badge = (lvl) => `<span class="badge ${sevClass(lvl)}">${esc(lvl)}</span>`;
const confColor = (v) => (v >= 70 ? "#fb7185" : v >= 40 ? "#fbbf24" : v >= 15 ? "#22d3ee" : "#475569");
const gauge = (v, label, color) => `<div class="gauge" style="--v:${v};--c:${color}"><div><strong>${v}%</strong><span>${esc(label)}</span></div></div>`;
const loading = (msg) => `<div class="card loading"><div class="spinner"></div>${esc(msg)}</div>`;
const errorBox = (msg) => `<div class="card error">${esc(msg)}</div>`;

function toast(msg) {
  const t = $("toast");
  t.textContent = msg;
  t.classList.add("show");
  clearTimeout(toast._t);
  toast._t = setTimeout(() => t.classList.remove("show"), 2600);
}

// ---------- Tabs ----------
function showTab(name) {
  document.querySelectorAll(".tab-panel").forEach((p) => p.classList.add("hidden"));
  $(`tab-${name}`).classList.remove("hidden");
  document.querySelectorAll(".nav-btn").forEach((b) => b.classList.toggle("active", b.dataset.tab === name));
  if (name === "dashboard" || name === "history") loadHistory();
  window.scrollTo({ top: 0, behavior: "smooth" });
}
document.querySelectorAll(".nav-btn").forEach((b) => b.addEventListener("click", () => showTab(b.dataset.tab)));
document.querySelectorAll("[data-goto]").forEach((b) => b.addEventListener("click", () => showTab(b.dataset.goto)));

$("coverage").innerHTML = THREAT_TYPES.map((t) => `<span>${esc(t)}</span>`).join("");

// ---------- Health ----------
api("/api/health")
  .then(() => { $("health-dot").className = "dot dot-ok"; $("health-text").textContent = "API online"; })
  .catch(() => { $("health-dot").className = "dot dot-bad"; $("health-text").textContent = "API offline"; });

// ---------- Checklist with progress ----------
function checklist(steps, key) {
  const done = new Set(JSON.parse(localStorage.getItem(`tl-steps-${key}`) || "[]"));
  const items = steps.map((s, i) => `
    <label class="step ${done.has(i) ? "done" : ""}">
      <input type="checkbox" data-i="${i}" ${done.has(i) ? "checked" : ""} />
      <div><b>${i + 1}. ${esc(s.title)}</b><span>${esc(s.detail)}</span></div>
    </label>`).join("");
  return `<div class="progress"><div style="width:${steps.length ? (done.size / steps.length) * 100 : 0}%"></div></div>
    <div class="steps" data-key="${esc(key)}" data-total="${steps.length}">${items}</div>`;
}
document.addEventListener("change", (e) => {
  const box = e.target.closest(".steps input[type=checkbox]");
  if (!box) return;
  const wrap = box.closest(".steps");
  const key = wrap.dataset.key;
  const done = [...wrap.querySelectorAll("input:checked")].map((x) => Number(x.dataset.i));
  localStorage.setItem(`tl-steps-${key}`, JSON.stringify(done));
  box.closest(".step").classList.toggle("done", box.checked);
  wrap.previousElementSibling.firstElementChild.style.width = `${(done.length / Number(wrap.dataset.total)) * 100}%`;
  if (done.length === Number(wrap.dataset.total)) toast("All steps complete — nicely done.");
});

// ---------- Diagnosis ----------
let lastDescription = "";
let answers = [];

const input = $("diagnose-input");
input.addEventListener("input", () => ($("diagnose-count").textContent = `${input.value.length} / 3000`));
document.querySelectorAll("[data-example]").forEach((b) =>
  b.addEventListener("click", () => { input.value = b.dataset.example; input.dispatchEvent(new Event("input")); input.focus(); }));

$("diagnose-form").addEventListener("submit", (e) => {
  e.preventDefault();
  const desc = input.value.trim();
  if (desc.length < 5) return toast("Please describe the problem in a few more words.");
  if (desc !== lastDescription) answers = [];
  lastDescription = desc;
  runDiagnosis();
});

async function runDiagnosis() {
  const box = $("diagnose-result");
  const btn = $("diagnose-btn");
  box.classList.remove("hidden");
  box.innerHTML = loading(answers.length ? "Refining with your answers…" : "Analyzing every possible threat type…");
  btn.disabled = true;
  try {
    const data = await api("/api/diagnose", { method: "POST", body: JSON.stringify({ description: lastDescription, answers }) });
    renderDiagnosis(data);
    loadHistory();
  } catch (err) {
    box.innerHTML = errorBox(err.message);
  } finally {
    btn.disabled = false;
  }
}

function possibilityItem(p, i, open) {
  const ai = p.aiConfidence !== null && p.aiConfidence !== undefined;
  return `
  <div class="poss-item ${i === 0 && p.confidence >= 15 ? "top" : ""} ${open ? "open" : ""}">
    <button type="button" class="poss-head" aria-expanded="${open}">
      <span class="rank">#${i + 1}</span>
      <span class="poss-name"><b>${esc(p.name)}</b><small>${esc(p.family)}</small></span>
      <span class="bar"><span class="bar-track"><span class="bar-fill" style="width:${p.confidence}%;background:${confColor(p.confidence)}"></span></span><span class="bar-num" style="color:${confColor(p.confidence)}">${p.confidence}%</span></span>
      ${badge(p.severity)}
      <span class="chev">›</span>
    </button>
    <div class="poss-body">
      <p class="why">${esc(p.reasoning)}</p>
      <div class="split-conf"><span>Rule engine: ${p.ruleConfidence}%</span>${ai ? `<span>AI model: ${p.aiConfidence}%</span>` : ""}<span>Final: ${p.confidence}%</span></div>
      ${p.evidence.length ? `<div class="evidence">${p.evidence.map((x) => `<span>${esc(x)}</span>`).join("")}</div>` : ""}
      <p class="muted small">${esc(p.summary)}</p>
      <div>
        <div class="section-label c-emerald">How to solve it, if this is the cause</div>
        <ol class="mini-steps">${p.solve.map((s) => `<li><b>${esc(s.title)}:</b> ${esc(s.detail)}</li>`).join("")}</ol>
      </div>
      <div>
        <div class="section-label c-violet">Prevent it next time</div>
        <ul class="list">${p.prevention.map((x) => `<li>${esc(x)}</li>`).join("")}</ul>
      </div>
    </div>
  </div>`;
}

function renderDiagnosis(data) {
  const box = $("diagnose-result");
  const likely = data.possibilities.filter((p) => p.confidence >= 10);
  const unlikely = data.possibilities.filter((p) => p.confidence < 10);
  const expoCls = data.exposure.stage === "Compromised" ? "tag-expo-hi" : data.exposure.stage === "Possible compromise" ? "tag-expo-mid" : "tag";
  const certColor = data.certainty >= 75 ? "#34d399" : data.certainty >= 50 ? "#22d3ee" : "#fbbf24";
  const stepsKey = `d-${data.id}`;

  box.innerHTML = `
    <div class="card verdict">
      <div>
        <span class="eyebrow">Most likely threat</span>
        <h3>${esc(data.category)}</h3>
        <div class="meta">
          ${badge(data.severity)}
          <span class="badge ${expoCls}">${esc(data.exposure.stage)}</span>
          <span class="badge ${data.engine === "Rules" ? "tag" : "tag-ai"}">${esc(data.engine)}</span>
          ${data.redactions ? `<span class="badge tag">${data.redactions} sensitive item${data.redactions > 1 ? "s" : ""} redacted</span>` : ""}
        </div>
        <p class="explain">${esc(data.explanation)}</p>
      </div>
      ${gauge(data.certainty, "accuracy", certColor)}
    </div>

    <div class="cols">
      <div class="card">
        <div class="section-label c-cyan"><span>All possibilities, ranked by confidence</span><span class="muted">${data.possibilities.length} checked</span></div>
        <div class="poss">
          ${likely.map((p, i) => possibilityItem(p, i, i === 0)).join("") || `<p class="muted small">No threat type reached 10% confidence.</p>`}
          ${unlikely.length ? `
            <button type="button" class="toggle-more" data-more>Show ${unlikely.length} unlikely possibilities (below 10%)</button>
            <div class="poss hidden" data-more-list>${unlikely.map((p, i) => possibilityItem(p, likely.length + i, false)).join("")}</div>` : ""}
        </div>
      </div>

      <div style="display:grid;gap:16px">
        <div class="card box-rose">
          <div class="section-label c-rose">Do this right now</div>
          <ul class="list">${data.safetyMeasures.map((x) => `<li>${esc(x)}</li>`).join("")}</ul>
        </div>
        <div class="card box-emerald">
          <div class="section-label c-emerald"><span>Solve it, step by step</span><span class="muted">${data.recoveryChecklist.length} steps</span></div>
          ${checklist(data.recoveryChecklist, stepsKey)}
        </div>
        ${data.followUpQuestions.length ? `
        <div class="card">
          <div class="section-label c-amber">Answer these to improve accuracy</div>
          <div class="fu">
            ${data.followUpQuestions.map((q) => `
              <div class="fu-q" data-q="${esc(q.id)}" data-text="${esc(q.question)}">
                <p>${esc(q.question)}</p>
                <div class="seg"><button type="button" data-a="yes">Yes</button><button type="button" data-a="no">No</button><button type="button" data-a="unsure">Not sure</button></div>
              </div>`).join("")}
            <button type="button" class="btn btn-primary sm" id="refine-btn" disabled>Re-analyze with answers</button>
          </div>
        </div>` : ""}
        <div class="card">
          <div class="section-label c-violet">How accurate is this result?</div>
          <ul class="list">${data.certaintyFactors.map((x) => `<li>${esc(x)}</li>`).join("")}</ul>
          ${data.exposure.evidence.length ? `<p class="muted small" style="margin-top:10px">Signs of exposure: ${esc(data.exposure.evidence.join(" · "))}</p>` : ""}
        </div>
      </div>
    </div>`;

  box.querySelectorAll(".poss-head").forEach((h) =>
    h.addEventListener("click", () => {
      const item = h.parentElement;
      item.classList.toggle("open");
      h.setAttribute("aria-expanded", item.classList.contains("open"));
    }));
  const more = box.querySelector("[data-more]");
  if (more) more.addEventListener("click", () => { box.querySelector("[data-more-list]").classList.remove("hidden"); more.remove(); });

  const pending = new Map();
  box.querySelectorAll(".fu-q").forEach((row) =>
    row.querySelectorAll("button").forEach((b) =>
      b.addEventListener("click", () => {
        row.querySelectorAll("button").forEach((x) => x.classList.toggle("on", x === b));
        pending.set(row.dataset.q, { id: row.dataset.q, question: row.dataset.text, answer: b.dataset.a });
        $("refine-btn").disabled = false;
      })));
  const refine = $("refine-btn");
  if (refine) refine.addEventListener("click", () => {
    const merged = new Map(answers.map((a) => [a.id, a]));
    pending.forEach((v, k) => merged.set(k, v));
    answers = [...merged.values()];
    runDiagnosis();
  });
}

// ---------- URL Scanner ----------
document.querySelectorAll("[data-url]").forEach((b) => b.addEventListener("click", () => { $("scanner-input").value = b.dataset.url; $("scanner-form").requestSubmit(); }));

$("scanner-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const url = $("scanner-input").value.trim();
  if (url.length < 4) return toast("Enter a URL to scan.");
  const box = $("scanner-result");
  box.classList.remove("hidden");
  box.innerHTML = loading("Inspecting URL structure and DNS…");
  $("scanner-btn").disabled = true;
  try {
    renderUrl(await api("/api/scan-url", { method: "POST", body: JSON.stringify({ url }) }));
    loadHistory();
  } catch (err) {
    box.innerHTML = errorBox(err.message);
  } finally {
    $("scanner-btn").disabled = false;
  }
});

function renderUrl(d) {
  const scoreColor = d.score >= 70 ? "#f43f5e" : d.score >= 45 ? "#fb7185" : d.score >= 20 ? "#fbbf24" : "#34d399";
  $("scanner-result").innerHTML = `
    <div class="card">
      <div class="url-head">
        <span class="url-text">${esc(d.url)}</span>
        <div class="meta" style="display:flex;gap:6px;flex-wrap:wrap">${badge(d.riskLevel)}<span class="badge tag">${esc(d.category)}</span><span class="badge tag">Accuracy ${d.certainty}%</span></div>
      </div>
      <div class="verdict" style="margin-top:16px">
        <div>
          <span class="eyebrow">Risk verdict</span>
          <p class="explain" style="margin-top:6px">${esc(d.explanation)}</p>
          ${d.trustSignals.length ? `<div class="trust" style="margin-top:12px">${d.trustSignals.map((t) => `<span>✓ ${esc(t)}</span>`).join("")}</div>` : ""}
        </div>
        ${gauge(d.score, "risk score", scoreColor)}
      </div>
    </div>

    <div class="cols">
      <div class="card">
        <div class="section-label c-cyan"><span>Every attack this link could carry</span><span class="muted">${d.attacks.length} checked</span></div>
        <div class="poss">
          ${d.attacks.map((a, i) => `
            <div class="poss-item ${i === 0 && a.likelihood >= 30 ? "top open" : ""}">
              <button type="button" class="poss-head">
                <span class="rank">#${i + 1}</span>
                <span class="poss-name"><b>${esc(a.name)}</b><small>${a.evidence.length} signal${a.evidence.length === 1 ? "" : "s"}</small></span>
                <span class="bar"><span class="bar-track"><span class="bar-fill" style="width:${a.likelihood}%;background:${confColor(a.likelihood)}"></span></span><span class="bar-num" style="color:${confColor(a.likelihood)}">${a.likelihood}%</span></span>
                <span></span><span class="chev">›</span>
              </button>
              <div class="poss-body">
                <p class="why">${esc(a.description)}</p>
                ${a.evidence.length ? `<div class="evidence">${a.evidence.map((x) => `<span>${esc(x)}</span>`).join("")}</div>` : `<p class="muted small">No signals for this attack type.</p>`}
                <div><div class="section-label c-emerald">How to stay safe / solve it</div><ol class="mini-steps">${a.solve.map((s) => `<li>${esc(s)}</li>`).join("")}</ol></div>
              </div>
            </div>`).join("")}
        </div>
      </div>
      <div style="display:grid;gap:16px">
        <div class="card">
          <div class="section-label c-rose">Risk points breakdown</div>
          ${d.riskPoints.length ? `<div class="points">${d.riskPoints.map((r) => `<div class="point"><div>${esc(r.check)}<em>${esc(r.breachAbility)}</em></div><b>+${r.points}</b></div>`).join("")}</div>`
            : `<ul class="list">${d.indicators.map((x) => `<li>${esc(x)}</li>`).join("")}</ul>`}
        </div>
        <div class="card box-emerald">
          <div class="section-label c-emerald">What to do</div>
          <ul class="list">${d.recommendedActions.map((x) => `<li>${esc(x)}</li>`).join("")}</ul>
        </div>
      </div>
    </div>`;
  $("scanner-result").querySelectorAll(".poss-head").forEach((h) => h.addEventListener("click", () => h.parentElement.classList.toggle("open")));
}

// ---------- Recovery ----------
document.querySelectorAll("[data-incident]").forEach((b) => b.addEventListener("click", () => { $("recovery-input").value = b.dataset.incident; $("recovery-form").requestSubmit(); }));

$("recovery-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const incident = $("recovery-input").value.trim();
  if (incident.length < 3) return toast("Describe the incident first.");
  const box = $("recovery-result");
  box.classList.remove("hidden");
  box.innerHTML = loading("Building your recovery plan…");
  $("recovery-btn").disabled = true;
  try {
    renderRecovery(await api("/api/recovery", { method: "POST", body: JSON.stringify({ incident }) }));
    loadHistory();
  } catch (err) {
    box.innerHTML = errorBox(err.message);
  } finally {
    $("recovery-btn").disabled = false;
  }
});

function renderRecovery(d) {
  $("recovery-result").innerHTML = `
    <div class="card verdict">
      <div>
        <span class="eyebrow">Recovery plan</span>
        <h3>${esc(d.incidentType)}</h3>
        <div class="meta">${badge(d.severity)}<span class="badge ${d.exposure?.stage === "Compromised" ? "tag-expo-hi" : "tag"}">${esc(d.exposure?.stage || "")}</span><span class="badge ${d.engine === "Rules" ? "tag" : "tag-ai"}">${esc(d.engine)}</span></div>
      </div>
    </div>
    <div class="cols">
      <div class="card box-emerald">
        <div class="section-label c-emerald"><span>Your recovery checklist</span><span class="muted">${d.steps.length} steps</span></div>
        ${checklist(d.steps, `r-${d.id}`)}
      </div>
      <div style="display:grid;gap:16px">
        <div class="card box-rose">
          <div class="section-label c-rose">Emergency recommendations</div>
          <ul class="list">${d.emergencyRecommendations.map((x) => `<li>${esc(x)}</li>`).join("")}</ul>
        </div>
        ${d.alsoConsider?.length ? `<div class="card box-amber">
          <div class="section-label c-amber">Also consider</div>
          <div class="poss">${d.alsoConsider.map((a) => `<div class="bar"><span style="min-width:180px;font-size:13.5px">${esc(a.name)}</span><span class="bar-track"><span class="bar-fill" style="width:${a.confidence}%;background:${confColor(a.confidence)}"></span></span><span class="bar-num">${a.confidence}%</span></div>`).join("")}</div>
          <p class="muted small" style="margin-top:10px">Run a full Threat Diagnosis to get steps for these too.</p>
        </div>` : ""}
        ${d.prevention?.length ? `<div class="card"><div class="section-label c-violet">Prevent it next time</div><ul class="list">${d.prevention.map((x) => `<li>${esc(x)}</li>`).join("")}</ul></div>` : ""}
      </div>
    </div>`;
}

// ---------- History & dashboard ----------
let historyCache = [];

async function loadHistory() {
  try {
    historyCache = await api("/api/history");
  } catch {
    historyCache = [];
  }
  const items = historyCache;
  $("stat-total").textContent = items.length;
  $("stat-threats").textContent = items.filter((i) => ["high", "medium", "critical"].includes(String(i.severity).toLowerCase())).length;
  $("stat-safe").textContent = items.filter((i) => i.type === "url" && String(i.severity).toLowerCase() === "low").length;
  const diag = items.filter((i) => i.type === "diagnosis" && i.confidence);
  $("stat-conf").textContent = diag.length ? `${Math.round(diag.reduce((s, i) => s + i.confidence, 0) / diag.length)}%` : "—";

  $("recent-list").innerHTML = items.length
    ? items.slice(0, 5).map((i) => `
      <div class="recent-item" data-open="${esc(i.id)}">
        <div style="min-width:0"><span class="t">${esc(i.type)}</span><p>${esc(i.target)}</p></div>
        ${badge(i.severity)}
      </div>`).join("")
    : `<p class="muted">No scans recorded yet. Start with a <a href="#" data-goto-link="diagnose" style="color:var(--cyan)">diagnosis</a>.</p>`;

  $("history-body").innerHTML = items.length
    ? items.map((i) => `
      <tr data-open="${esc(i.id)}">
        <td class="muted small" style="white-space:nowrap">${esc(new Date(i.timestamp).toLocaleString())}</td>
        <td class="type">${esc(i.type)}</td>
        <td class="trunc">${esc(i.target)}</td>
        <td style="white-space:nowrap">${esc(i.category)}</td>
        <td class="mono small">${i.type === "url" ? `${i.confidence}/100 risk` : i.confidence ? `${i.confidence}%` : "—"}</td>
        <td>${badge(i.severity)}</td>
      </tr>`).join("")
    : `<tr><td colspan="6" class="empty">No records found.</td></tr>`;
}

document.addEventListener("click", (e) => {
  const link = e.target.closest("[data-goto-link]");
  if (link) { e.preventDefault(); showTab(link.dataset.gotoLink); return; }
  const row = e.target.closest("[data-open]");
  if (!row) return;
  const rec = historyCache.find((r) => r.id === row.dataset.open);
  if (!rec) return;
  const payload = { ...rec.payload, id: rec.id };
  if (rec.type === "diagnosis") {
    showTab("diagnose");
    input.value = payload.description || rec.target;
    lastDescription = input.value;
    answers = payload.answers || [];
    $("diagnose-result").classList.remove("hidden");
    renderDiagnosis(payload);
  } else if (rec.type === "url") {
    showTab("scanner");
    $("scanner-input").value = payload.url;
    $("scanner-result").classList.remove("hidden");
    renderUrl(payload);
  } else {
    showTab("recovery");
    $("recovery-input").value = payload.incident || rec.target;
    $("recovery-result").classList.remove("hidden");
    renderRecovery(payload);
  }
});

$("refresh-history").addEventListener("click", () => loadHistory().then(() => toast("History refreshed")));
$("clear-history").addEventListener("click", async () => {
  if (!confirm("Delete all of your saved analyses?")) return;
  try {
    await api("/api/history", { method: "DELETE" });
    toast("History cleared");
  } catch (err) {
    toast(err.message);
  }
  loadHistory();
});

loadHistory();
