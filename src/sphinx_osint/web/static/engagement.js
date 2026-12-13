"use strict";

const EID = document.getElementById("app").dataset.eid;
const BASE = `/api/e/${encodeURIComponent(EID)}`;
const PAGE = 300;
const SEVERITIES = ["critical", "high", "medium", "low", "info"];

const state = { table: null, data: null, selected: new Set(), shown: PAGE };

// ------------------------------------------------------------------ tabs
document.getElementById("tabs").addEventListener("click", (ev) => {
  const b = ev.target.closest("button[data-tab]");
  if (!b) return;
  document.querySelectorAll("#tabs button").forEach((x) => x.classList.toggle("active", x === b));
  show(b.dataset.tab);
  history.replaceState(null, "", `#${b.dataset.tab}`);
});

function show(tab) {
  document.querySelectorAll(".view").forEach((v) => (v.hidden = true));
  if (tab === "overview") { document.getElementById("view-overview").hidden = false; loadOverview(); }
  else if (tab === "findings") { document.getElementById("view-findings").hidden = false; loadFindings(); }
  else if (tab === "export") { document.getElementById("view-export").hidden = false; }
  else if (tab.startsWith("t:")) { document.getElementById("view-table").hidden = false; loadTable(tab.slice(2)); }
}

// -------------------------------------------------------------- overview
async function loadOverview() {
  const s = await api(`${BASE}/summary`);
  document.getElementById("sev-cards").replaceChildren(...SEVERITIES.map((sev) =>
    el("div", { class: `card sev-card-${sev}` }, el("div", { class: "card-num", text: s.severity[sev] || 0 }),
      el("div", { class: "card-label", text: sev }))));
  const tbody = document.querySelector("#stats-table tbody");
  tbody.replaceChildren(...Object.keys(s.raw).map((k) => {
    const changed = s.raw[k] !== s.reviewed[k];
    return el("tr", {}, el("td", { text: k.trim(), class: k.startsWith("  ") ? "indent" : "" }),
      el("td", { class: "num muted", text: changed ? s.raw[k] : "" }),
      el("td", { class: "num" + (changed ? " changed" : ""), text: s.reviewed[k] }));
  }));
  const meta = document.getElementById("eng-meta");
  const kv = [["Engagement", s.engagement.name], ["Reference", s.engagement.reference],
    ["Authorisation", s.engagement.authorisation], ["Scope", (s.scope.domains || []).join(", ")],
    ["Collected", (s.generated || "").replace("T", " ")], ["Email pattern", Object.values(s.email_pattern || {}).join("; ")],
    ["Excluded items", Object.entries(s.excluded).filter(([, n]) => n).map(([k, n]) => `${k}: ${n}`).join(", ") || "none"],
    ["Review saved", s.review_updated ? s.review_updated.replace("T", " ") : "never"]];
  meta.replaceChildren(...kv.filter(([, v]) => v).flatMap(([k, v]) => [el("dt", { text: k }), el("dd", { text: v })]));
  document.querySelector("#runs-table tbody").replaceChildren(...s.runs.map((r) =>
    el("tr", {}, el("td", { text: r.name }),
      el("td", {}, el("span", { class: `status ${r.status === "ok" ? "ok" : r.status === "error" ? "err" : "skip"}`, text: r.status })),
      el("td", { class: "num", text: r.count }), el("td", { class: "muted small", text: r.detail }))));
}

// -------------------------------------------------------------- findings
let findingsCache = [];

async function loadFindings() {
  const data = await api(`${BASE}/findings`);
  findingsCache = data.findings;
  renderFindings();
}

function renderFindings() {
  const q = document.getElementById("find-filter").value.toLowerCase();
  const showEx = document.getElementById("find-show-excluded").checked;
  const list = document.getElementById("findings-list");
  const items = findingsCache.filter((f) => (showEx || !f.excluded) &&
    (!q || `${f.title} ${f.category} ${f.description} ${f.affected.join(" ")}`.toLowerCase().includes(q)));
  list.replaceChildren(...items.map(findingCard));
  if (!items.length) list.append(el("p", { class: "empty", text: "No findings match." }));
}

function findingCard(f) {
  const sevSel = el("select", { class: "sev-select" }, ...SEVERITIES.map((s) => el("option", { value: s, text: s, selected: s === f.severity })));
  const title = el("input", { class: "f-title", value: f.title });
  const area = (label, key) => {
    const t = el("textarea", { rows: key === "notes" ? 2 : 4 });
    t.value = f[key] || "";
    return [el("label", { class: "f-label", text: label }), t];
  };
  const [dL, desc] = area("Description", "description");
  const [iL, impact] = area("Impact", "impact");
  const [rL, rec] = area("Recommendation", "recommendation");
  const [nL, notes] = area("Analyst notes (added to evidence)", "notes");

  const save = async () => {
    try {
      await api(`${BASE}/finding`, { original_title: f.original_title, fields: {
        severity: sevSel.value === f.generated_severity ? "" : sevSel.value,
        title: title.value === f.original_title ? "" : title.value,
        description: desc.value, impact: impact.value, recommendation: rec.value, notes: notes.value } });
      toast("Finding saved");
      loadFindings();
    } catch (e) { toast(e.message, true); }
  };
  const toggleEx = async () => {
    await api(`${BASE}/finding`, { original_title: f.original_title, fields: { exclude: !f.excluded } });
    toast(f.excluded ? "Finding restored" : "Finding excluded");
    loadFindings();
  };
  const reset = async () => {
    if (!confirm("Discard your edits to this finding?")) return;
    await api(`${BASE}/finding`, { original_title: f.original_title, reset: true });
    loadFindings();
  };

  const body = el("div", { class: "f-body", hidden: true },
    el("div", { class: "f-row" }, el("label", { class: "f-label", text: "Title" }), title),
    dL, desc, iL, impact, rL, rec, nL, notes,
    f.affected.length ? el("details", { open: f.affected.length <= 15 },
      el("summary", { text: `Affected (${f.affected.length})` }),
      el("ul", { class: "affected" }, ...f.affected.map((a) => el("li", {}, ...cell(a).childNodes)))) : null,
    f.evidence.length ? el("details", {}, el("summary", { text: "Evidence" }),
      el("ul", { class: "affected" }, ...f.evidence.map((a) => el("li", {}, ...cell(a).childNodes)))) : null,
    el("div", { class: "row" },
      el("button", { class: "btn primary", text: "Save", onclick: save }),
      f.edited ? el("button", { class: "btn", text: "Reset edits", onclick: reset }) : null));

  const head = el("div", { class: "f-head", onclick: (ev) => { if (ev.target.closest("button,select")) return; body.hidden = !body.hidden; } },
    sevBadge(f.severity),
    el("span", { class: "f-name", text: f.title }),
    f.edited ? el("span", { class: "tag", text: "edited" }) : null,
    f.severity !== f.generated_severity ? el("span", { class: "tag", text: `was ${f.generated_severity}` }) : null,
    el("span", { class: "muted small", text: `${f.category} · ${f.affected.length} affected` }),
    el("span", { class: "f-actions" }, sevSel,
      el("button", { class: f.excluded ? "btn" : "btn danger", text: f.excluded ? "Restore" : "Exclude", onclick: toggleEx })));
  sevSel.addEventListener("change", save);
  return el("div", { class: "finding" + (f.excluded ? " excluded" : "") }, head, body);
}

document.getElementById("find-filter").addEventListener("input", renderFindings);
document.getElementById("find-show-excluded").addEventListener("change", renderFindings);

// ---------------------------------------------------------------- tables
async function loadTable(name) {
  state.table = name; state.selected.clear(); state.shown = PAGE;
  document.getElementById("tbl-filter").value = "";
  state.data = await api(`${BASE}/table/${name}`);
  renderTable();
}

function filteredRows() {
  const q = document.getElementById("tbl-filter").value.toLowerCase();
  const mode = document.getElementById("tbl-mode").value;
  return state.data.rows.filter((r) =>
    (mode === "all" || (mode === "excluded") === r.excluded) &&
    (!q || r.cells.join(" ").toLowerCase().includes(q) || r.reason.toLowerCase().includes(q)));
}

function renderTable() {
  const rows = filteredRows();
  const allBox = el("input", { type: "checkbox", title: "Select all filtered rows" });
  allBox.checked = rows.length > 0 && rows.every((r) => state.selected.has(r.key));
  allBox.addEventListener("change", () => {
    rows.forEach((r) => (allBox.checked ? state.selected.add(r.key) : state.selected.delete(r.key)));
    renderTable();
  });
  document.querySelector("#data-table thead").replaceChildren(
    el("tr", {}, el("th", { class: "sel" }, allBox), ...state.data.columns.map((c) => el("th", { text: c })), el("th", { text: "Review" })));
  const tbody = document.querySelector("#data-table tbody");
  tbody.replaceChildren(...rows.slice(0, state.shown).map((r) => {
    const box = el("input", { type: "checkbox" });
    box.checked = state.selected.has(r.key);
    box.addEventListener("change", () => { box.checked ? state.selected.add(r.key) : state.selected.delete(r.key); updateButtons(); });
    const tr = el("tr", { class: r.excluded ? "excluded" : "" }, el("td", { class: "sel" }, box), ...r.cells.map(cell),
      el("td", { class: "review" }, r.excluded
        ? el("button", { class: "link", title: r.reason || "", text: r.reason ? `excluded: ${r.reason}` : "excluded", onclick: () => setExcluded([r.key], false) })
        : el("button", { class: "link danger", text: "exclude", onclick: () => askExclude([r.key]) })));
    return tr;
  }));
  document.getElementById("tbl-more").hidden = rows.length <= state.shown;
  const ex = state.data.rows.filter((r) => r.excluded).length;
  document.getElementById("tbl-count").textContent = `${rows.length} shown of ${state.data.rows.length} · ${ex} excluded`;
  updateButtons();
}

function updateButtons() {
  document.getElementById("tbl-exclude").disabled = state.selected.size === 0;
  document.getElementById("tbl-restore").disabled = state.selected.size === 0;
  document.getElementById("tbl-exclude").textContent = `Exclude selected${state.selected.size ? ` (${state.selected.size})` : ""}`;
}

function askExclude(keys) {
  const reason = prompt(`Reason for excluding ${keys.length} item(s) (e.g. "false positive - third party", "out of scope"):`, "false positive");
  if (reason === null) return;
  setExcluded(keys, true, reason);
}

async function setExcluded(keys, excluded, reason = "") {
  try {
    await api(`${BASE}/exclude`, { table: state.table, keys, excluded, reason });
    const ks = new Set(keys);
    state.data.rows.forEach((r) => { if (ks.has(r.key)) { r.excluded = excluded; r.reason = excluded ? reason : ""; } });
    state.selected.clear();
    renderTable();
    toast(`${keys.length} item(s) ${excluded ? "excluded" : "restored"}`);
  } catch (e) { toast(e.message, true); }
}

document.getElementById("tbl-filter").addEventListener("input", () => { state.shown = PAGE; renderTable(); });
document.getElementById("tbl-mode").addEventListener("change", () => { state.shown = PAGE; renderTable(); });
document.getElementById("tbl-more").addEventListener("click", () => { state.shown += PAGE; renderTable(); });
document.getElementById("tbl-exclude").addEventListener("click", () => askExclude([...state.selected]));
document.getElementById("tbl-restore").addEventListener("click", () => setExcluded([...state.selected], false));

// ---------------------------------------------------------------- export
const form = document.getElementById("export-form");
const boxes = () => [...form.querySelectorAll('input[name="fmt"]')];
document.getElementById("fmt-all").addEventListener("click", () => boxes().forEach((b) => (b.checked = true)));
document.getElementById("fmt-canopy").addEventListener("click", () =>
  boxes().forEach((b) => (b.checked = ["canopy_csv", "canopy_json", "finding_md"].includes(b.value))));
form.addEventListener("submit", async (ev) => {
  ev.preventDefault();
  const formats = boxes().filter((b) => b.checked).map((b) => b.value);
  const out = document.getElementById("export-result");
  out.textContent = "Generating...";
  try {
    const r = await api(`${BASE}/export`, { formats });
    out.textContent = `${r.findings} findings exported to ${r.folder}`;
    location.href = r.download;
  } catch (e) { out.textContent = ""; toast(e.message, true); }
});

// ------------------------------------------------------------------ init
const initial = location.hash.slice(1) || "overview";
const btn = document.querySelector(`#tabs button[data-tab="${CSS.escape(initial)}"]`) || document.querySelector('#tabs button[data-tab="overview"]');
btn.click();
window.addEventListener("hashchange", () => {
  const b = document.querySelector(`#tabs button[data-tab="${CSS.escape(location.hash.slice(1))}"]`);
  if (b && !b.classList.contains("active")) b.click();
});
