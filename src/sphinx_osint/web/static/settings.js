"use strict";

// ------------------------------------------------------------------ tabs
document.getElementById("tabs").addEventListener("click", (ev) => {
  const b = ev.target.closest("button[data-tab]");
  if (!b) return;
  document.querySelectorAll("#tabs button").forEach((x) => x.classList.toggle("active", x === b));
  document.getElementById("view-engagements").hidden = b.dataset.tab !== "engagements";
  document.getElementById("view-keys").hidden = b.dataset.tab !== "keys";
  history.replaceState(null, "", `#${b.dataset.tab}`);
  if (b.dataset.tab === "keys") loadKeys();
});

// ---------------------------------------------------------------- keys
async function loadKeys() {
  const data = await api("/api/keys");
  document.getElementById("env-file").textContent = data.env_file;
  const rows = [];
  let group = null;
  for (const k of data.keys) {
    if (k.group !== group) {
      group = k.group;
      rows.push(el("tr", { class: "group" }, el("td", { colspan: 4, text: group })));
    }
    rows.push(keyRow(k));
  }
  document.querySelector("#keys-table tbody").replaceChildren(...rows);
}

function keyRow(k) {
  const input = el("input", { type: "password", autocomplete: "off", spellcheck: "false",
    placeholder: k.set ? "enter a new value to replace" : "paste key" });
  const msg = el("span", { class: "test-msg" });
  const save = async () => {
    if (!input.value.trim()) return toast("Enter a value first", true);
    try { await api("/api/keys", { updates: { [k.name]: input.value.trim() } }); toast(`${k.label} saved`); loadKeys(); }
    catch (e) { toast(e.message, true); }
  };
  input.addEventListener("keydown", (ev) => { if (ev.key === "Enter") save(); });
  const clear = async () => {
    if (!confirm(`Remove the ${k.label} key from .env?`)) return;
    await api("/api/keys", { updates: { [k.name]: null } });
    toast(`${k.label} removed`); loadKeys();
  };
  const test = async () => {
    msg.className = "test-msg"; msg.textContent = "testing...";
    try {
      const r = await api("/api/keys/test", { name: k.name });
      msg.className = `test-msg ${r.ok ? "ok" : "err"}`; msg.textContent = r.message;
    } catch (e) { msg.className = "test-msg err"; msg.textContent = e.message; }
  };
  const status = k.set
    ? el("span", { class: "status ok", text: `set ${k.hint}${k.from_environment ? " (environment variable)" : ""}` })
    : el("span", { class: "status skip", text: "not set" });
  return el("tr", {},
    el("td", {}, el("strong", { text: k.label }), el("div", { class: "hint" }, el("code", { text: k.name }))),
    el("td", {}, status),
    el("td", {}, input),
    el("td", {}, el("div", { class: "actions" },
      el("button", { class: "btn primary", text: "Save", onclick: save }),
      k.set && !k.from_environment ? el("button", { class: "btn danger", text: "Clear", onclick: clear }) : null,
      k.set && k.testable ? el("button", { class: "btn", text: "Test", onclick: test }) : null,
      k.url ? el("a", { href: k.url, target: "_blank", rel: "noopener noreferrer", class: "small", text: "get key" }) : null,
      msg)));
}

// --------------------------------------------------------- engagements
const form = document.getElementById("eng-form");
let editing = null; // file name being edited, or null for new

async function loadFiles() {
  const data = await api("/api/engagement-files");
  document.querySelector("#eng-files tbody").replaceChildren(...data.files.map((f) =>
    el("tr", {},
      el("td", {}, el("code", { text: f.file }), f.read_only ? el("span", { class: "tag", text: "template" }) : null),
      el("td", { text: f.client }), el("td", { text: f.name }), el("td", { text: f.domains.join(", ") }),
      el("td", { class: "review" },
        f.read_only ? null : el("button", { class: "link", text: "edit", onclick: () => openForm(f.file, false) }), " ",
        el("button", { class: "link", text: "duplicate", onclick: () => openForm(f.file, true) }), " ",
        f.read_only ? null : el("button", { class: "link danger", text: "delete", onclick: () => removeFile(f.file) })))));
}

function setField(name, value) {
  const f = form.elements[name];
  if (!f) return;
  if (f.type === "checkbox") f.checked = !!value;
  else if (Array.isArray(value)) f.value = value.join("\n");
  else f.value = value ?? "";
}

async function openForm(file, duplicate) {
  form.reset();
  showErrors([]);
  let data;
  if (file) {
    data = await api(`/api/engagement-files/${encodeURIComponent(file)}`);
  } else {
    data = await api("/api/engagement-files/example.yaml");
    data.engagement = { name: "", client: "", reference: "", authorisation: "" };
    for (const k of Object.keys(data.scope)) data.scope[k] = [];
    data.options.dork_provider = "serpapi";
  }
  for (const sec of ["engagement", "scope", "options"])
    for (const [k, v] of Object.entries(data[sec])) setField(`${sec}.${k}`, v);
  editing = file && !duplicate ? file : null;
  form.elements.file.value = editing || "";
  form.elements.file.disabled = !!editing;
  document.getElementById("form-title").textContent = editing ? `Edit ${editing}` : duplicate ? `New engagement (copy of ${file})` : "New engagement";
  document.getElementById("eng-list-panel").hidden = true;
  form.hidden = false;
  form.elements["engagement.client"].focus();
}

function collect() {
  const data = { engagement: {}, scope: {}, options: {} };
  for (const f of form.elements) {
    if (!f.name || !f.name.includes(".")) continue;
    const [sec, key] = f.name.split(".");
    data[sec][key] = f.type === "checkbox" ? f.checked : f.value;
  }
  return data;
}

function showErrors(errors) {
  const ul = document.getElementById("form-errors");
  ul.replaceChildren(...errors.map((e) => el("li", { text: e })));
  ul.hidden = errors.length === 0;
  if (errors.length) ul.scrollIntoView({ behavior: "smooth", block: "center" });
}

form.addEventListener("submit", async (ev) => {
  ev.preventDefault();
  const file = editing || form.elements.file.value.trim() || null;
  const r = await fetch("/api/engagement-files", {
    method: "POST", headers: { "Content-Type": "application/json", "X-Sphinx-Token": TOKEN },
    body: JSON.stringify({ file, data: collect(), overwrite: !!editing }),
  });
  const body = await r.json().catch(() => ({ errors: [`HTTP ${r.status}`] }));
  if (!r.ok) return showErrors(body.errors || [`HTTP ${r.status}`]);
  toast(`Saved ${body.file}`);
  closeForm();
});

function closeForm() {
  form.hidden = true;
  document.getElementById("eng-list-panel").hidden = false;
  loadFiles();
}

async function removeFile(file) {
  if (!confirm(`Delete ${file}? Results already collected under output/ are kept.`)) return;
  try { await api(`/api/engagement-files/${encodeURIComponent(file)}/delete`, {}); toast(`${file} deleted`); loadFiles(); }
  catch (e) { toast(e.message, true); }
}

document.getElementById("eng-new").addEventListener("click", () => openForm(null, false));
document.getElementById("form-cancel").addEventListener("click", closeForm);

// ------------------------------------------------------------------ init
loadFiles().catch((e) => toast(e.message, true));
if (location.hash === "#keys") document.querySelector('#tabs button[data-tab="keys"]').click();
