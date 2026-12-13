// Shared helpers. All dynamic text goes through textContent (never innerHTML):
// collected data (dork snippets, banners, titles) is attacker-controllable.
"use strict";

const TOKEN = document.querySelector('meta[name="sphinx-token"]').content;

async function api(path, body) {
  const opts = body === undefined ? {} : {
    method: "POST",
    headers: { "Content-Type": "application/json", "X-Sphinx-Token": TOKEN },
    body: JSON.stringify(body),
  };
  const r = await fetch(path, opts);
  if (!r.ok) {
    const t = await r.text();
    throw new Error(`${r.status}: ${t.replace(/<[^>]+>/g, " ").trim().slice(0, 200)}`);
  }
  return r.json();
}

function el(tag, attrs = {}, ...children) {
  const n = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (v === undefined || v === null || v === false) continue;
    if (k === "class") n.className = v;
    else if (k === "text") n.textContent = v;
    else if (k.startsWith("on")) n.addEventListener(k.slice(2), v);
    else n.setAttribute(k, v === true ? "" : v);
  }
  for (const c of children.flat()) {
    if (c === null || c === undefined || c === false) continue;
    n.append(c instanceof Node ? c : document.createTextNode(String(c)));
  }
  return n;
}

// Render a cell: http(s) URLs become links, everything else plain text.
function cell(value) {
  const s = value === null || value === undefined ? "" : String(value);
  const td = el("td");
  const parts = s.split(/(\s+)/);
  for (const p of parts) {
    if (/^https?:\/\/[^\s]+$/i.test(p)) {
      td.append(el("a", { href: p, target: "_blank", rel: "noopener noreferrer", text: p.length > 80 ? p.slice(0, 77) + "..." : p }));
    } else {
      td.append(document.createTextNode(p));
    }
  }
  return td;
}

function toast(msg, isError = false) {
  const t = document.getElementById("toast");
  t.textContent = msg;
  t.className = "toast" + (isError ? " error" : "");
  t.hidden = false;
  clearTimeout(toast._h);
  toast._h = setTimeout(() => (t.hidden = true), 3500);
}

function sevBadge(sev) {
  return el("span", { class: `sev sev-${sev}`, text: sev });
}
