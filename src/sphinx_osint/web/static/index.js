"use strict";

let pollers = {};

async function refresh() {
  const data = await api("/api/engagements");
  const tbody = document.querySelector("#eng-table tbody");
  tbody.replaceChildren(...data.engagements.map((e) =>
    el("tr", { class: "click", onclick: () => (location.href = `/e/${encodeURIComponent(e.id)}`) },
      el("td", {}, el("strong", { text: e.client || e.id })),
      el("td", { text: e.name || "" }),
      el("td", { text: e.domains.join(", ") }),
      el("td", { text: (e.generated || "").replace("T", " ").slice(0, 16) }),
      el("td", { class: "num", text: e.subdomains }),
      el("td", { class: "num", text: e.people }),
      el("td", { class: "num", text: e.findings }),
      el("td", { class: "num", text: e.excluded }))));
  document.getElementById("eng-empty").hidden = data.engagements.length > 0;

  const sel = document.getElementById("run-config");
  const cur = sel.value;
  sel.replaceChildren(...data.configs.map((c) => el("option", { value: c, text: c })));
  if (cur) sel.value = cur;
  document.getElementById("run-start").disabled = data.configs.length === 0;

  const jobs = document.getElementById("jobs");
  jobs.replaceChildren(...data.jobs.map(jobCard));
  data.jobs.filter((j) => j.status === "running").forEach((j) => poll(j.id));
}

function jobCard(j) {
  const pre = el("pre", { class: "log", id: `log-${j.id}` });
  const status = el("span", { class: `status ${j.status === "running" ? "running" : j.status === "done" ? "ok" : "err"}`, id: `st-${j.id}`, text: j.status });
  const open = el("a", { class: "btn", id: `open-${j.id}`, hidden: !j.outdir, href: j.outdir ? `/e/${encodeURIComponent(j.outdir)}` : "#", text: "Open results" });
  const stop = el("button", { class: "btn danger", hidden: j.status !== "running", id: `stop-${j.id}`, text: "Stop",
    onclick: async () => { await api(`/api/jobs/${j.id}/stop`, {}); toast("Stopping job"); } });
  return el("div", { class: "job" },
    el("div", { class: "job-head" }, el("strong", { text: j.config }), j.active ? el("span", { class: "tag warn", text: "active" }) : null,
      status, el("span", { class: "spacer" }), open, stop),
    pre);
}

async function poll(id) {
  if (pollers[id]) return;
  const tick = async () => {
    try {
      const j = await api(`/api/jobs/${id}`);
      const pre = document.getElementById(`log-${id}`);
      if (pre) { pre.textContent = j.log; pre.scrollTop = pre.scrollHeight; }
      if (j.status !== "running") {
        clearInterval(pollers[id]); delete pollers[id];
        refresh();
      }
    } catch (e) { clearInterval(pollers[id]); delete pollers[id]; }
  };
  pollers[id] = setInterval(tick, 1500);
  tick();
}

document.getElementById("run-start").addEventListener("click", async () => {
  const config = document.getElementById("run-config").value;
  const active = document.getElementById("run-active").checked;
  const resume = document.getElementById("run-resume").checked;
  if (active && !confirm("Active checks send traffic to the client's systems. Confirm your authorisation covers this.")) return;
  try {
    await api("/api/run", { config, active, resume });
    toast("Run started");
    refresh();
  } catch (e) { toast(e.message, true); }
});

refresh().catch((e) => toast(e.message, true));
