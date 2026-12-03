// phi-guard Sentry admin console. Plain JavaScript, no build step, no third-party code.
// Every piece of text from the server is inserted with textContent (never innerHTML).
"use strict";

const state = { csrf: null, policy: null, catalog: null, status: null, view: "overview" };
const VIEWS = [
  ["overview", "Overview"],
  ["activity", "Activity"],
  ["policy", "Policy"],
  ["groups", "Network groups"],
  ["test", "Test a site"],
  ["requests", "Requests"],
  ["deploy", "Deploy"],
  ["integrity", "Integrity"],
];
const ACTION_LABEL = { block: "Blocked", monitor: "Would block", allow: "Allowed" };

// ---------- tiny DOM helper ----------
function h(tag, attrs, ...children) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v === null || v === undefined || v === false) continue;
    if (k === "class") el.className = v;
    else if (k === "style") el.style.cssText = v; // CSSOM, allowed by the strict CSP (style attributes are not)
    else if (k.startsWith("on")) el.addEventListener(k.slice(2), v);
    else if (k === "value") el.value = v;
    else if (k === "checked") el.checked = !!v;
    else el.setAttribute(k, v === true ? "" : v);
  }
  for (const c of children.flat()) {
    if (c === null || c === undefined || c === false) continue;
    el.append(c instanceof Node ? c : document.createTextNode(String(c)));
  }
  return el;
}
const $app = () => document.getElementById("app");
function mount(...nodes) { const a = $app(); a.replaceChildren(...nodes); }

// ---------- API ----------
async function api(path, options = {}) {
  const opts = { credentials: "same-origin", headers: {}, ...options };
  if (opts.body && typeof opts.body !== "string") {
    opts.body = JSON.stringify(opts.body);
    opts.headers["Content-Type"] = "application/json";
  }
  if (opts.method && opts.method !== "GET" && state.csrf) opts.headers["X-CSRF-Token"] = state.csrf;
  const res = await fetch(path, opts);
  if (res.status === 401 && path !== "/api/login") { state.csrf = null; renderLogin(); throw new Error("signed out"); }
  const type = res.headers.get("content-type") || "";
  const data = type.includes("json") ? await res.json() : await res.text();
  if (!res.ok) {
    const err = new Error((data && data.detail) || `Request failed (${res.status})`);
    err.problems = data && data.problems;
    throw err;
  }
  return data;
}

// ---------- shell ----------
function renderLogin(message) {
  const pw = h("input", { type: "password", id: "pw", autocomplete: "current-password", required: true });
  const msg = h("div", { role: "alert" }, message ? h("div", { class: "notice warn" }, message) : null);
  const form = h("form", {
    class: "card login",
    onsubmit: async (ev) => {
      ev.preventDefault();
      msg.replaceChildren();
      try {
        const r = await api("/api/login", { method: "POST", body: { password: pw.value } });
        state.csrf = r.csrf;
        route();
      } catch (e) {
        msg.replaceChildren(h("div", { class: "notice warn" }, e.message));
        pw.select();
      }
    },
  },
    h("h1", {}, "phi-guard Sentry"),
    h("p", { class: "lead" }, "Network-wide control of AI sites and APIs. Sign in to manage the policy."),
    h("label", { for: "pw" }, "Admin password"), pw, msg,
    h("div", { class: "actions" }, h("button", { class: "primary", type: "submit" }, "Sign in")),
  );
  mount(h("main", { id: "main" }, form));
  pw.focus();
}

function shell(content) {
  const open = state.status ? state.status.open_requests : 0;
  const nav = h("nav", { class: "tabs", "aria-label": "Sections" },
    VIEWS.map(([id, label]) => h("a", { href: `#${id}`, "aria-current": state.view === id ? "page" : null },
      label, id === "requests" && open ? h("span", { class: "badge", "aria-label": `${open} open` }, open) : null)));
  const out = h("button", { onclick: async () => { await api("/api/logout", { method: "POST" }); state.csrf = null; renderLogin(); } }, "Sign out");
  mount(
    h("header", { class: "top" }, h("p", { class: "brand" }, h("span", { class: "dot", "aria-hidden": "true" }), "phi-guard Sentry"), nav, out),
    h("main", { id: "main", tabindex: "-1" }, content),
  );
}

async function route() {
  const view = (location.hash || "#overview").slice(1);
  state.view = VIEWS.some(([id]) => id === view) ? view : "overview";
  if (!state.csrf) {
    try { state.csrf = (await api("/api/session")).csrf; } catch { return; }
  }
  try {
    state.status = await api("/api/status");
    const content = await VIEW_RENDERERS[state.view]();
    shell(content);
    document.title = `${VIEWS.find(([id]) => id === state.view)[1]} · phi-guard Sentry`;
  } catch (e) {
    if (e.message !== "signed out") shell(h("div", { class: "notice warn", role: "alert" }, e.message));
  }
}
window.addEventListener("hashchange", route);

// ---------- helpers ----------
const fmtNum = (n) => (n || 0).toLocaleString();
const fmtTime = (ts) => { try { return new Date(ts).toLocaleString(); } catch { return ts; } };
const pill = (action) => h("span", { class: `pill ${action}` }, ACTION_LABEL[action] || action);
function catName(id) {
  if (id === "custom") return "Custom list";
  const c = state.catalog && state.catalog.categories.find((x) => x.id === id);
  return c ? c.name : id || "";
}
async function ensureCatalog() { if (!state.catalog) state.catalog = await api("/api/catalog"); }
function linesToList(text) { return text.split(/[\s,]+/).map((s) => s.trim()).filter(Boolean); }
function problemsBox(err) {
  return h("div", { class: "notice warn", role: "alert" }, err.message,
    err.problems ? h("ul", { class: "plain" }, err.problems.map((p) => h("li", {}, p))) : null);
}
function copyButton(getText) {
  const b = h("button", { type: "button", onclick: async () => {
    try { await navigator.clipboard.writeText(getText()); b.textContent = "Copied"; } catch { b.textContent = "Select and copy"; }
    setTimeout(() => (b.textContent = "Copy"), 1800);
  } }, "Copy");
  return b;
}
function segmented(name, value, options, onChange, labelText) {
  return h("div", { class: "seg-control", role: "radiogroup", "aria-label": labelText },
    options.map(([val, label]) => h("label", {},
      h("input", { type: "radio", name, value: val, checked: value === val, onchange: () => onChange(val) }),
      h("span", { class: val }, label))));
}

// ---------- views ----------
const VIEW_RENDERERS = {
  async overview() {
    await ensureCatalog();
    const s = await api("/api/summary?days=7");
    const st = state.status;
    const a = s.actions || {};
    const max = Math.max(1, ...s.per_day.map((d) => (d.block || 0) + (d.monitor || 0) + (d.allow || 0)));
    const bars = h("div", { class: "bars", role: "img", "aria-label": "AI lookups per day for the last 7 days" },
      s.per_day.map((d) => {
        const total = (d.block || 0) + (d.monitor || 0) + (d.allow || 0);
        const stack = h("div", { class: "stack", style: `height:${Math.round((total / max) * 100)}%`, title: `${d.day}: ${total}` },
          ["block", "monitor", "allow"].map((k) => d[k] ? h("div", { class: `seg ${k}`, style: `flex:${d[k]}` }) : null));
        return h("div", { class: "day" }, stack, h("span", { class: "d" }, d.day.slice(5)));
      }));
    const table = h("table", { class: "sr" }, h("caption", {}, "AI lookups per day"),
      h("tr", {}, h("th", {}, "Day"), h("th", {}, "Blocked"), h("th", {}, "Would block"), h("th", {}, "Allowed")),
      s.per_day.map((d) => h("tr", {}, h("td", {}, d.day), h("td", {}, d.block || 0), h("td", {}, d.monitor || 0), h("td", {}, d.allow || 0))));
    const list = (items, empty, label) => items.length
      ? h("ol", { class: "top" }, items.map(([k, v]) => h("li", {}, h("span", {}, label ? label(k) : k), h("strong", {}, fmtNum(v)))))
      : h("p", { class: "empty" }, empty);
    const upstream = st.upstreams.map((u) => h("li", {}, h("code", {}, u.server), " ", h("span", { class: `pill ${u.ok ? "ok" : "bad"}` }, u.ok ? "answering" : "not answering")));
    return [
      h("h1", {}, "Overview"),
      h("p", { class: "lead" }, `Policy mode: ${st.mode}. ${st.groups} network group${st.groups === 1 ? "" : "s"}. Only lookups of AI services are recorded; ordinary browsing is not.`),
      h("div", { class: "grid" },
        h("div", { class: "card tile block" }, h("div", { class: "num" }, fmtNum(a.block)), h("div", { class: "lbl" }, "AI lookups blocked (7 days)")),
        h("div", { class: "card tile monitor" }, h("div", { class: "num" }, fmtNum(a.monitor)), h("div", { class: "lbl" }, "Watched or would block (7 days)")),
        h("div", { class: "card tile allow" }, h("div", { class: "num" }, fmtNum(a.allow)), h("div", { class: "lbl" }, "Allowed AI lookups (7 days)")),
        h("div", { class: "card tile" }, h("div", { class: "num" }, fmtNum(st.stats.queries)), h("div", { class: "lbl" }, "All DNS lookups answered since start")),
      ),
      h("div", { class: "card" }, h("h2", {}, "Last 7 days"), bars, table,
        h("div", { class: "legend", "aria-hidden": "true" },
          h("span", {}, h("i", { style: "background:var(--bar-block)" }), "Blocked"),
          h("span", {}, h("i", { style: "background:var(--bar-monitor)" }), "Watched"),
          h("span", {}, h("i", { style: "background:var(--bar-allow)" }), "Allowed"))),
      h("div", { class: "grid2" },
        h("div", { class: "card" }, h("h2", {}, "Most-tried AI services (blocked or watched)"), list(s.top_domains, "Nothing blocked yet.")),
        h("div", { class: "card" }, h("h2", {}, "Devices trying the most"), list(s.top_devices, "No devices yet."),
          h("p", { class: "hint" }, "Labels like device-3f9a… are pseudonyms. Change this under Policy > Device identity.")),
        h("div", { class: "card" }, h("h2", {}, "By category"), list(s.categories.filter(([k]) => k !== "null"), "No AI lookups yet.", catName)),
        h("div", { class: "card" }, h("h2", {}, "Service health"),
          h("p", {}, "DNS listening on: ", st.listening.length ? st.listening.join(", ") : "not started"),
          h("p", {}, "Upstream DNS servers:"), h("ul", { class: "plain" }, upstream),
          h("p", { class: "hint" }, `Cache: ${fmtNum(st.cache.entries)} answers, ${fmtNum(st.cache.hits)} hits. Refused outsiders: ${fmtNum(st.stats.refused)}. Rate-limited: ${fmtNum(st.stats.rate_limited)}.`),
          h("p", { class: "hint" }, `AI catalogue reviewed ${st.catalog_reviewed}.`)),
      ),
    ];
  },

  async activity() {
    await ensureCatalog();
    const params = new URLSearchParams(location.hash.split("?")[1] || "");
    const action = h("select", { id: "f-action" }, [["", "All"], ["block", "Blocked"], ["monitor", "Would block / watched"], ["allow", "Allowed"]]
      .map(([v, l]) => h("option", { value: v }, l)));
    const days = h("select", { id: "f-days" }, [["1", "Today"], ["7", "7 days"], ["30", "30 days"], ["90", "90 days"]].map(([v, l]) => h("option", { value: v }, l)));
    const q = h("input", { id: "f-q", type: "text", placeholder: "domain, device or group" });
    action.value = params.get("action") || ""; days.value = params.get("days") || "1"; q.value = params.get("q") || "";
    const body = h("div", {});
    async function load() {
      const p = new URLSearchParams({ action: action.value, days: days.value, q: q.value, limit: "500" });
      const r = await api(`/api/events?${p}`);
      body.replaceChildren(r.events.length ? h("div", { class: "tablewrap" }, h("table", {},
        h("thead", {}, h("tr", {}, ["Time", "Result", "Service", "Category", "Group", "Device", "How"].map((t) => h("th", { scope: "col" }, t)))),
        h("tbody", {}, r.events.map((e) => h("tr", {},
          h("td", {}, fmtTime(e.ts)), h("td", {}, pill(e.action)), h("td", {}, h("code", {}, e.domain)),
          h("td", {}, catName(e.category)), h("td", {}, e.group || "Default"), h("td", {}, e.client || "(not recorded)"),
          h("td", {}, e.via === "cname" ? `alias of ${e.cname_of}` : e.qtype)))))) : h("p", { class: "empty" }, "No matching AI lookups."));
    }
    await load();
    return [
      h("h1", {}, "Activity"),
      h("p", { class: "lead" }, "Every lookup of an AI service, newest first. The log is tamper-evident: see Integrity."),
      h("form", { class: "card row", onsubmit: (ev) => { ev.preventDefault(); load(); } },
        h("div", {}, h("label", { for: "f-action" }, "Result"), action),
        h("div", {}, h("label", { for: "f-days" }, "Period"), days),
        h("div", {}, h("label", { for: "f-q" }, "Search"), q),
        h("button", { class: "primary", type: "submit" }, "Show")),
      h("div", { class: "card" }, body),
    ];
  },

  async policy() {
    await ensureCatalog();
    const p = await api("/api/policy");
    const msg = h("div", { "aria-live": "polite" });
    const cats = h("div", {}, state.catalog.categories.map((c) => h("div", { class: "cat" },
      h("div", {}, h("h3", {}, c.name), h("p", {}, c.description), h("p", {}, h("em", {}, "Why it matters: "), c.why),
        h("details", {}, h("summary", {}, `${c.domains.length} services`), h("p", { class: "domains" }, c.domains.join("  ")))),
      h("div", {}, segmented(`cat-${c.id}`, p.categories[c.id], [["allow", "Allow"], ["monitor", "Watch"], ["block", "Block"]],
        (v) => (p.categories[c.id] = v), `${c.name}: action`)))));
    const allow = h("textarea", { id: "allow", value: p.allow.join("\n") });
    const block = h("textarea", { id: "block", value: p.block.join("\n") });
    const resp = h("select", { id: "resp", onchange: () => (bp.hidden = resp.value !== "blockpage") },
      [["null", "Return an empty address (fast fail, recommended)"], ["nxdomain", "Say the name does not exist"], ["blockpage", "Send to the information page (plain HTTP only)"]]
        .map(([v, l]) => h("option", { value: v }, l)));
    resp.value = p.block_response;
    const bp4 = h("input", { id: "bp4", type: "text", value: p.blockpage_ipv4 || "", placeholder: "10.0.0.2" });
    const bp6 = h("input", { id: "bp6", type: "text", value: p.blockpage_ipv6 || "", placeholder: "optional" });
    const bp = h("div", { class: "row", hidden: p.block_response !== "blockpage" },
      h("div", {}, h("label", { for: "bp4" }, "Sentry IPv4 address"), bp4), h("div", {}, h("label", { for: "bp6" }, "Sentry IPv6 address"), bp6));
    const ids = h("select", { id: "ids" }, [["pseudonym", "Pseudonym (device-3f9a…) - recommended"], ["ip", "IP address"], ["none", "Do not record devices"]]
      .map(([v, l]) => h("option", { value: v }, l)));
    ids.value = p.client_ids;
    const org = h("input", { id: "org", type: "text", value: p.organisation, maxlength: "200" });
    const message = h("textarea", { id: "message", class: "prose", value: p.message, maxlength: "1000" });
    const tools = h("div", {});
    const toolRows = p.approved_tools.map((t) => ({ ...t }));
    function drawTools() {
      tools.replaceChildren(...toolRows.map((t, i) => h("div", { class: "row" },
        h("div", {}, h("label", { for: `tn${i}` }, "Name"), h("input", { id: `tn${i}`, type: "text", value: t.name, oninput: (e) => (t.name = e.target.value) })),
        h("div", {}, h("label", { for: `tu${i}` }, "Link"), h("input", { id: `tu${i}`, type: "text", value: t.url, placeholder: "https://", oninput: (e) => (t.url = e.target.value) })),
        h("div", {}, h("label", { for: `tt${i}` }, "Note"), h("input", { id: `tt${i}`, type: "text", value: t.note, oninput: (e) => (t.note = e.target.value) })),
        h("button", { type: "button", class: "danger", onclick: () => { toolRows.splice(i, 1); drawTools(); } }, "Remove"))),
        h("button", { type: "button", onclick: () => { toolRows.push({ name: "", url: "", note: "" }); drawTools(); } }, "Add an approved tool"));
    }
    drawTools();
    async function save() {
      msg.replaceChildren();
      const body = {
        ...p, allow: linesToList(allow.value), block: linesToList(block.value), block_response: resp.value,
        blockpage_ipv4: bp4.value.trim() || null, blockpage_ipv6: bp6.value.trim() || null, client_ids: ids.value,
        organisation: org.value, message: message.value, approved_tools: toolRows.filter((t) => t.name.trim() || t.url.trim()),
      };
      try {
        const r = await api("/api/policy", { method: "PUT", body });
        Object.assign(p, r.policy);
        msg.replaceChildren(h("div", { class: "notice ok", role: "status" }, `Saved and applied to every new lookup. (${r.changed})`));
      } catch (e) { msg.replaceChildren(problemsBox(e)); }
    }
    return [
      h("h1", {}, "Policy"),
      h("p", { class: "lead" }, "What happens to AI services for devices that are not in a network group. Changes apply within seconds; devices may keep a cached answer for up to a minute."),
      h("div", { class: "card" }, h("h2", {}, "Mode"),
        segmented("mode", p.mode, [["enforce", "Enforce"], ["monitor", "Monitor only"], ["off", "Off"]], (v) => (p.mode = v), "Mode"),
        h("p", { class: "hint" }, "Monitor only: nothing is blocked, but every AI lookup is recorded as 'would block'. A good first week.")),
      h("div", { class: "card" }, h("h2", {}, "AI categories"), cats),
      h("div", { class: "card grid2" },
        h("div", {}, h("label", { for: "allow" }, "Always allow ", h("span", { class: "hint" }, "(one per line; covers subdomains)")), allow),
        h("div", {}, h("label", { for: "block" }, "Always block ", h("span", { class: "hint" }, "(one per line; covers subdomains)")), block)),
      h("div", { class: "card" }, h("h2", {}, "How blocked lookups are answered"), h("label", { for: "resp" }, "Answer"), resp, bp,
        h("label", { for: "ids" }, "Device identity in the log"), ids,
        h("p", { class: "hint" }, "Pseudonyms let you spot repeat attempts from one device without storing its address. Switch to IP address when you need to find a specific computer.")),
      h("div", { class: "card" }, h("h2", {}, "Staff information page"),
        h("label", { for: "org" }, "Organisation name"), org,
        h("label", { for: "message" }, "Message to staff"), message,
        h("h3", { style: "margin-top:14px" }, "Approved tools"), tools),
      h("div", { class: "sticky-save" }, h("button", { class: "primary", onclick: save }, "Save policy"), msg),
    ];
  },

  async groups() {
    await ensureCatalog();
    const p = await api("/api/policy");
    const msg = h("div", { "aria-live": "polite" });
    const list = h("div", {});
    const groups = p.groups.map((g) => ({ ...g, networks: [...g.networks], allow: [...g.allow], block: [...g.block], categories: { ...g.categories } }));
    function draw() {
      list.replaceChildren(...groups.map((g, i) => {
        const cats = state.catalog.categories.map((c) => h("div", { class: "cat" },
          h("div", {}, h("strong", {}, c.name)),
          segmented(`g${i}-${c.id}`, g.categories[c.id] || "inherit", [["inherit", "Default"], ["allow", "Allow"], ["monitor", "Watch"], ["block", "Block"]],
            (v) => { if (v === "inherit") delete g.categories[c.id]; else g.categories[c.id] = v; }, `${g.name || "group"}: ${c.name}`)));
        return h("div", { class: "card" },
          h("div", { class: "row" },
            h("div", {}, h("label", { for: `gn${i}` }, "Group name"), h("input", { id: `gn${i}`, type: "text", value: g.name, oninput: (e) => (g.name = e.target.value) })),
            h("div", {}, h("label", { for: `gm${i}` }, "Mode"), (() => {
              const s = h("select", { id: `gm${i}`, onchange: (e) => (g.mode = e.target.value === "inherit" ? null : e.target.value) },
                [["inherit", "Same as default"], ["enforce", "Enforce"], ["monitor", "Monitor only"], ["off", "Off (no filtering)"]].map(([v, l]) => h("option", { value: v }, l)));
              s.value = g.mode || "inherit"; return s;
            })()),
            h("button", { type: "button", class: "danger", onclick: () => { groups.splice(i, 1); draw(); } }, "Delete group")),
          h("label", { for: `gnet${i}` }, "Network ranges ", h("span", { class: "hint" }, "(one per line, e.g. 10.0.20.0/24 or 10.0.10.5/32 for one device)")),
          h("textarea", { id: `gnet${i}`, value: g.networks.join("\n"), oninput: (e) => (g.networks = linesToList(e.target.value)) }),
          h("details", {}, h("summary", {}, "Category settings for this group"), cats),
          h("div", { class: "grid2" },
            h("div", {}, h("label", { for: `ga${i}` }, "Also allow"), h("textarea", { id: `ga${i}`, value: g.allow.join("\n"), oninput: (e) => (g.allow = linesToList(e.target.value)) })),
            h("div", {}, h("label", { for: `gb${i}` }, "Also block"), h("textarea", { id: `gb${i}`, value: g.block.join("\n"), oninput: (e) => (g.block = linesToList(e.target.value)) }))),
          h("label", { for: `gnote${i}` }, "Note"), h("input", { id: `gnote${i}`, type: "text", value: g.note || "", oninput: (e) => (g.note = e.target.value) }));
      }), h("button", { type: "button", onclick: () => { groups.push({ name: "", networks: [], mode: null, categories: {}, allow: [], block: [], note: "" }); draw(); } }, "Add a group"));
    }
    draw();
    async function save() {
      msg.replaceChildren();
      try {
        await api("/api/policy", { method: "PUT", body: { ...p, groups } });
        msg.replaceChildren(h("div", { class: "notice ok", role: "status" }, "Groups saved and applied."));
      } catch (e) { msg.replaceChildren(problemsBox(e)); }
    }
    return [
      h("h1", {}, "Network groups"),
      h("p", { class: "lead" }, "Different rules for different parts of the network: for example the clinic's approved AI workstation, the guest Wi-Fi, or the server room. A device belongs to the group with the most specific matching range."),
      list,
      h("div", { class: "sticky-save" }, h("button", { class: "primary", onclick: save }, "Save groups"), msg),
    ];
  },

  async test() {
    const domain = h("input", { id: "t-domain", type: "text", placeholder: "chatgpt.com", required: true });
    const client = h("input", { id: "t-client", type: "text", placeholder: "10.0.20.15 (optional)" });
    const out = h("div", { "aria-live": "polite" });
    return [
      h("h1", {}, "Test a site"),
      h("p", { class: "lead" }, "See exactly what the sentry would do, and why, for any device."),
      h("form", { class: "card", onsubmit: async (ev) => {
        ev.preventDefault();
        try {
          const r = await api(`/api/check?${new URLSearchParams({ domain: domain.value, client: client.value })}`);
          const cls = r.action === "block" ? "warn" : r.action === "none" || r.action === "allow" ? "ok" : "info";
          out.replaceChildren(h("div", { class: `notice ${cls}`, role: "status" }, h("strong", {}, r.action === "none" ? "Not an AI service" : ACTION_LABEL[r.action]), ": ", r.explanation),
            r.group ? h("p", {}, `This device is in the group "${r.group}".`) : null);
        } catch (e) { out.replaceChildren(problemsBox(e)); }
      } },
        h("div", { class: "row" }, h("div", {}, h("label", { for: "t-domain" }, "Site or API name"), domain), h("div", {}, h("label", { for: "t-client" }, "Device address"), client),
          h("button", { class: "primary", type: "submit" }, "Test")), out),
    ];
  },

  async requests() {
    const p = await api("/api/policy");
    const r = await api("/api/requests");
    const msg = h("div", { "aria-live": "polite" });
    const rows = r.requests.map((item) => {
      const scope = h("select", { "aria-label": `Allow ${item.domain} for` }, h("option", { value: "global" }, "Everyone"), p.groups.map((g) => h("option", { value: g.name }, g.name)));
      const decide = async (status) => {
        try {
          await api(`/api/requests/${encodeURIComponent(item.id)}`, { method: "POST", body: { status, scope: scope.value } });
          route();
        } catch (e) { msg.replaceChildren(problemsBox(e)); }
      };
      return h("tr", {}, h("td", {}, fmtTime(item.created)), h("td", {}, h("code", {}, item.domain)), h("td", {}, item.reason),
        h("td", {}, item.contact || "", item.client ? h("div", { class: "hint" }, item.client) : null),
        h("td", {}, item.status === "open"
          ? h("div", { class: "row compact" }, scope, h("button", { class: "primary", onclick: () => decide("approved") }, "Allow"), h("button", { onclick: () => decide("denied") }, "Decline"))
          : h("span", { class: `pill ${item.status}` }, item.status)));
    });
    return [
      h("h1", {}, "Access requests"),
      h("p", { class: "lead" }, "Staff ask for a blocked site from the information page. Reasons are passed through phi-guard first, so patient details typed by mistake are removed before they are saved."),
      msg,
      h("div", { class: "card" }, rows.length ? h("div", { class: "tablewrap" }, h("table", {},
        h("thead", {}, h("tr", {}, ["When", "Site", "Reason", "Contact", "Decision"].map((t) => h("th", { scope: "col" }, t)))), h("tbody", {}, rows)))
        : h("p", { class: "empty" }, "No requests yet.")),
    ];
  },

  async deploy() {
    const ex = await api("/api/exports");
    const fw = h("select", { id: "fw" }, Object.entries(ex.firewalls).map(([k, v]) => h("option", { value: k }, v)));
    const ip4 = h("input", { id: "fw-ip4", type: "text", placeholder: "10.0.0.2", value: location.hostname.match(/^\d+\.\d+\.\d+\.\d+$/) ? location.hostname : "" });
    const ip6 = h("input", { id: "fw-ip6", type: "text", placeholder: "optional" });
    const lan = h("input", { id: "fw-lan", type: "text", placeholder: "10.0.0.0/24, 10.0.20.0/24" });
    const doh = h("input", { id: "fw-doh", type: "checkbox", checked: true });
    const out = h("div", { "aria-live": "polite" });
    let feedPath = ex.feed_path;
    const feedBox = h("code", {}, location.origin + feedPath + "domains");
    const fwForm = h("form", { onsubmit: async (ev) => {
      ev.preventDefault();
      try {
        const r = await api("/api/firewall", { method: "POST", body: { format: fw.value, sentry_ipv4: ip4.value.trim(), sentry_ipv6: ip6.value.trim() || null, lan: linesToList(lan.value), block_doh_ips: doh.checked } });
        const pre = h("pre", { class: "out", tabindex: "0", "aria-label": "Generated firewall rules" }, r.rules);
        out.replaceChildren(h("div", { class: "actions" }, copyButton(() => r.rules)), pre);
      } catch (e) { out.replaceChildren(problemsBox(e)); }
    } },
      h("div", { class: "row" }, h("div", {}, h("label", { for: "fw" }, "Router or firewall"), fw), h("div", {}, h("label", { for: "fw-ip4" }, "Sentry IPv4"), ip4), h("div", {}, h("label", { for: "fw-ip6" }, "Sentry IPv6"), ip6)),
      h("label", { for: "fw-lan" }, "Local networks ", h("span", { class: "hint" }, "(staff Wi-Fi, wired, guest)")), lan,
      h("label", {}, doh, " Also block well-known public DNS-over-HTTPS servers"),
      h("div", { class: "actions" }, h("button", { class: "primary", type: "submit" }, "Generate rules")), out);
    return [
      h("h1", {}, "Deploy"),
      h("p", { class: "lead" }, "Two ways to cover the whole network, phones included. Pick the one that fits the site."),
      h("div", { class: "card" }, h("h2", {}, "A. Small clinic: the sentry answers all DNS"),
        h("ol", { class: "steps" },
          h("li", {}, h("strong", {}, "Give the sentry a fixed address "), "on the network (for example 10.0.0.2), using a DHCP reservation on the router."),
          h("li", {}, h("strong", {}, "Point DHCP at it. "), "In the router's DHCP settings, set the DNS server to the sentry's address only. Every computer, phone and tablet that joins the Wi-Fi now asks the sentry. For redundancy, run a second sentry, never a public DNS server."),
          h("li", {}, h("strong", {}, "Stop devices going around it. "), "Generate firewall rules below and apply them on the router."),
          h("li", {}, h("strong", {}, "Start in Monitor only "), "for a week (Policy > Mode), look at Activity, tell staff, then switch to Enforce."),
          h("li", {}, h("strong", {}, "Test from a phone on the Wi-Fi: "), "a blocked AI site should not load, and http://<sentry>:8080 should show the staff page.")),
        h("h3", {}, "Firewall rules"), fwForm),
      h("div", { class: "card" }, h("h2", {}, "B. Hospital or larger site: load the policy into existing systems"),
        h("p", {}, "Keep your DNS servers and firewalls. Download the block list in their format, or have them pull it on a schedule from the feed address."),
        h("div", { class: "tablewrap" }, h("table", {}, h("thead", {}, h("tr", {}, h("th", {}, "For"), h("th", {}, "File"), h("th", {}, ""))),
          h("tbody", {}, ex.formats.map((f) => h("tr", {}, h("td", {}, f.for), h("td", {}, h("code", {}, f.filename)),
            h("td", {}, h("a", { href: `/api/exports/${f.id}`, download: f.filename }, "Download"))))))),
        h("h3", { style: "margin-top:14px" }, "Feed address for firewalls (Palo Alto EDL, Fortinet, Sophos)"),
        h("p", {}, feedBox, " ", copyButton(() => feedBox.textContent)),
        h("p", { class: "hint" }, "Replace 'domains' with any format name (rpz, unbound, …). The address is secret: anyone with it can read the block list, nothing else. "),
        h("button", { type: "button", onclick: async () => { const r = await api("/api/feed-token", { method: "POST" }); feedPath = r.feed_path; feedBox.textContent = location.origin + feedPath + "domains"; } }, "Make a new feed address")),
      h("div", { class: "card" }, h("h2", {}, "Phones and tablets"),
        h("ul", { class: "plain" },
          h("li", {}, h("strong", {}, "On the Wi-Fi: "), "covered automatically once DHCP points at the sentry. iPhone and Mac 'iCloud Private Relay' is switched off for this network by the sentry; the device shows a notice."),
          h("li", {}, h("strong", {}, "Android 'Private DNS': "), "'Automatic' falls back to the sentry once port 853 is blocked. A phone set to a specific provider (for example dns.google) loses internet on this Wi-Fi until it is set back to Automatic; that is expected."),
          h("li", {}, h("strong", {}, "On mobile data (LTE/5G): "), "the phone is not on your network, so no network control can see it. Use mobile device management (Intune, Jamf, Google endpoint management) to set a DNS or web-filter profile on clinic-owned phones."),
          h("li", {}, h("strong", {}, "VPN apps: "), "a personal VPN tunnels past any DNS filter. Block VPN apps with your firewall's application control or with device management."))),
    ];
  },

  async integrity() {
    const out = h("div", { "aria-live": "polite" });
    const audit = await api("/api/admin-audit");
    return [
      h("h1", {}, "Integrity"),
      h("p", { class: "lead" }, "Each log line carries a fingerprint (SHA-256) of itself and the line before it. Editing, deleting or reordering any line breaks every fingerprint after it."),
      h("div", { class: "card" }, h("button", { class: "primary", onclick: async () => {
        const r = await api("/api/verify");
        const bad = r.decision_logs.filter((d) => !d.ok);
        out.replaceChildren(
          h("div", { class: `notice ${bad.length || !r.admin_audit.ok ? "warn" : "ok"}`, role: "status" },
            bad.length || !r.admin_audit.ok ? "Changes found. The files below have been edited since they were written." : `All ${r.decision_logs.length} decision log files and the admin audit log are intact.`),
          h("ul", { class: "plain" }, r.decision_logs.map((d) => h("li", {}, h("code", {}, d.file), " ", h("span", { class: `pill ${d.ok ? "ok" : "bad"}` }, d.ok ? "intact" : `changed at line ${d.first_bad_line}`))),
            h("li", {}, h("code", {}, "admin-audit.jsonl"), " ", h("span", { class: `pill ${r.admin_audit.ok ? "ok" : "bad"}` }, r.admin_audit.ok ? "intact" : `changed at line ${r.admin_audit.first_bad_line}`))));
      } }, "Check the logs"), out),
      h("div", { class: "card" }, h("h2", {}, "Admin actions"), h("div", { class: "tablewrap" }, h("table", {},
        h("thead", {}, h("tr", {}, ["When", "Action", "Details"].map((t) => h("th", { scope: "col" }, t)))),
        h("tbody", {}, audit.entries.map((e) => {
          const { ts, event, seq, ...rest } = e;
          return h("tr", {}, h("td", {}, fmtTime(ts)), h("td", {}, event.replaceAll("_", " ")), h("td", {}, Object.entries(rest).map(([k, v]) => `${k}: ${Array.isArray(v) ? v.join(", ") : v}`).join(" · ")));
        }))))),
    ];
  },
};

route();
