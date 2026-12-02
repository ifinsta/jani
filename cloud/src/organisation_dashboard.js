"use strict";
(() => {
  // The page shows what the store allows and nothing more. Hiding a tab is a convenience: every route
  // re-checks the signed-in person's role, and a refusal is shown as a refusal.
  const $ = id => document.getElementById(id);
  const LIMIT = 50;
  const STEP_UP = "/auth/ifinsta/login?intent=step_up&acr=urn%3Aifinsta%3Aacr%3A2&max_age=300&return_to=%2F";
  let scope = null;

  class Denied extends Error {}
  class Fatal extends Error {}

  // ---------- DOM helpers: text only, never innerHTML ----------
  function h(tag, props, ...kids) {
    const node = document.createElement(tag);
    for (const [key, value] of Object.entries(props || {})) {
      if (value === undefined || value === null || value === false) continue;
      if (key === "text") node.textContent = value;
      else if (key === "class") node.className = value;
      else node.setAttribute(key, value === true ? "" : String(value));
    }
    for (const kid of kids) if (kid !== null && kid !== undefined) node.append(kid);
    return node;
  }
  const say = (id, text) => { const n = $(id); if (n) n.textContent = text; };

  // ---------- formatting ----------
  const pad = n => String(n).padStart(2, "0");
  function when(seconds) {
    const n = Number(seconds);
    if (!Number.isFinite(n) || n <= 0) return h("span", { text: "–" });
    const d = new Date(n * 1000);
    const text = d.getUTCFullYear() + "-" + pad(d.getUTCMonth() + 1) + "-" + pad(d.getUTCDate()) + " " + pad(d.getUTCHours()) + ":" + pad(d.getUTCMinutes()) + " UTC";
    return h("time", { datetime: d.toISOString(), text });
  }
  // Micro-dollars to dollars without floating point: whole dollars, then four decimals.
  function usd(micro) {
    const n = Number(micro);
    if (!Number.isSafeInteger(n) || n < 0) return String(micro);
    return Math.floor(n / 1e6).toLocaleString("en-US") + "." + String(n % 1e6).padStart(6, "0").slice(0, 4);
  }
  const mono = (text, full) => h("code", { class: "c-table__mono", title: full || text, text });
  const shortRef = value => { const s = String(value ?? ""); return s.length > 14 ? mono(s.slice(0, 12) + "…", s) : mono(s); };
  const stateWord = (text, tone) => h("span", { class: "c-status c-status--" + tone, text });

  // ---------- tables ----------
  function makeTable(containerId, label, columns, emptyText) {
    const body = h("tbody");
    const head = h("tr", {}, ...columns.map(c => h("th", { scope: "col", class: c.cls }, c.label)));
    const table = h("table", { class: "c-table c-table--dense" }, h("thead", {}, head), body);
    $(containerId).replaceChildren(h("div", { class: "c-table-wrap c-table-wrap--scroll", tabindex: "0", role: "region", "aria-label": label }, table));
    let count = 0;
    const add = rows => {
      for (const row of rows) {
        count += 1;
        body.append(h("tr", {}, ...columns.map(c => {
          const value = c.render ? c.render(row) : String(row[c.key] ?? "");
          return h("td", { class: c.cls }, value);
        })));
      }
      if (count === 0) body.replaceChildren(h("tr", {}, h("td", { colspan: columns.length, class: "u-muted", text: emptyText })));
    };
    const set = rows => { count = 0; body.replaceChildren(); add(rows); };
    set([]);
    return { set, add, count: () => count };
  }

  // ---------- network ----------
  async function call(path, method, body) {
    const init = { method: method || "GET", credentials: "same-origin", cache: "no-store", redirect: "error" };
    if (body !== undefined) {
      init.headers = { "content-type": "application/json", "x-ifinsta-auth": "1" };
      init.body = JSON.stringify(body);
    }
    const response = await fetch(path, init);
    let data = null;
    try { data = await response.json(); } catch (_) { /* not JSON */ }
    return { status: response.status, ok: response.ok, data };
  }
  function inScope(data) {
    if (!scope) return true;
    return (data.tenant === undefined || data.tenant === scope.tenant) && (data.department === undefined || data.department === scope.department);
  }
  async function read(path) {
    const r = await call(path);
    if (r.status === 403) throw new Denied();
    if (!r.ok || !r.data || r.data.executionEnabled !== false) throw new Error("unavailable");
    if (!inScope(r.data)) throw new Fatal("scope");
    return r.data;
  }
  function lock(message) {
    $("scope").hidden = true;
    say("status", message);
  }
  // Runs a loader; a refusal or fault becomes a sentence in that panel, a scope mismatch locks the page.
  async function guard(statusId, fn) {
    try {
      await fn();
    } catch (error) {
      if (error instanceof Fatal) return lock("Access unavailable. Refresh to recheck access.");
      say(statusId, error instanceof Denied ? "Your role does not allow you to see this." : "Could not load this. Refresh to try again.");
    }
  }

  const REASONS = {
    GROUP_MANAGER_ROLE_DENIED: "Only a manager can do this.",
    GROUP_SCOPE_DENIED: "This page can only change its own department.",
    GROUP_NOT_FOUND: "That group does not exist. Create it first.",
    GROUP_MEMBER_OFFBOARDED: "That person was deactivated and cannot be added again.",
    ENTITLEMENT_MANAGER_ROLE_DENIED: "Only a manager of this department can do this.",
    ENTITLEMENT_MISSION_NOT_FOUND: "That mission has no revision in this department.",
    HOLD_AUDITOR_ROLE_DENIED: "Only an auditor of that scope can do this.",
    HOLD_RELEASE_NOT_INDEPENDENT: "A hold must be released by a different auditor from the one who placed it.",
    HOLD_ALREADY_RELEASED: "That hold was already released.",
    HOLD_NOT_FOUND: "That hold does not exist.",
    RESIDENCY_ADMIN_ROLE_DENIED: "Only an organisation admin can change this.",
    RESIDENCY_REQUEST_INVALID: "That value is not allowed.",
  };

  // One place for every change. It only reports success when the server confirms it, and says so plainly
  // when the outcome is refused or uncertain.
  async function change(statusId, path, body) {
    const status = $(statusId);
    try {
      const r = await call(path, "POST", body);
      if (r.status === 401) {
        const needsStepUp = r.data && r.data.error === "fresh_session_required";
        status.textContent = needsStepUp ? "Confirm it is you, then make the change again." : "Your session ended. Sign in again, then make the change again.";
        status.append(" ", h("a", { href: needsStepUp ? STEP_UP : "/", text: needsStepUp ? "Confirm it is you" : "Sign in" }));
        return null;
      }
      if (!r.ok) {
        const code = r.data && typeof r.data.code === "string" ? r.data.code : "";
        status.textContent = "Not changed. " + (REASONS[code] || (r.status === 403 ? "You are not allowed to do this." : r.status === 400 ? "Check the values and try again." : "It was refused or the result is uncertain. Refresh and check before trying again."));
        return null;
      }
      if (!r.data || r.data.changed !== true || r.data.executionEnabled !== false) throw new Error("unverified");
      return r.data;
    } catch (_) {
      status.textContent = "The result is uncertain. Refresh and check before trying again.";
      return null;
    }
  }
  const reconciled = r => {
    if (!r || !r.reconciled) return "Done.";
    const c = r.reconciled;
    const kept = Array.isArray(c.conflicts) ? c.conflicts.length : 0;
    return "Done. " + c.added + " added, " + c.removed + " removed" + (kept ? ", " + kept + " left unchanged because they already hold a different role or were deactivated." : ".");
  };

  // ---------- forms that ask twice before changing who may do what ----------
  // First press arms the button and says what will happen; pressing it again does it. Editing any field,
  // or waiting, disarms it.
  function guardedForm(form, { describe, needsConfirm, run }) {
    const statusId = form.dataset.status;
    let armed = null, timer = 0;
    const label = new Map();
    const disarm = () => {
      clearTimeout(timer);
      if (armed) { armed.textContent = label.get(armed); armed = null; say(statusId, ""); }
    };
    form.addEventListener("input", disarm);
    form.addEventListener("change", disarm);
    form.addEventListener("submit", async event => {
      event.preventDefault();
      const button = event.submitter || form.querySelector('button[type="submit"]');
      if (!form.reportValidity()) return;
      const values = Object.fromEntries(new FormData(form));
      const ask = needsConfirm ? needsConfirm(button, values) : true;
      if (ask && armed !== button) {
        disarm();
        label.set(button, button.textContent);
        armed = button;
        button.textContent = "Confirm: " + button.textContent.toLowerCase();
        say(statusId, describe(button, values) + " Press the button again to confirm, or edit a field to cancel.");
        timer = setTimeout(disarm, 12000);
        return;
      }
      const wasArmed = armed;
      disarm();
      const buttons = form.querySelectorAll("button");
      buttons.forEach(b => { b.disabled = true; });
      try {
        say(statusId, "Working…");
        await run(button, values);
      } finally {
        buttons.forEach(b => { b.disabled = false; });
        if (wasArmed) wasArmed.textContent = label.get(wasArmed) || wasArmed.textContent;
      }
    });
  }

  // ---------- paged lists ----------
  function pager({ name, path, key, cursor, table, first }) {
    const next = $(name + "-next");
    let after = first;
    async function load(reset) {
      if (reset) after = first;
      next.hidden = true;
      say(name + "-status", "Loading…");
      await guard(name + "-status", async () => {
        const base = typeof path === "function" ? path() : path;
        const sep = base.endsWith("?") ? "" : "&";
        const data = await read(base + sep + "limit=" + LIMIT + "&after=" + encodeURIComponent(after));
        const rows = data[key];
        if (!Array.isArray(rows)) throw new Error("invalid");
        if (reset) table.set(rows); else table.add(rows);
        say(name + "-status", table.count() ? "" : "Nothing here for your scope yet.");
        const meta = $(name + "-meta");
        if (meta) meta.textContent = table.count() + " shown";
        if (rows.length === LIMIT) {
          after = String(rows[rows.length - 1][cursor]);
          next.hidden = false;
        }
      });
    }
    next.addEventListener("click", () => load(false));
    return { load: () => load(true) };
  }

  const missionColumns = [
    { label: "Mission", key: "mission", cls: "c-table__mono" },
    { label: "Revision", key: "revision", cls: "c-table__num" },
    { label: "Contract digest", cls: "c-table__secondary", render: r => shortRef(r.contractDigest) },
    { label: "State", render: r => stateWord(r.state, r.state === "published" ? "ok" : r.state === "draft" ? "info" : "warn") },
  ];

  // ---------- Work ----------
  const tasksTable = makeTable("tasks-table", "Assignments", [
    { label: "Task", key: "task", cls: "c-table__mono" },
    { label: "State", key: "state" },
    { label: "Agent", key: "agent", cls: "c-table__secondary" },
    { label: "Epoch", key: "epoch", cls: "c-table__num c-table__optional" },
    { label: "Expires", cls: "c-table__optional", render: r => when(r.expires) },
  ], "No assignments for your scope yet.");
  const tasks = pager({ name: "tasks", path: "/cloud/organisation/tasks?", key: "tasks", cursor: "task", table: tasksTable, first: "" });
  const missionsTable = makeTable("missions-table", "Published missions", missionColumns, "No missions are published in this department yet.");
  const missions = pager({ name: "missions", path: "/cloud/organisation/missions?", key: "missions", cursor: "mission", table: missionsTable, first: "" });

  // ---------- People and groups ----------
  const groupsTable = makeTable("groups-table", "Groups", [
    { label: "Group", key: "groupId", cls: "c-table__mono" },
    { label: "Name", key: "displayName" },
    { label: "Members", key: "members", cls: "c-table__num" },
    { label: "Roles it gives", render: r => {
      const own = (r.bindings || []).filter(b => b[0] === scope.department);
      const other = (r.bindings || []).length - own.length;
      const text = own.map(b => b[1]).join(", ");
      return text ? text + (other ? " (and " + other + " elsewhere)" : "") : (other ? "None here (" + other + " elsewhere)" : "None");
    } },
  ], "No groups yet. Create one, or let your directory push them.");
  async function loadGroups() {
    say("groups-status", "Loading…");
    await guard("groups-status", async () => {
      const data = await read("/cloud/organisation/groups");
      if (!Array.isArray(data.groups)) throw new Error("invalid");
      groupsTable.set(data.groups);
      $("groups-meta").textContent = data.groups.length + " groups";
      $("group-ids").replaceChildren(...data.groups.map(g => h("option", { value: g.groupId })));
      say("groups-status", "");
    });
  }
  const membersTable = makeTable("members-table", "People in this department", [
    { label: "Reference", render: r => h("span", { class: "o-cluster" },
      mono(r.principal),
      h("button", { class: "c-button c-button--sm c-button--quiet", type: "button", "aria-label": "Copy reference " + String(r.principal).slice(0, 8), text: "Copy" })) },
    { label: "Role", render: r => stateWord(r.role, r.role === "manager" ? "info" : "ok") },
  ], "Nobody else is enrolled in this department.");
  $("members-table").addEventListener("click", async event => {
    const button = event.target.closest("button");
    if (!button) return;
    const ref = button.parentElement.querySelector("code").title;
    try {
      await navigator.clipboard.writeText(ref);
      say("members-status", "Reference copied.");
    } catch (_) {
      say("members-status", "Could not copy. Select the reference and copy it by hand.");
    }
  });
  const members = pager({ name: "members", path: "/cloud/organisation/members?", key: "members", cursor: "principal", table: membersTable, first: "" });
  async function loadPeople() {
    await Promise.all([loadGroups(), members.load()]);
  }
  function wirePeople() {
    $("bind-dept").textContent = scope.department;
    const refresh = () => Promise.all([loadGroups(), members.load()]);
    $("group-form").addEventListener("submit", async event => {
      event.preventDefault();
      const form = event.currentTarget;
      if (!form.reportValidity()) return;
      const v = Object.fromEntries(new FormData(form));
      say("group-form-status", "Working…");
      const r = await change("group-form-status", "/cloud/organisation/groupAdmin", { action: "upsert", group: v.group, displayName: v.displayName });
      if (r) { say("group-form-status", "Group saved."); await loadGroups(); }
    });
    guardedForm($("member-form"), {
      describe: (b, v) => b.value === "add"
        ? "This adds that person to " + v.group + ". If the group gives a role, they hold it straight away."
        : "This removes that person from " + v.group + ". A role only this group gave them is taken away.",
      run: async (b, v) => {
        const r = await change("member-form-status", "/cloud/organisation/groupAdmin", { action: "member", group: v.group, principal: v.principal, present: b.value === "add" });
        if (r) { say("member-form-status", reconciled(r)); await refresh(); }
      },
    });
    guardedForm($("bind-form"), {
      describe: (b, v) => b.value === "bind"
        ? "Everyone in " + v.group + " will hold the " + v.role + " role in " + scope.department + "."
        : "People who only have a role in " + scope.department + " because of " + v.group + " will lose it.",
      run: async (b, v) => {
        const body = b.value === "bind"
          ? { action: "bind", group: v.group, department: scope.department, role: v.role }
          : { action: "unbind", group: v.group, department: scope.department };
        const r = await change("bind-form-status", "/cloud/organisation/groupAdmin", body);
        if (r) { say("bind-form-status", reconciled(r)); await refresh(); }
      },
    });
  }

  // ---------- Missions ----------
  const missionAdminTable = makeTable("missionAdmin-table", "Mission revisions", missionColumns, "No revisions yet.");
  const missionAdmin = pager({ name: "missionAdmin", path: "/cloud/organisation/missionAdmin?", key: "missionAdmin", cursor: "mission", table: missionAdminTable, first: "" });
  function wireMissions() {
    const action = $("mission-action");
    action.replaceChildren(...(scope.role === "manager" ? ["draft", "retire"] : ["publish"]).map(v => h("option", { value: v, text: v })));
    $("mission-form").addEventListener("submit", async event => {
      event.preventDefault();
      const form = event.currentTarget;
      if (!form.reportValidity()) return;
      const v = Object.fromEntries(new FormData(form));
      const submit = form.querySelector('button[type="submit"]');
      submit.disabled = true;
      say("mission-change-status", "Working…");
      try {
        const r = await change("mission-change-status", "/cloud/organisation/missionAdmin", { mission: v.mission, revision: Number(v.revision), contractDigest: v.contractDigest, action: v.action });
        if (r) {
          say("mission-change-status", "Change committed.");
          await missionAdmin.load();
          await missions.load();
        }
      } finally {
        submit.disabled = false;
      }
    });
    if (scope.role !== "manager") return;
    const form = $("entitle-form");
    form.hidden = false;
    guardedForm(form, {
      needsConfirm: b => b.value !== "list",
      describe: (b, v) => b.value === "allow"
        ? "Once " + v.group + " is allowed, only members of an allowed group can request " + v.mission + "."
        : "Members of " + v.group + " will no longer be able to request " + v.mission + " through this group.",
      run: async (b, v) => {
        if (b.value !== "list" && !v.group) { say("entitle-status", "Enter a group identifier."); return; }
        if (b.value !== "list") {
          const r = await change("entitle-status", "/cloud/organisation/entitlements", { mission: v.mission, group: v.group, allow: b.value === "allow" });
          if (!r) return;
          say("entitle-status", "Done.");
        } else {
          say("entitle-status", "");
        }
        await guard("entitle-status", async () => {
          const data = await read("/cloud/organisation/entitlements?mission=" + encodeURIComponent(v.mission));
          const groups = Array.isArray(data.groups) ? data.groups : [];
          say("entitle-list", groups.length
            ? "Groups allowed to request " + v.mission + ": " + groups.join(", ") + "."
            : "No group is set for " + v.mission + ", so it is open to this department’s operators and supervisors.");
        });
      },
    });
  }

  // ---------- Audit and holds ----------
  const eventsTable = makeTable("events-table", "Events", [
    { label: "Sequence", key: "sequence", cls: "c-table__num" },
    { label: "Time", render: r => when(r.at) },
    { label: "Department", key: "department", cls: "c-table__mono c-table__secondary" },
    { label: "Task", key: "task", cls: "c-table__mono" },
    { label: "Person", cls: "c-table__optional", render: r => shortRef(r.actor) },
    { label: "Action", key: "action" },
    { label: "Epoch", key: "epoch", cls: "c-table__num c-table__optional" },
  ], "No events match.");
  let filters = {};
  let exportAfter = 0;
  function dayStart(value) { return Math.floor(Date.parse(value + "T00:00:00Z") / 1000); }
  function readFilters() {
    const v = Object.fromEntries(new FormData($("audit-form")));
    const out = {};
    for (const k of ["department", "task", "action", "actor"]) if (v[k]) out[k] = v[k];
    if (v.from) out.from = dayStart(v.from);
    if (v.to) out.to = dayStart(v.to) + 86400;
    if (out.from !== undefined && out.to !== undefined && out.from >= out.to) return null;
    return out;
  }
  const audit = pager({ name: "events", path: () => "/cloud/organisation/audit?" + new URLSearchParams(filters).toString(), key: "events", cursor: "sequence", table: eventsTable, first: "0" });
  const holdsTable = makeTable("holds-table", "Legal holds", [
    { label: "Hold", key: "holdId", cls: "c-table__num" },
    { label: "Covers", render: r => r.kind === "tenant" ? "Whole organisation" : r.kind + " " + r.scope },
    { label: "Reason", key: "reason" },
    { label: "Placed by", cls: "c-table__optional", render: r => shortRef(r.placedBy) },
    { label: "Placed", cls: "c-table__secondary", render: r => when(r.placedAt) },
    { label: "State", render: r => r.releasedAt ? stateWord("Released", "info") : stateWord("Active", "warn") },
    { label: "Action", render: r => r.releasedAt ? "" : h("button", { class: "c-button c-button--sm", type: "button", "data-hold": r.holdId, text: "Release" }) },
  ], "No holds.");
  const exportsTable = makeTable("exports-table", "Exports", [
    { label: "Time", render: r => when(r.at) },
    { label: "By", render: r => shortRef(r.actor) },
    { label: "Events", key: "count", cls: "c-table__num" },
    { label: "Fingerprint", cls: "c-table__secondary", render: r => shortRef(r.digest) },
  ], "Nothing has been exported.");
  const purgesTable = makeTable("purges-table", "Erasure evidence", [
    { label: "Time", render: r => when(r.at) },
    { label: "Older than", cls: "c-table__secondary", render: r => when(r.cutoff) },
    { label: "Deleted", key: "deleted", cls: "c-table__num" },
    { label: "Kept (hold)", key: "heldSkipped", cls: "c-table__num" },
    { label: "Fingerprint", cls: "c-table__optional", render: r => shortRef(r.digest) },
  ], "Nothing has been purged.");
  const missionHistoryTable = makeTable("missionHistory-table", "Mission lifecycle history", [
    { label: "Sequence", key: "sequence", cls: "c-table__num" },
    { label: "Mission", key: "mission", cls: "c-table__mono" },
    { label: "Revision", key: "revision", cls: "c-table__num" },
    { label: "Action", key: "action" },
    { label: "Person", cls: "c-table__optional", render: r => shortRef(r.actor) },
    { label: "Digest", cls: "c-table__secondary", render: r => shortRef(r.contractDigest) },
    { label: "Time", cls: "c-table__optional", render: r => when(r.recordedAt) },
  ], "No mission events.");
  const missionHistory = pager({ name: "missionHistory", path: "/cloud/organisation/missionHistory?", key: "missionHistory", cursor: "sequence", table: missionHistoryTable, first: "0" });
  async function loadControls() {
    await guard("holds-status", async () => {
      const data = await read("/cloud/organisation/auditControls");
      const fill = (table, rows, meta, none) => {
        if (Array.isArray(rows)) { table.set(rows); $(meta).textContent = rows.length + " recorded"; } else { table.set([]); $(meta).textContent = none; }
      };
      fill(holdsTable, data.holds, "holds-meta", "Not visible to your role");
      fill(exportsTable, data.exports, "exports-meta", "Not visible to your role");
      fill(purgesTable, data.purges, "purges-meta", "Not visible to your role");
      say("holds-status", "");
    });
  }
  async function loadAudit() {
    filters = readFilters() || {};
    exportAfter = 0;
    $("audit-export").textContent = "Export matching events";
    say("export-status", "");
    await Promise.all([audit.load(), loadControls(), missionHistory.load()]);
  }
  function wireAudit() {
    $("audit-form").addEventListener("submit", async event => {
      event.preventDefault();
      if (!event.currentTarget.reportValidity()) return;
      if (!readFilters()) { say("events-status", "The start date must be before the end date."); return; }
      await loadAudit();
    });
    $("audit-export").addEventListener("click", async () => {
      const button = $("audit-export");
      const f = readFilters();
      if (!f) { say("export-status", "The start date must be before the end date."); return; }
      button.disabled = true;
      say("export-status", "Exporting…");
      try {
        const r = await call("/cloud/organisation/auditExport", "POST", Object.assign({ after: exportAfter, limit: 500 }, f));
        if (r.status === 401) {
          say("export-status", "Confirm it is you, then export again.");
          $("export-status").append(" ", h("a", { href: STEP_UP, text: "Confirm it is you" }));
          return;
        }
        const d = r.data;
        if (!r.ok || !d || d.signed !== false || !Array.isArray(d.events) || (scope && d.tenant !== scope.tenant)) throw new Error("unexpected");
        const url = URL.createObjectURL(new Blob([JSON.stringify(d, null, 2)], { type: "application/json" }));
        const link = h("a", { href: url, download: "jani-audit-export.json" });
        document.body.append(link);
        link.click();
        link.remove();
        setTimeout(() => URL.revokeObjectURL(url), 1000);
        exportAfter = Number(d.nextAfter) || 0;
        const more = exportAfter > 0;
        button.textContent = more ? "Export next page" : "Export matching events";
        say("export-status", "Exported " + d.events.length + " events. The file is not signed; its fingerprint is " + String(d.digest).slice(0, 12) + "…. " + (more ? "More events match: export again for the next page." : "That was the last page."));
        if (!more) exportAfter = 0;
        await loadControls();
      } catch (_) {
        say("export-status", "The export did not complete. Refresh and try again.");
      } finally {
        button.disabled = false;
      }
    });
    guardedForm($("hold-form"), {
      describe: (b, v) => "This freezes " + (v.scope === "tenant" ? "every event in the organisation" : "events for " + v.scope + " " + v.target) + " against deletion until a different auditor releases it.",
      run: async (b, v) => {
        if (v.scope !== "tenant" && !v.target) { say("hold-form-status", "Enter the " + v.scope + " identifier."); return; }
        const body = { action: "place", scope: v.scope, reason: v.reason };
        if (v.scope !== "tenant") body.target = v.target;
        const r = await change("hold-form-status", "/cloud/organisation/holds", body);
        if (r) { say("hold-form-status", "Hold " + r.holdId + " placed."); await loadControls(); }
      },
    });
    // Releasing is also a two-step press, on the row's own button.
    let armedRelease = null, releaseTimer = 0;
    $("holds-table").addEventListener("click", async event => {
      const button = event.target.closest("button[data-hold]");
      if (!button) return;
      if (armedRelease !== button) {
        if (armedRelease) armedRelease.textContent = "Release";
        armedRelease = button;
        button.textContent = "Confirm release";
        say("holds-status", "Releasing hold " + button.dataset.hold + " lets a purge delete what it protects. Press again to confirm.");
        clearTimeout(releaseTimer);
        releaseTimer = setTimeout(() => { button.textContent = "Release"; armedRelease = null; say("holds-status", ""); }, 12000);
        return;
      }
      clearTimeout(releaseTimer);
      armedRelease = null;
      button.disabled = true;
      say("holds-status", "Working…");
      const r = await change("holds-status", "/cloud/organisation/holds", { action: "release", holdId: Number(button.dataset.hold) });
      if (r) { say("holds-status", "Hold " + button.dataset.hold + " released."); await loadControls(); } else { button.disabled = false; button.textContent = "Release"; }
    });
  }

  // ---------- Usage ----------
  const deptUsageColumns = [
    { label: "Charged (USD)", cls: "c-table__num", render: r => h("span", { title: r.chargedMicro + " micro-USD", text: usd(r.chargedMicro) }) },
    { label: "On hold (USD)", cls: "c-table__num", render: r => usd(r.heldMicro) },
    { label: "Entries", key: "entries", cls: "c-table__num" },
    { label: "Over their hold", key: "overruns", cls: "c-table__num" },
  ];
  const usageDept = makeTable("usage-dept-table", "Usage by department", [{ label: "Department", key: "subject", cls: "c-table__mono" }, ...deptUsageColumns], "No usage recorded in this period.");
  const usagePeople = makeTable("usage-people-table", "Usage by person", [{ label: "Person", render: r => shortRef(r.subject) }, ...deptUsageColumns], "No usage recorded in this period.");
  let usageDays = 30;
  async function loadUsage() {
    say("usage-status", "Loading…");
    await guard("usage-status", async () => {
      const to = Math.floor(Date.now() / 1000);
      const from = to - usageDays * 86400;
      const data = await read("/cloud/organisation/usage?from=" + from + "&to=" + to + "&department=" + encodeURIComponent(scope.department));
      if (!Array.isArray(data.byDepartment)) throw new Error("invalid");
      usageDept.set(data.byDepartment);
      usagePeople.set(Array.isArray(data.byPrincipal) ? data.byPrincipal : []);
      const total = data.organisationTotal;
      $("usage-total").hidden = !total;
      if (total) {
        say("usage-total-charged", "USD " + usd(total.chargedMicro));
        say("usage-total-held", "USD " + usd(total.heldMicro));
        say("usage-total-entries", String(total.entries));
        say("usage-total-overruns", String(total.overruns));
      }
      $("usage-meta").textContent = "Last " + usageDays + " days";
      const any = data.byDepartment.some(r => r.entries > 0);
      say("usage-status", any ? (total ? "" : "The organisation total needs authority over every department.")
        : "Nothing recorded. The agent does not reserve against these limits yet, so this stays empty until it does.");
    });
  }
  function wireUsage() {
    for (const chip of document.querySelectorAll("[data-days]")) {
      chip.addEventListener("click", () => {
        usageDays = Number(chip.dataset.days);
        for (const c of document.querySelectorAll("[data-days]")) c.setAttribute("aria-pressed", String(c === chip));
        loadUsage();
      });
    }
  }

  // ---------- Residency and retention ----------
  const historyTable = makeTable("settings-history-table", "Change history", [
    { label: "Time", render: r => when(r.at) },
    { label: "By", render: r => shortRef(r.actor) },
    { label: "Setting", key: "field" },
    { label: "Was", render: r => r.old ?? "not set" },
    { label: "Now", render: r => r.new ?? "not set" },
  ], "No changes yet.");
  async function loadSettings() {
    say("settings-status", "Loading…");
    await guard("settings-status", async () => {
      const s = await read("/cloud/organisation/settings");
      $("settings-kv").replaceChildren(
        ...[
          ["Region for this organisation", s.region || "Not set"],
          ["Region the deployment is attested to", s.storeRegion || "Not attested"],
          ["Keep events for", s.retentionDays ? s.retentionDays + " days" : "Not set, so nothing is purged"],
        ].flatMap(([k, v]) => [h("dt", { class: "c-kv__key", text: k }), h("dd", { class: "c-kv__value", text: v })]));
      $("settings-mismatch").hidden = !s.residencyMismatch;
      if (s.residencyMismatch) {
        say("settings-mismatch-text", "This organisation is set to " + s.region + " but the deployment is attested to " + (s.storeRegion || "no region") + ". New work is refused until they match.");
      }
      $("settings-forms").hidden = !s.isOrgAdmin;
      $("settings-readonly").hidden = s.isOrgAdmin;
      $("settings-history-panel").hidden = !s.isOrgAdmin;
      if (s.isOrgAdmin) {
        historyTable.set(Array.isArray(s.history) ? s.history : []);
        $("settings-history-meta").textContent = (s.history || []).length + " changes";
        $("region-value").value = s.region || "";
        $("retention-value").value = s.retentionDays || "";
      }
      say("settings-status", "");
    });
  }
  function wireSettings() {
    guardedForm($("region-form"), {
      describe: (b, v) => b.value === "set"
        ? "New work is refused unless the deployment is attested to " + v.value + "."
        : "The organisation will have no region and will not be held to one.",
      needsConfirm: () => true,
      run: async (b, v) => {
        if (b.value === "set" && !v.value) { say("region-form-status", "Enter a region."); return; }
        const r = await change("region-form-status", "/cloud/organisation/settings", { field: "region", value: b.value === "set" ? v.value : null });
        if (r) { say("region-form-status", "Region saved."); await loadSettings(); }
      },
    });
    guardedForm($("retention-form"), {
      describe: (b, v) => b.value === "set"
        ? "Events older than " + v.value + " days become eligible for deletion the next time an operator runs a purge. Holds still win."
        : "Nothing will be eligible for deletion.",
      needsConfirm: () => true,
      run: async (b, v) => {
        const days = Number(v.value);
        if (b.value === "set" && !(Number.isInteger(days) && days >= 1 && days <= 3650)) { say("retention-form-status", "Enter a whole number of days from 1 to 3650."); return; }
        const r = await change("retention-form-status", "/cloud/organisation/settings", { field: "retentionDays", value: b.value === "set" ? days : null });
        if (r) { say("retention-form-status", "Retention saved."); await loadSettings(); }
      },
    });
  }

  // ---------- Tabs ----------
  const TABS = {
    work: { roles: null, load: () => Promise.all([tasks.load(), missions.load()]) },
    people: { roles: ["manager"], load: loadPeople },
    missions: { roles: ["manager", "reviewer"], load: () => missionAdmin.load() },
    audit: { roles: ["auditor"], load: loadAudit },
    usage: { roles: ["manager", "auditor"], load: loadUsage },
    settings: { roles: null, load: loadSettings },
  };
  const loaded = new Set();
  let order = [];
  function select(name, focus) {
    for (const id of order) {
      const tab = $("tab-" + id);
      const on = id === name;
      tab.setAttribute("aria-selected", String(on));
      tab.tabIndex = on ? 0 : -1;
      $("panel-" + id).hidden = !on;
    }
    if (focus) $("tab-" + name).focus();
    if (history.replaceState) history.replaceState(null, "", "#" + name);
    if (!loaded.has(name)) { loaded.add(name); TABS[name].load(); }
  }
  function configureTabs() {
    order = Object.keys(TABS).filter(id => !TABS[id].roles || TABS[id].roles.includes(scope.role));
    for (const id of Object.keys(TABS)) {
      const tab = $("tab-" + id);
      tab.hidden = !order.includes(id);
      if (order.includes(id)) tab.addEventListener("click", () => select(id, false));
    }
    $("tabs").addEventListener("keydown", event => {
      const current = order.indexOf(document.activeElement && document.activeElement.dataset ? document.activeElement.dataset.tab : "");
      if (current < 0) return;
      const target = { ArrowRight: current + 1, ArrowLeft: current - 1, Home: 0, End: order.length - 1 }[event.key];
      if (target === undefined) return;
      event.preventDefault();
      select(order[(target + order.length) % order.length], true);
    });
    const wanted = location.hash.slice(1);
    select(order.includes(wanted) ? wanted : order[0], false);
  }

  async function start() {
    try {
      const r = await call("/cloud/organisation");
      if (!r.ok || !r.data || r.data.executionEnabled !== false) throw new Error("unavailable");
      scope = r.data;
      say("scope-org", scope.tenant);
      say("scope-dept", scope.department);
      say("scope-role", scope.role);
      $("scope").hidden = false;
      say("status", "Live data from your organisation’s record. No execution privileges.");
      if (scope.role === "manager") wirePeople();
      if (scope.role === "manager" || scope.role === "reviewer") wireMissions();
      if (scope.role === "auditor") wireAudit();
      if (scope.role === "manager" || scope.role === "auditor") wireUsage();
      wireSettings();
      configureTabs();
    } catch (_) {
      lock("Access unavailable. Refresh to recheck access.");
    }
  }
  start();
})();
