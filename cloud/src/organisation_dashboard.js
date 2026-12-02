"use strict";
(() => {
  const get = id => document.getElementById(id);
  const limit = 50;
  let scope;
  let auditFilter = {task:"", action:""};
  let auditCursor = "0";
  const clear = () => {
    get("scope").hidden = true;
    get("identity").textContent = "";
    for (const name of ["tasks", "members", "events", "missions", "missionAdmin", "missionHistory"]) {
      get(name).replaceChildren();
      get(name + "-next").hidden = true;
    }
  };
  async function read(path) {
    const response = await fetch(path, {credentials: "same-origin", cache: "no-store", redirect: "error"});
    if (!response.ok) throw new Error("Request unavailable (" + response.status + ")");
    const data = await response.json();
    if (data.executionEnabled !== false) throw new Error("Unexpected management profile");
    if (scope && (data.tenant !== scope.tenant || data.department !== scope.department)) {
      throw new Error("Unexpected scope");
    }
    return data;
  }
  function pagePath(name, after) {
    const query = new URLSearchParams({limit:String(limit),after:after === "" && (name === "events" || name === "missionHistory") ? "0" : after});
    if (name === "events") {
      query.set("task",auditFilter.task);
      query.set("action",auditFilter.action);
    }
    return "/cloud/organisation/" + name + "?" + query.toString();
  }
  async function page(name, fields, cursorKey, after = "") {
    const button = get(name + "-next");
    button.hidden = true;
    get(name).replaceChildren();
    try {
      if (name === "events") auditCursor = after || "0";
      const data = await read(pagePath(name,after));
      const rows = data[name];
      if (!Array.isArray(rows)) throw new Error("Invalid response");
      for (const row of rows) {
        const tr = document.createElement("tr");
        for (const key of fields) {
          const td = document.createElement("td");
          td.textContent = String(row[key] ?? "");
          tr.append(td);
        }
        get(name).append(tr);
      }
      get(name + "-status").textContent = rows.length ? rows.length + " records on this page" : "No records in this scope";
      if (rows.length === limit) {
        button.hidden = false;
        button.onclick = () => page(name, fields, cursorKey, String(rows[rows.length - 1][cursorKey]));
      }
    } catch (error) {
      clear();
      get("status").textContent = "Management data unavailable. Refresh to recheck access.";
    }
  }
  function configureAudit() {
    const form = get("audit-filter");
    form.addEventListener("submit", async event => {
      event.preventDefault();
      auditFilter = Object.fromEntries(new FormData(form));
      await page("events", ["sequence","task","actor","action","epoch","at"],"sequence");
    });
    get("audit-export").addEventListener("click", async () => {
      const button = get("audit-export");
      button.disabled = true;
      try {
        const data = await read(pagePath("events",auditCursor));
        if (data.signed !== false || data.scope !== "dispatch_metadata_page" || !Array.isArray(data.events)) throw new Error("Unexpected export");
        const url = URL.createObjectURL(new Blob([JSON.stringify(data,null,2)],{type:"application/json"}));
        const link = document.createElement("a");
        link.href = url;
        link.download = "jani-dispatch-page.json";
        document.body.append(link);
        link.click();
        link.remove();
        setTimeout(()=>URL.revokeObjectURL(url),1000);
      } catch (_) {
        clear();
        get("status").textContent = "Export unavailable. Refresh to recheck access.";
      } finally {
        button.disabled = false;
      }
    });
  }
  function configureMissionForm() {
    const form = get("mission-form");
    const action = get("mission-action");
    for (const value of scope.role === "manager" ? ["draft","retire"] : ["publish"]) {
      const option = document.createElement("option");
      option.value = value;
      option.textContent = value;
      action.append(option);
    }
    form.addEventListener("submit", async event => {
      event.preventDefault();
      const status = get("mission-change-status");
      const body = Object.fromEntries(new FormData(form));
      body.revision = Number(body.revision);
      const submit = form.querySelector('button[type="submit"]');
      submit.disabled = true;
      try {
        const response = await fetch("/cloud/organisation/missionAdmin", {
          method:"POST", credentials:"same-origin", cache:"no-store", redirect:"error",
          headers:{"content-type":"application/json","x-ifinsta-auth":"1"}, body:JSON.stringify(body)
        });
        if (response.status === 401) {
          status.textContent = "Sign in again with step-up, then confirm the change manually.";
          const link = document.createElement("a");
          link.href = "/auth/ifinsta/login?intent=step_up&acr=urn%3Aifinsta%3Aacr%3A2&max_age=300&return_to=%2F";
          link.textContent = "Step up";
          status.append(" ",link);
          return;
        }
        if (!response.ok) throw new Error("Refused or uncertain");
        const result = await response.json();
        if (result.changed !== true || result.executionEnabled !== false) throw new Error("Unverified result");
        status.textContent = "Change committed.";
        await page("missionAdmin",["mission","revision","contractDigest","state"],"mission");
        if (!get("scope").hidden) await page("missions",["mission","revision","contractDigest","state"],"mission");
      } catch (_) {
        status.textContent = "Change refused or uncertain. Refresh and reconcile before retrying.";
      } finally {
        submit.disabled = false;
      }
    });
  }
  async function start() {
    try {
      scope = await read("/cloud/organisation");
      get("identity").textContent = scope.tenant + " / " + scope.department + " — " + scope.role;
      get("scope").hidden = false;
      get("status").textContent = "Live authorised data; no execution privileges.";
      await page("tasks", ["task", "state", "agent", "epoch", "expires"], "task");
      if (get("scope").hidden) return;
      await page("missions", ["mission", "revision", "contractDigest", "state"], "mission");
      if (get("scope").hidden) return;
      if (scope.role === "manager") {
        get("directory").hidden = false;
        await page("members", ["principal", "role"], "principal");
      }
      if (get("scope").hidden) return;
      if (scope.role === "manager" || scope.role === "reviewer") {
        get("mission-admin").hidden = false;
        configureMissionForm();
        await page("missionAdmin",["mission","revision","contractDigest","state"],"mission");
      } else if (scope.role === "auditor") {
        get("audit").hidden = false;
        configureAudit();
        await page("events", ["sequence", "task", "actor", "action", "epoch", "at"], "sequence");
        if (!get("scope").hidden) {
          get("mission-audit").hidden = false;
          await page("missionHistory",["sequence","mission","revision","contractDigest","actor","action","recordedAt"],"sequence");
        }
      }
    } catch (error) {
      clear();
      get("status").textContent = "Access unavailable. Refresh to recheck access.";
    }
  }
  start();
})();
