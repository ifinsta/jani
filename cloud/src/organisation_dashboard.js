"use strict";
(() => {
  const get = id => document.getElementById(id);
  const limit = 50;
  let scope;
  const clear = () => {
    get("scope").hidden = true;
    get("identity").textContent = "";
    for (const name of ["tasks", "members", "events", "missions"]) {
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
  async function page(name, fields, cursorKey, after = "") {
    const button = get(name + "-next");
    button.hidden = true;
    get(name).replaceChildren();
    try {
      const data = await read("/cloud/organisation/" + name + "?limit=" + limit + "&after=" + encodeURIComponent(after === "" && name === "events" ? "0" : after));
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
      } else if (scope.role === "auditor") {
        get("audit").hidden = false;
        await page("events", ["sequence", "task", "actor", "action", "epoch", "at"], "sequence");
      }
    } catch (error) {
      clear();
      get("status").textContent = "Access unavailable. Refresh to recheck access.";
    }
  }
  start();
})();
