"use strict";

(() => {
  const token = location.hash.slice(1);
  history.replaceState(null, "", location.pathname);
  const $ = id => document.getElementById(id);
  const modal = document.querySelector("dialog");
  const form = modal.querySelector("form");
  let view, deadline, submit, working = false;
  const roles = {
    owner: "Offline owner", publisher: "Publisher", viewer: "Viewer",
    operator: "Operator", administrator: "Administrator"
  };
  const access = {
    viewer: "View device certificate counts and application summaries.",
    operator: "View the network, download or reject applications, and disable device API access.",
    administrator: "Operate the network, manage team access and read the audit log."
  };
  const hasLocalState = () => view.role === "owner" || view.role === "publisher";
  const canInspect = () => view.organization && view.remote?.current &&
    (view.role === "administrator" || view.role === "publisher");
  const isViewer = () => view.role === "viewer";
  const sectionButtons = Array.from($("sections").querySelectorAll("button"));

  function element(tag, text, cls) {
    const e = document.createElement(tag);
    if (text != null) e.textContent = text;
    if (cls) e.className = cls;
    return e;
  }

  const paths = {
    device: "M3 4h18v13H3z M8 21h8 M12 17v4",
    network: "M9 2h6v6H9z M2 16h6v6H2z M16 16h6v6h-6z M5 16v-4h14v4 M12 8v4",
    signed: "M12 2l9 4v5q0 7-9 11Q3 18 3 11V6Z M8 12l3 3 5-6",
    clock: "M22 12a10 10 0 1 1-20 0 10 10 0 1 1 20 0 M12 6v6l4 2",
    refresh: "M21 3v6h-6 M3 21v-6h6 M4 9a8.5 8.5 0 0 1 14-4l3 4 M20 15a8.5 8.5 0 0 1-14 4l-3-4",
    add: "M12 4v16 M4 12h16",
    upload: "M12 16V3 M6 9l6-6 6 6 M3 15v6h18v-6",
    review: "M5 2h10l4 4v16H5Z M9 12l2 2 4-4",
    download: "M12 3v13 M6 10l6 6 6-6 M3 15v6h18v-6"
  };
  function icon(key) {
    const ns = "http://www.w3.org/2000/svg";
    const svg = document.createElementNS(ns, "svg");
    for (const [k, v] of Object.entries({viewBox: "0 0 24 24", fill: "none",
      stroke: "currentColor", "stroke-width": "1.8", "stroke-linecap": "round",
      "stroke-linejoin": "round", class: "icon", "aria-hidden": "true"})) svg.setAttribute(k, v);
    const path = document.createElementNS(ns, "path");
    path.setAttribute("d", paths[key]);
    svg.append(path);
    return svg;
  }
  function date(time) {
    return new Date(time * 1000).toLocaleString("en-GB", {
      day: "numeric", month: "short", hour: "2-digit", minute: "2-digit"
    });
  }

  async function api(action, data) {
    if (!token) throw Error("Open the full console URL printed in the terminal.");
    const opts = {mode: "same-origin", cache: "no-store", credentials: "omit", redirect: "error",
      headers: {Authorization: "Bearer " + token}};
    if (action) {
      opts.method = "POST";
      opts.headers["Content-Type"] = "application/json";
      opts.body = JSON.stringify({base: view.digest, ...data});
    }
    const response = await fetch("/api/admin" + (action ? "/" + action : ""), opts);
    if (response.status === 401) throw Error("Session unavailable. Restart the console and open the new URL.");
    if (!action && response.status === 403) {
      throw Error("Access denied. Verify your certificate and start a new console session if your role changed.");
    }
    const result = await response.json();
    if (!response.ok) throw Error(result.error);
    return result;
  }

  function alert(id, message) {
    $(id).textContent = message;
    $(id).hidden = !message;
  }

  async function run(fn) {
    if (working) return;
    working = true;
    alert("error", "");
    alert("alert", "");
    const controls = Array.from(document.querySelectorAll("button:enabled"));
    controls.forEach(b => b.disabled = true);
    try {
      await fn();
    } catch (e) {
      alert(modal.open ? "error" : "alert", e.message);
    } finally {
      working = false;
      controls.forEach(b => b.disabled = false);
    }
  }

  function button(label, fn, cls, key) {
    const b = element("button", label, cls);
    b.type = "button";
    if (key) b.prepend(icon(key));
    b.addEventListener("click", () => run(fn));
    return b;
  }
  function info(rows) {
    const dl = element("dl");
    for (const [label, value, id] of rows) {
      if (value == null) continue;
      const dd = element("dd", value, id || String(value).length >= 32 ? "mono" : "");
      if (id) dd.id = id;
      dl.append(element("dt", label), dd);
    }
    return dl;
  }
  function fact(key, title, value) {
    const e = element("div", null, "fact");
    const label = element("div");
    label.append(element("span", title), element("strong", value));
    e.append(icon(key), label);
    return e;
  }
  function group(...actions) {
    const div = element("div", null, "actions");
    div.append(...actions);
    return div;
  }
  function identity(name, detail) {
    const e = element("div", null, "identity");
    const text = element("div", name);
    if (detail) text.append(element("small", detail, "mono"));
    e.append(icon("device"), text);
    return e;
  }
  function table(headers, rows, empty) {
    if (!rows.length) return element("p", empty, "empty");
    const t = element("table");
    const head = t.createTHead().insertRow();
    for (const h of headers) head.append(element("th", h));
    const body = t.createTBody();
    for (const cells of rows) {
      const tr = body.insertRow();
      cells.forEach((content, i) => {
        const cell = tr.insertCell();
        cell.dataset.label = headers[i];
        cell.append(content);
      });
    }
    return t;
  }

  function certificateCount(c) {
    return element("span", c ? c.active + " active · " + c.disabled + " disabled" : "Unknown", "certificate-count");
  }

  function lastReport(node) {
    const cell = element("span", null, "report");
    if (!view.remote?.current) {
      cell.textContent = "Unavailable";
      return cell;
    }
    const report = view.receipts?.find(r => r.node === node);
    if (!report) {
      cell.textContent = "No report";
      return cell;
    }
    const status = (report.current ? "Current" : "Stale") + " · #" + report.generation;
    cell.append(element("span", status, report.current ? "badge" : "badge stale"),
      element("small", date(report.reported)), element("small", "Lease ends " + date(report.lease_expires)));
    return cell;
  }

  function apiControl(node, c) {
    const control = button("Disable API", () => disable(node), "remove");
    control.disabled = !c?.active || !view.remote?.current;
    return control;
  }

  // Delegated certificates see API metadata only. No local signature or
  // policy has been checked in this session.
  function renderCredentials(filter) {
    const headers = ["Device", "API certificates", "Last report"];
    if (!isViewer()) headers.push("Actions");
    const rows = view.credentials.filter(c => c.node.toLowerCase().includes(filter)).map(c => {
      const row = [identity(c.node), certificateCount(c), lastReport(c.node)];
      if (!isViewer()) row.push(group(apiControl({id: c.node}, c)));
      return row;
    });
    $("devices").replaceChildren(table(headers, rows, "No matching devices."));
  }

  function renderDevices() {
    const filter = $("filter").value.trim().toLowerCase();
    if (!hasLocalState()) return renderCredentials(filter);
    const owner = view.role === "owner";
    const headers = ["Device", "Groups", owner ? "Endpoint" : "API certificates"];
    if (view.organization && !owner) headers.push("Last report");
    headers.push("Actions");
    const rows = view.nodes.filter(n => [n.id, n.ip, ...n.groups].some(
      s => s.toLowerCase().includes(filter))).map(n => {
      const groups = element("span", n.groups.length ? null : "None");
      n.groups.forEach(g => groups.append(element("span", g, "tag")));
      const row = [identity(n.id, n.ip), groups];
      const inspect = button("Permissions", () => permissions(n));
      let action;
      if (owner) {
        row.push(element("span", n.endpoint || "Unassigned", "mono"));
        action = button("Revoke", () => revoke(n), "remove");
        action.disabled = view.nodes.length <= 2;
      } else {
        const c = view.remote?.current && view.credentials.find(c => c.node === n.id);
        row.push(certificateCount(c));
        if (view.organization) row.push(lastReport(n.id));
        action = apiControl(n, c);
      }
      row.push(group(inspect, action));
      return row;
    });
    $("devices").replaceChildren(table(headers, rows, "No matching devices. Try another filter."));
  }

  function renderQueue() {
    const headers = ["Applicant", "Generation", "Decision due"];
    if (!isViewer()) headers.push("Actions");
    const rows = view.pending.map(a => {
      const signed = (view.nodes || []).some(n => n.id === a.node) ||
        view.credentials.some(c => c.node === a.node);
      const row = [
        identity(a.node, "Request " + a.request_id.slice(0, 10)),
        signed ? "Activation pending" : "#" + a.generation +
          (a.generation !== view.remote.generation ? " · Earlier" : ""),
        date(a.expires)
      ];
      if (!isViewer()) {
        if (signed) {
          row.push(view.role === "publisher" ? group(button("Retry with signed files", publish, "", "upload"))
            : "Contact the publisher");
        } else if (view.remote?.current) {
          row.push(group(button("Download", () => download(a), "", "download"),
            button("Reject", () => reject(a), "remove")));
        } else {
          row.push("Check publication");
        }
      }
      return row;
    });
    $("pending").textContent = view.remote ? rows.length : "Unknown";
    $("applications").replaceChildren(table(headers, rows,
      view.remote ? "No applications are waiting for a decision." : "Application list unavailable."));
  }

  function selectSection(name) {
    for (const b of sectionButtons) {
      const id = b.getAttribute("aria-controls");
      $(id).hidden = id !== name;
      if (id === name) b.setAttribute("aria-current", "page");
      else b.removeAttribute("aria-current");
    }
    $("actions").hidden = name !== "membership";
  }

  function renderTeam() {
    const admin = view.role === "administrator";
    const headers = ["Certificate fingerprint (SHA-256)", "Role", "Status"];
    if (admin) headers.push("Actions");
    const active = view.admins.filter(m => m.active).length;
    $("team-count").textContent = active + " active";
    $("team-actions").replaceChildren();
    if (admin) {
      const add = button("Add access", () => editRole(), "primary", "add");
      add.disabled = active >= 64;
      $("team-actions").append(add);
    }
    $("team-note").textContent = admin ?
      "This network supports 64 active team certificates. Retirement permanently ends management access for that certificate." :
      "Only an administrator can change team access.";
    const rows = view.admins.map(member => {
      const self = member.fingerprint === view.actor;
      const cert = element("span", member.fingerprint, "mono print");
      if (self) cert.prepend(element("small", "Your certificate"));
      const row = [cert, element("span", roles[member.role], "tag"),
        element("span", member.active ? "Active" : "Retired", member.active ? "badge" : "tag")];
      if (admin) {
        row.push(self || !member.active ? "" : group(
          button("Change role", () => editRole(member)),
          button("Retire", () => reviewRole(member.fingerprint, member.role, null), "remove")));
      }
      return row;
    });
    $("admins").replaceChildren(table(headers, rows, "No team certificates have been assigned."));
  }

  function auditAction(action) {
    const labels = {
      "device.disable": "Disabled device API access",
      "application.reject": "Rejected application",
      "application.approve": "Approved application",
      "snapshot.publish": "Published generation",
      "role.retire": "Retired certificate"
    };
    if (Object.hasOwn(labels, action)) return labels[action];
    const [, operation, role] = /^role\.(grant|change)\.(viewer|operator|administrator)$/.exec(action) || [];
    if (role) return (operation === "grant" ? "Granted " : "Changed role to ") + roles[role];
    return action;
  }

  function renderAudit() {
    $("event-count").textContent = view.audit.length;
    const rows = view.audit.map(event => {
      const actor = element("div", roles[event.role] || event.role);
      actor.append(element("small", event.actor, "mono print"));
      const created = new Date(event.created * 1000);
      const time = element("time", created.toLocaleString("en-GB"));
      if (Number.isFinite(created.getTime())) time.dateTime = created.toISOString();
      const action = element("span", auditAction(event.action));
      action.title = event.action;
      return [time, actor, action, element("span", event.target, "mono print")];
    });
    $("audit").replaceChildren(table(["Time", "Actor", "Action", "Target"], rows, "No recent activity."));
  }

  function renderSections() {
    $("sections").hidden = !canInspect();
    if (!canInspect()) {
      selectSection("membership");
      for (const id of ["admins", "audit", "team-actions"]) $(id).replaceChildren();
      return;
    }
    if (!$("sections").querySelector("[aria-current]")) selectSection("membership");
    renderTeam();
    renderAudit();
  }

  function tick() {
    if (deadline == null) return;
    const left = Math.ceil((deadline - performance.now()) / 60000);
    $("timer").textContent = left > 0 ? "Session · " + left + " min left" : "Session expired";
    if (left <= 0) {
      deadline = null;
      $("content").hidden = true;
      if (modal.open && !working) modal.close();
      alert("alert", "Session expired. Restart the console to continue.");
    }
  }

  function renderSummary() {
    const owner = view.role === "owner";
    const remote = view.remote;
    $("status").className = "";
    $("actions").replaceChildren();
    if (!hasLocalState()) {
      $("facts").replaceChildren(
        fact("signed", "Published generation", "#" + remote.generation),
        fact("device", "Devices", view.credentials.length),
        fact("review", "Pending applications", view.pending.length),
        fact("clock", "Published lease expires", date(remote.expires))
      );
      $("status").textContent = access[view.role];
      $("guidance").textContent = isViewer() ?
        "Certificate counts show API access. VPN connection status is unknown." :
        "Disable API blocks future management requests. The owner and publisher handle VPN removal.";
      return;
    }
    if (owner) {
      $("actions").append(
        button("Export files", exportFiles, "", "download"),
        button("Review application", reviewApplication, "", "review"),
        button("Issue invitation", invite, "primary", "add"));
    } else {
      $("actions").append(button("Publish change", publish, "primary", "upload"));
    }
    $("facts").replaceChildren(
      fact("network", "Network range", view.cidr),
      fact("signed", owner ? "Signed generation" : "Local generation", "#" + view.generation),
      owner ? fact("device", "Path policy", view.path_policy || "Legacy default") :
        fact("device", "Published generation", remote ? "#" + remote.generation : "Unknown"),
      fact("clock", owner ? "Manifest expires" : "Local lease expires", date(view.expires))
    );
    if (!owner && !remote?.current) {
      $("status").className = "warning";
      $("status").textContent = remote ? "The published manifest differs from local state. Check the last publication before continuing."
        : "Publication status unavailable. Check the Worker, lease and mTLS connection. Devices below reflect local state.";
    } else {
      $("status").textContent = owner ?
        "Changes are signed here. Transfer the signed files to the publisher to apply them." :
        "Published manifest matches local state. Certificate counts show API access. VPN connection status is unknown.";
    }
    $("guidance").textContent = owner ? (view.nodes.length > 2 ?
      "Revocation takes effect as peers receive the new configuration or their current leases expire." :
      "At least two devices must remain. The publisher can disable API access separately.") :
      "Disable API blocks future management requests. To remove VPN access, publish a revocation signed by the owner.";
  }

  async function refresh() {
    try {
      view = await api();
      if (!Object.hasOwn(roles, view.role) || (!hasLocalState() && (!view.organization || !view.remote?.current))) {
        throw Error("Cannot confirm your access to this network. Check the management certificate and refresh.");
      }
    } catch (e) {
      $("content").hidden = true;
      $("role").textContent = "Access unavailable";
      throw e;
    }
    deadline = performance.now() + view.remaining * 1000;
    $("role").textContent = roles[view.role];
    const title = view.organization ? "Network access" : "Device access";
    document.title = "nagiori | " + title;
    $("heading").textContent = title;
    $("network").textContent = (view.organization ? "Organization / " + view.organization + "  ·  " : "") +
      "Network / " + view.network;
    $("reports").hidden = !view.organization || view.role === "owner";
    $("queue").hidden = view.role === "owner";
    if (!$("queue").hidden) renderQueue();
    $("members").textContent = hasLocalState() ? view.nodes.length : view.credentials.length;
    $("filter").placeholder = hasLocalState() ? "Filter by device, IP or group" : "Filter by device";
    $("membership").classList.toggle("read-only", isViewer());
    renderDevices();
    renderSummary();
    renderSections();
    $("details").replaceChildren(info([["Organization", view.organization], ["Network", view.network],
      ["Service", view.origin], ["Manifest hash", view.digest], ["Your certificate", view.actor],
      ["Path policy", hasLocalState() ? view.path_policy || "Legacy default" : null],
      ["Published lease", view.remote && date(view.remote.expires)]]));
    $("content").hidden = false;
    tick();
  }

  // Keep the submitted form locked until the new baseline has loaded.
  // Even if refreshing fails, show the receipt for the completed action.
  async function completed(title, fields) {
    try {
      await refresh();
    } catch (e) {
      $("content").hidden = true;
      alert("alert", e.message);
      fields.push(warn("Could not refresh the dashboard. Check the service before continuing."));
    }
    dialog(title, fields);
  }

  function dialog(title, fields, label, handler, destructive = false) {
    $("title").textContent = title;
    $("fields").replaceChildren(...fields);
    alert("error", "");
    const close = button(handler ? "Cancel" : "Done", () => modal.close());
    $("buttons").replaceChildren(close);
    submit = handler;
    if (handler) {
      const b = element("button", label, destructive ? "danger" : "primary");
      b.type = "submit";
      $("buttons").append(b);
    }
    if (!modal.open) modal.showModal();
    modal.scrollTop = 0;
    $("title").focus();
  }
  function field(label, name, placeholder = "", type = "text", required = true) {
    const e = element("label", label);
    const input = element("input");
    Object.assign(input, {type, name, placeholder, required, spellcheck: false});
    if (type === "file") input.accept = ".json,application/json";
    e.append(input);
    return e;
  }
  function value(name) { return form.elements.namedItem(name).value.trim(); }
  async function file(name, max) {
    const f = form.elements.namedItem(name).files[0];
    if (!f) return null;
    if (!f.size || f.size > max) throw Error("Check the size of the selected " + name + " file.");
    return f.text();
  }
  const warn = text => element("p", text, "warning");
  const note = text => element("p", text);
  const confirm = node => field("Type “" + node + "” to confirm", "confirm");

  function editRole(member) {
    const role = element("label", "New role");
    const select = element("select");
    select.name = "role";
    for (const name of Object.keys(access)) {
      if (name === member?.role) continue;
      const option = element("option", roles[name]);
      option.value = name;
      select.append(option);
    }
    role.append(select);
    const description = element("p", access[select.value], "role-note");
    select.addEventListener("change", () => { description.textContent = access[select.value]; });
    dialog(member ? "Change role" : "Add team access", [
      member ? info([["Certificate", member.fingerprint], ["Current role", roles[member.role]]]) :
        field("Certificate fingerprint (SHA-256)", "fingerprint", "64 lowercase hexadecimal characters"),
      role, description,
      note("Use a dedicated mTLS certificate. Verify its fingerprint with the intended team member.")
    ], "Review role", () => {
      const fingerprint = member?.fingerprint || value("fingerprint");
      if (!/^[0-9a-f]{64}$/.test(fingerprint)) throw Error("Enter 64 lowercase hexadecimal characters.");
      if (!member && view.admins.some(m => m.fingerprint === fingerprint)) {
        throw Error("This certificate already appears in Team access. Choose a fresh certificate.");
      }
      reviewRole(fingerprint, member?.role || null, select.value);
    });
  }

  function reviewRole(fingerprint, previous, role) {
    const retiring = role === null;
    const message = retiring ?
      "This permanently retires management access for this certificate. Handle CA revocation separately." :
      access[role] + (previous ? " The team member must restart the console to use the new role." : "");
    dialog(retiring ? "Retire certificate" : "Review team access", [
      info([["Organization", view.organization], ["Network", view.network],
        ["Certificate", fingerprint], ["Current role", roles[previous] || "Unassigned"],
        ["New role", retiring ? "Retired" : roles[role]]]),
      warn(message),
      field("Re-enter the full certificate fingerprint to confirm", "confirm")
    ], retiring ? "Retire access" : "Confirm role", async () => {
      const confirm = value("confirm");
      if (confirm !== fingerprint) throw Error("The fingerprint does not match. Verify the certificate and try again.");
      const body = {fingerprint, previous, confirm};
      if (!retiring) body.role = role;
      await api(retiring ? "retire" : "role", body);
      await completed(retiring ? "Access retired" : "Team access updated", [
        info([["Certificate", fingerprint], ["Role", retiring ? "Retired" : roles[role]]])]);
    }, retiring);
  }

  function changes(items, current = false) {
    if (!items.length) return [note(current ? "No allowed flows." : "No change to allowed flows.")];
    const ul = element("ul", null, "changes");
    for (const c of items) {
      const ports = c.port_start === c.port_end ? c.port_start : c.port_start + "–" + c.port_end;
      const li = element("li");
      li.append(element("strong", c.granted ? "Allow" : "Remove", c.granted ? "" : "loss"),
        c.src + " → " + c.dst + " · " + c.protocol.toUpperCase() + " " + ports);
      ul.append(li);
    }
    return [element("strong", (current ? "Effective permissions" : "Permission changes") + " (" + items.length + ")"), ul];
  }
  function details(d) {
    const rows = [["Generation", "#" + d.generation], ["Device", d.node], ["Virtual IP", d.ip],
      ["Endpoint", d.endpoint], ["Groups", d.groups && (d.groups.join(", ") || "None")],
      ["Request", d.request_id],
      [d.request_id ? "Application fingerprint" : "Identity fingerprint", d.fingerprint]];
    if (d.removed_rules?.length) rows.push(["Rules removed", d.removed_rules.join(", ")]);
    if (d.removed_peer_relay) rows.push(["Peer relay", "Authorization removed"]);
    return [info(rows), ...changes(d.changes)];
  }
  async function permissions(n) {
    const d = await api("permissions", {node: n.id});
    dialog("Permissions for " + n.id, [info([["Virtual IP", n.ip], ["Endpoint", n.endpoint],
      ["Identity fingerprint", n.fingerprint]]), ...changes(d.changes, true)]);
  }

  function invite() {
    const ttl = field("Lifetime in seconds (1–600)", "ttl", "", "number");
    Object.assign(ttl.lastChild, {min: 1, max: 600, value: 600});
    dialog("Issue invitation", [
      note("Use a fresh device ID. Complete one enrollment at a time. A new generation invalidates earlier invitations."),
      field("New device ID", "node", "tablet"), ttl,
      info([["Service", view.origin], ["Generation", "#" + view.generation]])
    ], "Create invitation", async () => {
      const d = await api("invite", {node: value("node"), ttl: Number(value("ttl"))});
      dialog("Invitation created", [note("Send the one-time file from the private outbox to " + d.node + " over a secure channel."),
        info([["File", d.file, "file"], ["Expires", date(d.expires)],
          ["Owner fingerprint", d.owner_fingerprint, "owner_fingerprint"]]),
        warn("Verify the owner fingerprint with the device over a separate authenticated channel.")]);
    });
  }

  async function exported(d) {
    await completed("Signed files ready", [note("Transfer these files from the private outbox to the publisher. Choose Publish change there."),
      info([["Generation", "#" + d.generation], ["Manifest", d.manifest, "manifest"], ["Enrollment grant", d.grant, "grant"]]),
      warn("Signing alone does not update other devices.")]);
  }
  async function exportFiles() { await exported(await api("export", {})); }

  function reviewApplication() {
    dialog("Review application", [
      note("Choose the application from the publisher. Assign addresses and groups from your network plan."),
      field("Application JSON", "application", "", "file"),
      field("Virtual IPv4 address", "ip", view.cidr),
      field("Endpoint (IPv4 and port)", "endpoint", "192.0.2.6:51106"),
      field("Groups (comma separated)", "groups", "users", "text", false)
    ], "Review permissions", async () => {
      const assignment = {application: await file("application", 32768), ip: value("ip"),
        endpoint: value("endpoint"), groups: value("groups").split(",").map(g => g.trim()).filter(Boolean)};
      const d = await api("join-review", {assignment});
      dialog("Approve " + d.node, [...details(d),
        warn("Confirm the fingerprint directly with the applicant over an independent channel."),
        field("Fingerprint received from the device", "fingerprint", "64 hexadecimal characters")
      ], "Sign approval", async () => exported(await api("approve",
        {assignment, fingerprint: value("fingerprint"), digest: d.digest})));
    });
  }

  async function revoke(n) {
    const d = await api("revoke-review", {node: n.id});
    dialog("Revoke " + n.id, [...details(d),
      warn("Publish the new manifest to remove this member. Peers may keep their current access until lease expiry."),
      confirm(n.id)
    ], "Sign revocation", async () => exported(await api("revoke",
      {node: n.id, confirm: value("confirm"), digest: d.digest})), true);
  }

  async function download(a) {
    const app = await api("fetch", {request_id: a.request_id});
    const link = element("a");
    link.href = URL.createObjectURL(new Blob([JSON.stringify(app)], {type: "application/json"}));
    link.download = "application-" + a.request_id + ".json";
    link.click();
    setTimeout(() => URL.revokeObjectURL(link.href), 30000);
  }

  function reject(a) {
    dialog("Reject " + a.node, [info([["Request", a.request_id], ["Application fingerprint", a.fingerprint]]),
      warn("This spends the invitation permanently. Rejection cannot undo a signed approval."), confirm(a.node)
    ], "Reject application", async () => {
      await api("reject", {request_id: a.request_id, confirm: value("confirm")});
      await completed("Application rejected", [note(a.node + " needs a new invitation to apply again.")]);
    }, true);
  }

  function disable(n) {
    dialog("Disable API access for " + n.id, [
      warn("All active API certificates for this device will be disabled. VPN membership and existing leases remain in effect."),
      confirm(n.id)
    ], "Disable certificates", async () => {
      await api("disable", {node: n.id, confirm: value("confirm")});
      await completed("API access disabled", [note("For VPN removal, obtain a signed revocation from the owner and publish it.")]);
    }, true);
  }

  function publish() {
    dialog("Publish change", [
      note("Select the owner's signed files. Additions require both files. For a removal, select only the manifest."),
      field("Signed manifest", "manifest", "", "file"),
      field("Enrollment grant (additions only)", "grant", "", "file", false)
    ], "Review publication", async () => {
      const files = {manifest: await file("manifest", 1048576), grant: await file("grant", 32768)};
      const d = await api("publish-review", files);
      const summary = {add: "Publish addition", remove: "Publish removal"};
      dialog(summary[d.action], [...details(d),
        d.retry ? warn("Retrying the saved change. The existing lease expires on " + date(d.lease_expires) + ".") :
          note("Lease up to " + d.lease_seconds + " seconds, limited by manifest expiry on " + date(d.expires) + "."),
        warn("This will send the signed snapshot to " + view.origin + (files.grant ? " and request certificate activation." : "."))
      ], "Publish", async () => {
        const result = await api("publish", {...files, digest: d.digest});
        await completed("Generation #" + result.generation + " published", [
          note(files.grant ? "The device can fetch its initial snapshot and review local permissions." :
            "Peers will apply the new configuration on sync or stop when their leases expire.")]);
      });
    });
  }

  form.addEventListener("submit", e => {
    e.preventDefault();
    if (submit) run(submit);
  });
  modal.addEventListener("cancel", e => { if (working) e.preventDefault(); });
  modal.addEventListener("close", () => {
    submit = null;
    $("fields").replaceChildren();
  });
  for (const b of sectionButtons) {
    b.addEventListener("click", () => selectSection(b.getAttribute("aria-controls")));
  }
  $("refresh").prepend(icon("refresh"));
  $("refresh").addEventListener("click", () => run(refresh));
  $("filter").addEventListener("input", renderDevices);
  setInterval(tick, 10000);
  run(refresh);
})();
