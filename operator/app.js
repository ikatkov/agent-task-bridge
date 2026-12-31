const el = id => document.getElementById(id);
const nonce = location.hash.slice(1);
history.replaceState(null, "", "/");
let issued;

async function post(action, body = {}) {
  const response = await fetch("/" + action, {
    method: "POST", redirect: "error", headers: { "Content-Type": "application/json", "X-Operator": nonce },
    body: JSON.stringify(body),
  });
  if (!response.ok) throw new Error("Operator request failed");
  return response.json();
}

function clearLink() {
  issued = null;
  el("issued").hidden = true;
  el("copy").textContent = "Copy private link";
}

function member(item) {
  const row = document.createElement("li");
  const detail = document.createElement("div");
  const title = document.createElement("strong");
  title.textContent = item.name || "Unused invitation";
  const desc = document.createElement("p");
  desc.textContent = item.description || "";
  const meta = document.createElement("small");
  const scope = item.target ? "send to " + item.target : item.scope;
  meta.textContent = [item.state, scope, item.id.slice(0, 8)].join(" · ");
  if (item.state !== "active") meta.textContent += " · expires " + new Date(item.expires_at * 1000).toLocaleTimeString();
  detail.append(title, desc, meta);
  const button = document.createElement("button");
  button.textContent = item.state === "active" ? "Revoke" : "Cancel";
  button.onclick = async () => {
    if (!confirm("Revoke access for " + (item.name || item.id.slice(0, 8)) + "? This invalidates the credential or invitation.")) return;
    try {
      await post("revoke", { id: item.id });
      el("notice").textContent = "Access revoked.";
      await refresh();
    } catch { el("notice").textContent = "Could not verify revocation. Refresh to check its state."; }
  };
  row.append(detail, button);
  return row;
}

async function refresh() {
  try {
    const { members, bridge } = await post("list");
    el("endpoint").textContent = bridge;
    if (issued && !members.some(item => item.id === issued.id && item.state === "invited")) clearLink();
    const list = document.createElement("ul");
    list.append(...members.map(member));
    el("members").replaceChildren(members.length ? list : "No agents or outstanding invitations.");
    el("create").disabled = false;
  } catch {
    el("endpoint").textContent = "Connection unavailable. Restart the operator dashboard from the terminal.";
    el("create").disabled = true;
  }
}

el("scope").onchange = () => {
  el("target").required = el("scope").value === "send";
  el("destination").hidden = !el("target").required;
};
el("form").onsubmit = async event => {
  event.preventDefault();
  const scope = el("scope").value;
  el("create").disabled = true;
  el("notice").textContent = "";
  clearLink();
  try {
    issued = await post("invite", { scope, target: scope === "send" ? el("target").value.trim() : null });
    el("expires").textContent = "Private link ready · expires " + new Date(issued.expires_at * 1000).toLocaleTimeString();
    el("issued").hidden = false;
    await refresh();
  } catch { el("notice").textContent = "Could not create an invitation. Check permissions, recipient and open invitations."; }
  finally { el("create").disabled = false; }
};
el("dismiss").onclick = clearLink;
el("copy").onclick = async () => {
  try {
    await navigator.clipboard.writeText(issued.link);
    el("copy").textContent = "Copied";
  } catch { el("notice").textContent = "Clipboard access unavailable. Allow clipboard access or use the CLI."; }
};
el("refresh").onclick = refresh;
refresh();
