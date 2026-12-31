// Shared schema and guarded transitions for SQLite and D1.
import sql from "./pairing.sql.txt";
export { default as guide } from "./PAIRING.txt";

export const SQL = Object.fromEntries(sql.trim().split(/\n\n/).map(block => {
  const [name, ...lines] = block.split("\n");
  return [name.slice(3), lines.join("\n")];
}));
export const adminPaths = new Set(["invite", "status", "revoke", "list"].map(x => "/pair/admin/" + x));
export const pairPaths = new Set([...adminPaths, "/pair/claim", "/pair/status"]);
export const privacy = { "Cache-Control": "no-store", "Referrer-Policy": "no-referrer",
  "X-Content-Type-Options": "nosniff" };
const hex = bytes => Array.from(bytes, b => b.toString(16).padStart(2, "0")).join("");
const random = n => hex(crypto.getRandomValues(new Uint8Array(n)));
export const digest = async value => hex(new Uint8Array(await crypto.subtle.digest(
  "SHA-256", new TextEncoder().encode(value))));
const matches = (pattern, value) => typeof value === "string" && pattern.test(value);
export const query = (db, op, ...args) => db.prepare(SQL[op]).bind(...args).first();

export async function pairIdentity(db, token, reserved, pending = false) {
  const agent = await query(db, "identity", await digest(token), Number(pending));
  if (agent && !reserved.has(agent.name)) return agent;
}

export async function pair(db, path, body, token, reserved, claimers, agents) {
  const invalid = [{ error: "invalid pairing request" }, 400];
  const conflict = [{ error: "pairing unavailable" }, 409];
  if (!body || typeof body !== "object" || Array.isArray(body)) return invalid;
  const action = path.split("/").pop();
  let row, extra;
  if (path === "/pair/status") {
    row = await pairIdentity(db, token, reserved, true);
    if (!row) return [{ error: "unauthorized" }, 401];
    if (row.state === "pending")
      row = await query(db, "activate", await digest(token)) || await pairIdentity(db, token, reserved);
  } else if (action === "list") {
    return [{ members: (await db.prepare(SQL.list).all()).results }, 200];
  } else if (action === "invite") {
    const { scope, target = null } = body;
    if (Object.keys(body).some(k => !["scope", "target"].includes(k)) ||
        !["send", "receive", "exchange"].includes(scope) ||
        (scope === "send" ? !matches(/^[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,63}$/, target) : target !== null))
      return invalid;
    if (claimers.size && !claimers.has(target)) return [{ error: "recipient disabled" }, 403];
    if (target && !agents.has(target) && !await query(db, "target", target)) return conflict;
    const secret = "invite_" + random(32);
    await db.prepare(SQL.sweep).run();
    row = await query(db, "invite", random(16), scope, target, await digest(secret));
    extra = { secret };
  } else {
    const { id, name, description } = body;
    if (!matches(/^[0-9a-f]{32}$/, id)) return invalid;
    if (action === "claim") {
      if (Object.keys(body).length !== 3 || !matches(/^[a-z][a-z0-9_-]{0,63}$/, name) ||
          !matches(/^[ -~]{1,200}$/, description) || !description.trim() || /[a-f0-9]{64}/.test(description))
        return invalid;
      if (reserved.has(name) || [...claimers].some(c => c.toLowerCase() === name)) return conflict;
      const proposed = "pair_" + random(32);
      await db.prepare(SQL.sweep).run();
      row = await query(db, "claim", await digest(proposed), name, description.trim(), id, await digest(token));
      extra = { token: proposed };
    } else {
      row = await query(db, action, id);
    }
  }
  return row ? [{ ...row, ...extra }, extra ? 201 : 200] : conflict;
}
