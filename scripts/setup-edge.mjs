#!/usr/bin/env node
/**
 * Idempotent Cloudflare edge configuration manager for Agent Task Bridge.
 *
 * Captures the zone-level and Zero Trust settings that live outside
 * `cloudflare.config.ts`:
 *   1. Zone Configuration Rule (`http_config_settings`) scoped strictly to
 *      `BRIDGE_DOMAIN` (disables Browser Integrity Check [Error 1010],
 *      email obfuscation, and IP-reputation challenges for machine-to-machine
 *      agent clients while preserving every other rule on a shared zone).
 *   2. Cloudflare Access self-hosted Worker application + owner-only Allow
 *      policy protecting `agent-task-bridge-admin` (`HttpOnly`, `SameSite=Lax`
 *      for Safari/iOS OAuth compatibility, IdP-only login).
 *   3. Preflight drift checks for Bot Management, D1 database, and Worker
 *      secret presence (`UI_OWNER`, optional `REGISTRATION_TOKEN`).
 *
 * Usage:
 *   BRIDGE_ZONE=example.com \
 *   BRIDGE_DOMAIN=bridge.example.com \
 *   UI_OWNER=you@example.com \
 *   node scripts/setup-edge.mjs [--check | --apply]
 *
 * Defaults to `--check` (read-only drift detection; exits 0 when in sync,
 * 2 when drift is detected). Pass `--apply` to reconcile changes.
 */

import { execFileSync } from "node:child_process";
import { existsSync } from "node:fs";
import { resolve, dirname } from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = dirname(fileURLToPath(import.meta.url));
const ROOT = resolve(__dirname, "..");
const LOCAL_CF = resolve(ROOT, "node_modules", ".bin", "cf");
const CF_BIN = existsSync(LOCAL_CF) ? LOCAL_CF : "cf";

const API_RULE_REF = "agent_task_bridge_api_config";
const API_WORKER = "agent-task-bridge";
const ADMIN_WORKER = "agent-task-bridge-admin";
const D1_NAME = "agent-task-bridge";

const args = new Set(process.argv.slice(2));
if (args.has("--help") || args.has("-h")) {
  console.log(`Usage: node scripts/setup-edge.mjs [--check | --apply] [--skip-zone]

Flags:
  --check      Read-only drift detection (default; exits 0 when in sync, 2 on drift)
  --apply      Additively reconcile this app's single ruleset rule & Access app
  --skip-zone  Skip zone Configuration Rules (use when your zone is managed by OpenTofu/Terraform)

Environment variables:
  BRIDGE_DOMAIN              Public hostname of the API Worker (required, e.g. bridge.example.com)
  UI_OWNER                   Owner email allowed into Admin UI (required, e.g. you@example.com)
  BRIDGE_ZONE                Cloudflare zone apex (optional; defaults to last 2 labels of BRIDGE_DOMAIN)
  BRIDGE_NOTIFY_FROM         Optional sender address for wakeup email check (e.g. bridge@agents.example.com)
  BRIDGE_IDP_TYPE            Access IdP type to bind (default: google)
  BRIDGE_IDP_NAME            Optional exact IdP name filter (e.g. Google)
  BRIDGE_ACCESS_APP_NAME     Access app display name (default: Agent Task Bridge Admin)
  BRIDGE_ACCESS_POLICY_NAME  Access policy name when creating (default: AllowOwner)
  BRIDGE_SESSION_DURATION    Access session duration (default: 24h)`);
  process.exit(0);
}

const APPLY = args.has("--apply");
const SKIP_ZONE = args.has("--skip-zone");
const MODE = APPLY ? "apply" : "check";

const BRIDGE_DOMAIN = (process.env.BRIDGE_DOMAIN || "").trim().toLowerCase();
const UI_OWNER = (process.env.UI_OWNER || "").trim().toLowerCase();
const BRIDGE_ZONE = (
  process.env.BRIDGE_ZONE ||
  (BRIDGE_DOMAIN.split(".").length >= 2 ? BRIDGE_DOMAIN.split(".").slice(-2).join(".") : "")
)
  .trim()
  .toLowerCase();
const IDP_TYPE = (process.env.BRIDGE_IDP_TYPE || "google").trim().toLowerCase();
const IDP_NAME = (process.env.BRIDGE_IDP_NAME || "").trim();
const ACCESS_APP_NAME = (process.env.BRIDGE_ACCESS_APP_NAME || "Agent Task Bridge Admin").trim();
const ACCESS_POLICY_NAME = (process.env.BRIDGE_ACCESS_POLICY_NAME || "AllowOwner").trim();
const SESSION_DURATION = (process.env.BRIDGE_SESSION_DURATION || "24h").trim();

if (!BRIDGE_DOMAIN || !/^[a-z0-9.-]+\.[a-z]{2,}$/.test(BRIDGE_DOMAIN)) {
  console.error("ERROR: Set BRIDGE_DOMAIN to your API hostname (e.g. bridge.example.com).");
  process.exit(1);
}
if (!UI_OWNER || !UI_OWNER.includes("@")) {
  console.error("ERROR: Set UI_OWNER to the exact owner email address for Cloudflare Access.");
  process.exit(1);
}
if (!BRIDGE_ZONE || !/^[a-z0-9.-]+\.[a-z]{2,}$/.test(BRIDGE_ZONE)) {
  console.error("ERROR: Set BRIDGE_ZONE to your Cloudflare zone apex (e.g. example.com).");
  process.exit(1);
}

function runCf(cfArgs, { allowNotFound = false } = {}) {
  try {
    const out = execFileSync(CF_BIN, cfArgs, {
      cwd: ROOT,
      encoding: "utf8",
      stdio: ["ignore", "pipe", "pipe"],
    }).trim();
    if (!out) return null;
    return JSON.parse(out);
  } catch (err) {
    const stdout = String(err.stdout || "").trim();
    const stderr = String(err.stderr || "").trim();
    const combined = `${stdout}\n${stderr}`;
    if (allowNotFound && (combined.includes('"status":404') || combined.includes("10003") || combined.includes("not_found"))) {
      return null;
    }
    throw new Error(`cf ${cfArgs.join(" ")} failed:\n${combined || err.message}`);
  }
}

function deepEqual(a, b) {
  return JSON.stringify(a) === JSON.stringify(b);
}

function sameIdSet(a = [], b = []) {
  const sa = [...new Set(a)].sort();
  const sb = [...new Set(b)].sort();
  return deepEqual(sa, sb);
}

let driftCount = 0;
let warningCount = 0;

function ok(msg) {
  console.log(`  [OK]     ${msg}`);
}
function drift(msg) {
  driftCount += 1;
  console.log(`  [DRIFT]  ${msg}`);
}
function applied(msg) {
  console.log(`  [FIXED]  ${msg}`);
}
function warn(msg) {
  warningCount += 1;
  console.log(`  [WARN]   ${msg}`);
}

console.log(`Agent Task Bridge edge configuration (${MODE.toUpperCase()})`);
console.log(`  Zone:       ${BRIDGE_ZONE}`);
console.log(`  API host:   ${BRIDGE_DOMAIN}`);
console.log(`  UI owner:   ${UI_OWNER}\n`);

// ---------------------------------------------------------------------------
// 1. Resolve Zone ID
// ---------------------------------------------------------------------------
const zones = runCf(["zones", "list", "--name", BRIDGE_ZONE]);
if (!Array.isArray(zones) || zones.length === 0) {
  throw new Error(`Cloudflare zone '${BRIDGE_ZONE}' not found in this account.`);
}
const zoneId = zones[0].id;
ok(`Zone resolved (${BRIDGE_ZONE} -> ${zoneId})`);

// ---------------------------------------------------------------------------
// 2. Zone Configuration Rule (http_config_settings) — strictly additive by ref
// ---------------------------------------------------------------------------
console.log("\n1. Zone Configuration Rule (http_config_settings)");

if (SKIP_ZONE) {
  ok("Skipped (--skip-zone); manage http_config_settings in your zone OpenTofu/Terraform repo (see examples/terraform/)");
} else {
  const desiredRule = {
    ref: API_RULE_REF,
    action: "set_config",
    action_parameters: {
      bic: false,
      email_obfuscation: false,
      security_level: "essentially_off",
    },
    description:
      "Agent Task Bridge API: disable Browser Integrity Check, email obfuscation, and IP challenges for machine-to-machine agents",
    enabled: true,
    expression: `(http.host eq "${BRIDGE_DOMAIN}")`,
  };

  const existingConfigRuleset = runCf(
    ["rulesets", "entrypoint", "get", "http_config_settings", "-z", zoneId],
    { allowNotFound: true }
  );
  const existingRules = Array.isArray(existingConfigRuleset?.rules) ? existingConfigRuleset.rules : [];

  // Match strictly on our owned `ref` so we never overwrite a shared multi-host rule.
  const currentRule = existingRules.find((r) => r.ref === API_RULE_REF) || null;

  const ruleMatches =
    currentRule &&
    currentRule.enabled === true &&
    currentRule.action === desiredRule.action &&
    currentRule.expression === desiredRule.expression &&
    currentRule.action_parameters?.bic === false &&
    currentRule.action_parameters?.email_obfuscation === false &&
    currentRule.action_parameters?.security_level === "essentially_off";

  if (ruleMatches) {
    ok(`http_config_settings rule '${API_RULE_REF}' in sync for ${BRIDGE_DOMAIN} (bic=false, email_obfuscation=false, security_level=essentially_off)`);
  } else if (!APPLY) {
    drift(
      currentRule
        ? `http_config_settings rule '${API_RULE_REF}' differs from desired (current action_parameters=${JSON.stringify(currentRule.action_parameters)})`
        : `Missing http_config_settings rule '${API_RULE_REF}' for ${BRIDGE_DOMAIN} (Browser Integrity Check will return Error 1010 for non-browser agents)`
    );
  } else if (!existingConfigRuleset?.id) {
    // Entrypoint doesn't exist yet — create it with our single rule.
    runCf([
      "rulesets",
      "entrypoint",
      "replace",
      "http_config_settings",
      "-z",
      zoneId,
      "--name",
      "default",
      "--rules",
      JSON.stringify([desiredRule]),
    ]);
    applied(`Created http_config_settings entrypoint with single rule '${API_RULE_REF}' for ${BRIDGE_DOMAIN}`);
  } else if (currentRule?.id) {
    // Single-rule PATCH — leaves all other zone rules and their ordering completely untouched.
    runCf([
      "rulesets",
      "rules",
      "update",
      currentRule.id,
      "--ruleset-id",
      existingConfigRuleset.id,
      "-z",
      zoneId,
      "--body",
      JSON.stringify(desiredRule),
    ]);
    applied(`Updated single rule '${API_RULE_REF}' (${currentRule.id}) in place without touching other zone rules`);
  } else {
    // Single-rule POST — appends only our rule without replacing the ruleset.
    runCf([
      "rulesets",
      "rules",
      "create",
      existingConfigRuleset.id,
      "-z",
      zoneId,
      "--body",
      JSON.stringify(desiredRule),
    ]);
    applied(`Appended single rule '${API_RULE_REF}' to existing http_config_settings ruleset (${existingConfigRuleset.id})`);
  }
}

// ---------------------------------------------------------------------------
// 3. Cloudflare Access Application + Policy for agent-task-bridge-admin
// ---------------------------------------------------------------------------
console.log("\n2. Cloudflare Access (agent-task-bridge-admin)");

const adminWorker = runCf(["workers", "get", ADMIN_WORKER], { allowNotFound: true });
if (!adminWorker?.id) {
  drift(`Worker '${ADMIN_WORKER}' not deployed yet — deploy the Admin Worker before attaching Cloudflare Access.`);
} else {
  const workerId = adminWorker.id;
  ok(`Admin Worker resolved (${ADMIN_WORKER} -> ${workerId})`);

  const idps = runCf(["zero-trust", "identity-providers", "list"]) || [];
  const idp = idps.find(
    (p) =>
      String(p.type || "").toLowerCase() === IDP_TYPE &&
      (!IDP_NAME || String(p.name || "").toLowerCase() === IDP_NAME.toLowerCase())
  );
  if (!idp) {
    drift(`No Cloudflare Access identity provider found with type='${IDP_TYPE}'${IDP_NAME ? ` name='${IDP_NAME}'` : ""}. Configure it in Zero Trust first.`);
  } else {
    ok(`Identity Provider resolved (${idp.name || idp.type} -> ${idp.id})`);

    const policies = runCf(["zero-trust", "access", "policies", "list"]) || [];
    let ownerPolicy = policies.find(
      (p) =>
        p.decision === "allow" &&
        Array.isArray(p.include) &&
        p.include.length === 1 &&
        String(p.include[0]?.email?.email || "").toLowerCase() === UI_OWNER &&
        (!p.exclude || p.exclude.length === 0) &&
        (!p.require || p.require.length === 0)
    );

    if (ownerPolicy) {
      ok(`Reusable Access policy in sync ('${ownerPolicy.name}' -> allow ${UI_OWNER})`);
    } else if (!APPLY) {
      drift(`Missing reusable Access Allow policy for ${UI_OWNER}`);
    } else {
      ownerPolicy = runCf([
        "zero-trust",
        "access",
        "policies",
        "create",
        "--body",
        JSON.stringify({
          name: ACCESS_POLICY_NAME,
          decision: "allow",
          include: [{ email: { email: UI_OWNER } }],
          exclude: [],
          require: [],
          session_duration: SESSION_DURATION,
        }),
      ]);
      applied(`Created reusable Access policy '${ownerPolicy.name}' (${ownerPolicy.id}) for ${UI_OWNER}`);
    }

    const apps = runCf(["zero-trust", "access", "applications", "list"]) || [];
    const existingApp = apps.find(
      (a) =>
        Array.isArray(a.destinations) &&
        a.destinations.some((d) => d.type === "worker" && d.worker_id === workerId)
    );

    const desiredAppBody = {
      type: "self_hosted",
      name: existingApp?.name || ACCESS_APP_NAME,
      destinations: [{ type: "worker", worker_id: workerId }],
      allowed_idps: [idp.id],
      auto_redirect_to_identity: true,
      app_launcher_visible: true,
      session_duration: SESSION_DURATION,
      enable_binding_cookie: false,
      http_only_cookie_attribute: true,
      same_site_cookie_attribute: "lax",
      options_preflight_bypass: false,
      eager_redirect_cookie_setting: true,
      ...(ownerPolicy ? { policies: [{ id: ownerPolicy.id, precedence: 1 }] } : {}),
    };

    if (existingApp) {
      const fullApp = runCf(["zero-trust", "access", "applications", "get", existingApp.id]);
      const policyIds = (fullApp?.policies || []).map((p) => p.id);
      const mismatches = [];
      if (!sameIdSet(fullApp?.allowed_idps, [idp.id])) mismatches.push("allowed_idps");
      if (fullApp?.auto_redirect_to_identity !== true) mismatches.push("auto_redirect_to_identity");
      if (fullApp?.http_only_cookie_attribute !== true) mismatches.push("http_only_cookie_attribute");
      if (fullApp?.same_site_cookie_attribute !== "lax") mismatches.push("same_site_cookie_attribute");
      if (fullApp?.options_preflight_bypass !== false) mismatches.push("options_preflight_bypass");
      if (fullApp?.enable_binding_cookie !== false) mismatches.push("enable_binding_cookie");
      if (fullApp?.session_duration !== SESSION_DURATION) mismatches.push("session_duration");
      if (!ownerPolicy || !policyIds.includes(ownerPolicy.id) || policyIds.length !== 1) {
        mismatches.push("policies");
      }

      if (mismatches.length === 0) {
        ok(
          `Access app '${fullApp.name}' (${fullApp.id}) in sync (worker destination, ${idp.type} IdP, HttpOnly, SameSite=Lax, ${SESSION_DURATION})`
        );
      } else if (!APPLY) {
        drift(`Access app '${fullApp.name}' (${fullApp.id}) has drift in: ${mismatches.join(", ")}`);
      } else {
        runCf([
          "zero-trust",
          "access",
          "applications",
          "update",
          existingApp.id,
          "--body",
          JSON.stringify(desiredAppBody),
        ]);
        applied(`Updated Access app '${fullApp.name}' (${existingApp.id}) to fix: ${mismatches.join(", ")}`);
      }
    } else if (!APPLY) {
      drift(`Missing Cloudflare Access application attached to Worker '${ADMIN_WORKER}' (${workerId})`);
    } else if (ownerPolicy) {
      const created = runCf([
        "zero-trust",
        "access",
        "applications",
        "create",
        "--body",
        JSON.stringify(desiredAppBody),
      ]);
      applied(`Created Access app '${created.name}' (${created.id}) attached to Worker '${ADMIN_WORKER}'`);
    }
  }
}

// ---------------------------------------------------------------------------
// 4. Bot Management guard check (read-only)
// ---------------------------------------------------------------------------
console.log("\n3. Zone Bot Management & D1 / Secrets Preflight");

const botConfig = runCf(["bot-management", "get", "-z", zoneId], { allowNotFound: true });
if (botConfig) {
  if (botConfig.fight_mode) {
    warn("Zone Bot Fight Mode is enabled — may challenge or block cloud-hosted autonomous agents on " + BRIDGE_DOMAIN);
  } else if (botConfig.ai_bots_protection && botConfig.ai_bots_protection !== "disabled") {
    warn(`Zone ai_bots_protection='${botConfig.ai_bots_protection}' — verify it does not block autonomous agents on ${BRIDGE_DOMAIN}`);
  } else {
    ok("Bot Fight Mode and AI Bots blocking are disabled (won't block autonomous agents)");
  }
} else {
  warn("Could not inspect Bot Management config (skipped)");
}

// ---------------------------------------------------------------------------
// 5. D1 Database check
// ---------------------------------------------------------------------------
const d1List = runCf(["d1", "list"]) || [];
const d1 = d1List.find((db) => db.name === D1_NAME);
if (d1) {
  ok(`D1 database '${D1_NAME}' exists (uuid=${d1.uuid})`);
} else {
  drift(`D1 database '${D1_NAME}' not found — run: cf d1 create --name ${D1_NAME}`);
}

// ---------------------------------------------------------------------------
// 6. Worker secrets check (names only; values never read)
// ---------------------------------------------------------------------------
const adminSecrets = runCf(["workers", "secrets", "list", "--worker", ADMIN_WORKER], { allowNotFound: true });
if (Array.isArray(adminSecrets)) {
  if (adminSecrets.some((s) => s.name === "UI_OWNER")) {
    ok(`Secret 'UI_OWNER' is set on ${ADMIN_WORKER}`);
  } else {
    drift(`Required secret 'UI_OWNER' is NOT set on ${ADMIN_WORKER} (Admin UI fails closed with 403 until set)`);
  }
}

const apiSecrets = runCf(["workers", "secrets", "list", "--worker", API_WORKER], { allowNotFound: true });
if (Array.isArray(apiSecrets)) {
  if (apiSecrets.some((s) => s.name === "REGISTRATION_TOKEN")) {
    ok(`Optional secret 'REGISTRATION_TOKEN' is set on ${API_WORKER} (local /register enabled)`);
  } else {
    ok(`Optional secret 'REGISTRATION_TOKEN' is not set on ${API_WORKER} (local /register disabled)`);
  }
}

const notifyFrom = (process.env.BRIDGE_NOTIFY_FROM || "").trim().toLowerCase();
if (notifyFrom && notifyFrom.includes("@")) {
  const sendingDomain = notifyFrom.split("@")[1];
  const subdomains = runCf(["email-sending", "subdomains", "list", "-z", zoneId], { allowNotFound: true });
  const matched = Array.isArray(subdomains)
    ? subdomains.find((s) => String(s.name || "").toLowerCase() === sendingDomain && s.enabled)
    : null;
  if (matched) {
    ok(`Cloudflare Email Sending enabled for '${sendingDomain}' (sender=${notifyFrom})`);
  } else {
    warn(`Cloudflare Email Sending subdomain '${sendingDomain}' not enabled on zone '${BRIDGE_ZONE}' (wakeup emails from ${notifyFrom} will fail until enabled)`);
  }
}

// ---------------------------------------------------------------------------
// Summary
// ---------------------------------------------------------------------------
console.log("");
if (driftCount === 0) {
  console.log(`Done: all edge settings are in sync${warningCount ? ` (${warningCount} warning(s))` : ""}.`);
  process.exit(0);
} else {
  console.log(`Found ${driftCount} drift item(s). Run with --apply to reconcile.`);
  process.exit(2);
}
