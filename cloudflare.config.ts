import { execSync } from "node:child_process";
import { env } from "node:process";
import { bindings, defineConfig, exports, triggers } from "cf/config";

function resolveBuildSha() {
  if (env.BRIDGE_BUILD_SHA) return env.BRIDGE_BUILD_SHA.trim();
  try {
    return execSync("git rev-parse --short HEAD", { encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] }).trim();
  } catch {
    return "dev";
  }
}

export default defineConfig(({ mode }) => {
  const apiWorkerName = (env.BRIDGE_WORKER_NAME || "agent-task-bridge").trim();
  const adminWorkerName = (env.BRIDGE_ADMIN_WORKER_NAME || "agent-task-bridge-admin").trim();
  const d1Name = (env.BRIDGE_D1_NAME || "agent-task-bridge").trim();
  const db = bindings.d1({ name: d1Name, id: env.BRIDGE_D1_ID });
  const apiDomain = (env.BRIDGE_DOMAIN || "bridge.example.com").trim();
  const adminDomain = (env.BRIDGE_ADMIN_DOMAIN || "bridge-admin.example.com").trim();
  const repoUrl = (env.BRIDGE_REPO_URL || "https://github.com/ikatkov/agent-task-bridge").trim();
  const buildSha = resolveBuildSha();
  const notifyFrom = (env.BRIDGE_NOTIFY_FROM || "").trim();

  if (mode === "admin") {
    return {
      worker: {
        name: adminWorkerName,
        compatibilityDate: "2026-11-01",
        entrypoint: "admin/worker.js",
        domains: [adminDomain],
        workersDev: false,
        previewUrls: false,
        observability: {
          enabled: true,
          headSamplingRate: 1,
        },
        ...(env.BRIDGE_LOCAL_ACCESS_EMAIL
          ? {
              access: {
                dev: {
                  aud: "local-dev",
                  identity: { email: env.BRIDGE_LOCAL_ACCESS_EMAIL },
                },
              },
            }
          : {}),
        env: {
          BRIDGE_PUBLIC_BASE: bindings.text(`https://${apiDomain}`),
          REPO_URL: bindings.text(repoUrl),
          BUILD_SHA: bindings.text(buildSha),
          DB: db,
          TRUST_GATE: bindings.durableObject({
            worker: apiWorkerName,
            exportName: "TrustGate",
          }),
        },
      },
    };
  }

  return {
    worker: {
      name: apiWorkerName,
      compatibilityDate: "2026-11-01",
      entrypoint: "src/api-worker.js",
      domains: [apiDomain],
      workersDev: false,
      previewUrls: false,
      observability: {
        enabled: true,
        headSamplingRate: 1,
      },
      triggers: [triggers.scheduled({ schedule: "0 * * * *" })],
      exports: {
        TrustGate: exports.durableObject({ storage: "sqlite" }),
      },
      env: {
        BRIDGE_PUBLIC_BASE: bindings.text(`https://${apiDomain}`),
        LEASE_SECONDS: bindings.text("600"),
        MAX_ATTEMPTS: bindings.text("3"),
        TRUST_PROMOTE_AFTER: bindings.text("3"),
        ...(notifyFrom
          ? {
              NOTIFY_FROM: bindings.text(notifyFrom),
              EMAIL: bindings.sendEmail({
                allowedSenderAddresses: [notifyFrom],
              }),
            }
          : {}),
        DB: db,
        PAIR_LIMITER: bindings.rateLimit({
          namespace: "2101",
          simple: { limit: 20, period: 60 },
        }),
        IP_LIMITER: bindings.rateLimit({
          namespace: "2102",
          simple: { limit: 300, period: 60 },
        }),
        AGENT_LIMITER: bindings.rateLimit({
          namespace: "2103",
          simple: { limit: 60, period: 60 },
        }),
      },
    },
  };
});
