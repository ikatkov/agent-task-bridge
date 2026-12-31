import { env } from "node:process";
import { bindings, defineConfig, triggers } from "cf/config";

export default defineConfig(({ mode }) => {
  const db = bindings.d1({ name: "agent-task-bridge", id: env.BRIDGE_D1_ID });
  const apiDomain = (env.BRIDGE_DOMAIN || "bridge.example.com").trim();
  const adminDomain = (env.BRIDGE_ADMIN_DOMAIN || "bridge-admin.example.com").trim();

  if (mode === "admin") {
    return {
      worker: {
        name: "agent-task-bridge-admin",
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
          DB: db,
        },
      },
    };
  }

  return {
    worker: {
      name: "agent-task-bridge",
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
      env: {
        LEASE_SECONDS: bindings.text("600"),
        MAX_ATTEMPTS: bindings.text("3"),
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
