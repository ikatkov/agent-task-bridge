import { env } from "node:process";
import { bindings, defineConfig } from "cf/config";

export default defineConfig({
  worker: {
    name: "agent-task-bridge",
    compatibilityDate: "2026-11-01",
    entrypoint: "worker.js",
    env: {
      LEASE_SECONDS: bindings.text("600"),
      DB: bindings.d1({ name: "agent-task-bridge", id: env.BRIDGE_D1_ID }),
      RATE_LIMITER: bindings.rateLimit({
        namespace: "1001",
        simple: { limit: 60, period: 60 },
      }),
    },
  },
});
