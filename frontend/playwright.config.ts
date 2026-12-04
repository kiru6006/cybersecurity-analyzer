import { defineConfig } from "@playwright/test";

export default defineConfig({
  testDir: "./tests",
  timeout: 30_000,
  use: {
    baseURL: "http://127.0.0.1:5191",
    channel: process.env.CI ? undefined : "chrome",
    trace: "retain-on-failure",
  },
  webServer: [
    {
      command: ".venv/bin/uvicorn app.main:app --host 127.0.0.1 --port 8011",
      cwd: "../backend",
      env: {
        CS_DATABASE_URL:
          process.env.CS_PLAYWRIGHT_DATABASE_URL ?? "sqlite:////tmp/cybersentinel-playwright.db",
      },
      url: "http://127.0.0.1:8011/healthz",
      reuseExistingServer: false,
    },
    {
      command: "npm run dev -- --host 127.0.0.1 --port 5191",
      cwd: ".",
      env: { VITE_PROXY_TARGET: "http://127.0.0.1:8011" },
      url: "http://127.0.0.1:5191",
      reuseExistingServer: false,
    },
  ],
});
