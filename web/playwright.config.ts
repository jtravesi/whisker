import { defineConfig } from "@playwright/test";

// Runs inside the Playwright container from docker-compose.e2e.yml (make e2e).
export default defineConfig({
  testDir: "./e2e",
  // A subfolder: Playwright empties it, and /results is a mount point.
  outputDir: "/results/run",
  workers: 1,
  retries: 0,
  reporter: [["list"]],
  use: {
    baseURL: "http://localhost:8080",
    browserName: "chromium",
    screenshot: "only-on-failure",
    trace: "retain-on-failure",
  },
});
