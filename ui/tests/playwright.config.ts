import { defineConfig, devices } from "@playwright/test";

// Run against a Dioxus dev server with the fixture data:
//
//   cd ui
//   dx serve --port 8082 --hot-reload false --watch false \
//     --features example-data,no-sync
//
// Then: cd ui/tests && npm test
//
// `example-data` seeds fixture boards; `no-sync` keeps the tests off the node.
// Playwright builds and serves the static bundle via serve-example.mjs unless
// one is already listening (or SKIP_DX_BUILD=1 reuses an existing bundle).
const webServerCommand =
  process.env.PLAYWRIGHT_WEB_SERVER_COMMAND ??
  "node ./tests/serve-example.mjs";

const port = process.env.PORT ?? "8082";
const baseURL = process.env.PLAYWRIGHT_BASE_URL ?? `http://localhost:${port}`;
const webServerUrl = baseURL.endsWith("/") ? baseURL : `${baseURL}/`;

export default defineConfig({
  testDir: ".",
  testMatch: "*.spec.ts",
  testIgnore: ["real-node/**"],
  timeout: 60_000,
  retries: 1,
  fullyParallel: true,
  reporter: process.env.CI
    ? [["github"], ["list"], ["html", { open: "never" }]]
    : "list",
  use: {
    baseURL,
    navigationTimeout: 30_000,
    actionTimeout: 10_000,
    trace: "on-first-retry",
  },
  webServer: {
    command: webServerCommand,
    cwd: "..",
    // serve-example.mjs builds first and starts the static server afterwards,
    // so this URL is only reachable when the bundle is ready.
    url: webServerUrl,
    reuseExistingServer: !process.env.CI,
    timeout: 600_000,
    stdout: "pipe",
    stderr: "pipe",
  },
  projects: [
    { name: "chromium", use: { ...devices["Desktop Chrome"] } },
    { name: "firefox", use: { ...devices["Desktop Firefox"] } },
    { name: "webkit", use: { ...devices["Desktop Safari"] } },
    { name: "mobile-chrome", use: { ...devices["Pixel 5"] } },
  ],
});
