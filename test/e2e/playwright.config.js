const { defineConfig, devices } = require("@playwright/test");
module.exports = defineConfig({
  timeout: 45_000,
  expect: { timeout: 10_000 },
  workers: 2,
  reporter: "list",
  use: { actionTimeout: 10_000, screenshot: "only-on-failure" },
  projects: [
    { name: "chromium", use: devices["Desktop Chrome"] },
    { name: "webkit", use: devices["Desktop Safari"] },
  ],
});
