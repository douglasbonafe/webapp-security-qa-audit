import { defineConfig, devices } from '@playwright/test';

const mode = process.env.APP_MODE || 'fixed';
const port = Number(process.env.PORT || 3100);

export default defineConfig({
  testDir: './tests',
  // One worker and a fixed file order keep ids in the in-memory store, and
  // therefore the generated findings report, reproducible run to run.
  workers: 1,
  fullyParallel: false,
  retries: 0,
  forbidOnly: !!process.env.CI,
  timeout: 30_000,
  globalSetup: './tests/helpers/global-setup.js',
  reporter: process.env.PW_JSON_OUTPUT
    ? [['list'], ['json', { outputFile: process.env.PW_JSON_OUTPUT }]]
    : [['list']],
  use: {
    baseURL: `http://127.0.0.1:${port}`,
    trace: 'off',
    ...devices['Desktop Chrome'],
  },
  webServer: {
    command: 'node src/server.js',
    url: `http://127.0.0.1:${port}/healthz`,
    env: { APP_MODE: mode, PORT: String(port), APP_DEFECTS: process.env.APP_DEFECTS || '' },
    reuseExistingServer: false,
    timeout: 20_000,
  },
});
