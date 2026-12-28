import { defineConfig } from 'vitest/config'

// Integration tests against a throwaway PostgreSQL 18 container (started and removed by the
// global setup; no Docker files are written, ADR-0006).
export default defineConfig({
  test: {
    include: ['test/integration/**/*.test.ts'],
    // run-hygiene first: one temp root per run, removed at the end (test/support/run-hygiene.ts).
    globalSetup: [
      'test/support/run-hygiene.ts',
      'test/global-setup.ts',
      'test/integration/global-setup.ts',
    ],
    environment: 'node',
    testTimeout: 60_000,
    hookTimeout: 180_000,
    passWithNoTests: false,
    allowOnly: false,
    fileParallelism: false,
  },
})
