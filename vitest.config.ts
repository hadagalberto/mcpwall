import { defineConfig } from "vitest/config";

export default defineConfig({
  test: {
    // The README install test creates a temporary checkout with its own tests.
    include: ["test/**/*.test.ts"],
    testTimeout: 15_000,
    coverage: {
      provider: "v8",
      include: ["src/**/*.ts"],
      thresholds: { lines: 90 },
      reporter: ["text", "lcov"],
    },
  },
});
