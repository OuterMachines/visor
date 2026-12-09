import { defineConfig } from "vitest/config"

export default defineConfig({
  test: {
    pool: "threads",
    include: ["scenarios/**/*.test.ts"],
    fileParallelism: false,
    testTimeout: 180_000,
    hookTimeout: 120_000,
  },
})
