/// <reference types="vitest/config" />
import react from "@vitejs/plugin-react";
import { defineConfig } from "vite";

export default defineConfig({
  plugins: [react()],
  build: {
    // No inline scripts or data: URIs for JS, so the CSP can stay strict (SEC-16).
    assetsInlineLimit: 0,
    sourcemap: false,
  },
  server: {
    fs: {
      // index.html references the favicon in docs/brand (used as-is).
      allow: [".", "../docs/brand"],
    },
  },
  test: {
    environment: "jsdom",
    setupFiles: ["src/test/setup.ts"],
    include: ["src/**/*.test.{ts,tsx}", "scripts/**/*.test.ts"],
    restoreMocks: true,
  },
});
