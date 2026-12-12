import {defineConfig} from "vitest/config";

export default defineConfig({
  oxc: {jsx: {runtime: "automatic"}},
  test: {
    testTimeout: 30_000,
    server: {deps: {inline: ["next-intl"]}},
  },
});
