// The search indexes and their loader map are written at build time by scripts/index.mjs and are not committed. This declaration lets the
// package type-check on a tree where they are not written yet; once they are, the real file is used instead.
declare module "*/generated/search/loaders.ts" {
  export const SEARCH_LOADERS: Record<string, () => Promise<{default: unknown}>>;
}
