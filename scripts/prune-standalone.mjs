// Runs after `next build` of each app (the "build" script of apps/*/package.json). Takes sharp and its native libraries out of
// .next/standalone, the folder the image runs.
//
// Images are unoptimised (next.config.ts), so sharp never runs. Next traces it anyway, as an optional dependency that
// image-optimizer.js requires, together with the libvips of the build machine: a 15 MB shared library under LGPL that
// carries about thirty URL strings of its own (XMP and EXIF namespaces, image-format sites). Next's own exclude globs
// (outputFileTracingExcludes) did not keep them out under Turbopack (GitHub web job run 47495210708 still found
// libvips-cpp.so in .next/standalone), and a trace option that we cannot see work is no gate, so the folder is cleaned
// here, after the fact, and the URL scan of scripts/check-web-bundle.mjs judges what is left.
//
//   node ../../scripts/prune-standalone.mjs      from the app folder, as `pnpm build` runs it
import {existsSync, lstatSync, readdirSync, rmSync} from "node:fs";
import {join, resolve} from "node:path";
import {fileURLToPath} from "node:url";

const OURS = /^(?:sharp(?:@.*)?|@img(?:\+.*)?)$/;

/** The names under `dir` that are sharp, one of its pinned folders, or the `@img` scope of its native packages. */
function doomed(dir) {
  if (!existsSync(dir)) return [];
  return readdirSync(dir).filter((name) => OURS.test(name));
}

/**
 * Removes sharp from a standalone folder and returns what it removed (paths relative to it). A link is removed itself and never
 * followed. Nothing is an error: a folder without sharp is the case where Next's own excludes worked.
 */
export function pruneStandalone(standalone) {
  const removed = [];
  const drop = (dir) => {
    for (const name of doomed(dir)) {
      rmSync(join(dir, name), {recursive: true, force: true});
      removed.push(join(dir, name).slice(standalone.length + 1).replaceAll("\\", "/"));
    }
  };
  const modules = join(standalone, "node_modules");
  drop(modules);
  const store = join(modules, ".pnpm");
  if (!existsSync(store)) return removed;
  drop(store);
  // The hoisted folder of the store, and the node_modules of every package in it, where pnpm links a package's dependencies.
  drop(join(store, "node_modules"));
  for (const entry of readdirSync(store)) {
    const inner = join(store, entry, "node_modules");
    if (entry !== "node_modules" && lstatSync(join(store, entry)).isDirectory()) drop(inner);
  }
  return removed;
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const standalone = resolve(process.cwd(), ".next", "standalone");
  if (!existsSync(standalone)) {
    console.error(`prune-standalone: ${standalone} does not exist: run it from an app folder, after next build`);
    process.exit(1);
  }
  const removed = pruneStandalone(standalone);
  console.log(`prune-standalone: ${removed.length} sharp folder(s) and link(s) left out of .next/standalone`);
}
