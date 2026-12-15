import type {ManifestPage} from "../src/manifest.ts";

export type ContentRead = {
  pages: ManifestPage[];
  problems: string[];
  meta: Record<string, {title: string; headings: {depth: number; text: string; id: string | null}[]}>;
  images: {id: string; file: string; licence: string}[];
};

export function readContent(contentDir: string): ContentRead;
export function renderGenerated(contentDir: string): {files: Record<string, string>; problems: string[]};
