export function buildAll(options: {contentDir: string; setupDir: string; outDir: string; uiDocsDir?: string; messagesDir?: string}): {
  files: {set: string; locale: string; file: string; compressed: number}[];
};
