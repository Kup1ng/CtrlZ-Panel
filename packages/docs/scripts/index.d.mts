export function buildAll(options: {contentDir: string; setupDir: string; outDir: string}): {
  files: {set: string; locale: string; file: string; compressed: number}[];
};
