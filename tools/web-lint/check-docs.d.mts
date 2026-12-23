export type PageInfo = {
  headings: {depth: number; id: string}[];
  steps: number[];
  samples: number;
  setup: string[];
  figures: string[];
  links: string[];
  words: number;
  notes: number;
  warnings: number;
  techs: number;
  values: string[][];
  tables: number[];
  bullets: number[];
  numbered: number[];
};

export function textProblems(text: string, where: string): string[];
export function clientRuleProblems(text: string, where: string, options?: {prose?: boolean}): string[];
export function checkSource(
  source: string,
  options: {file: string; images?: Set<string>; licences?: Record<string, unknown>},
): {problems: string[]; info: PageInfo};
export function linkProblems(file: string, info: PageInfo, ownIds: Set<string>, pages: Map<string, Set<string>>, routes: string[], ownSet: string): string[];
export function checkSvg(file: string, text: string): string[];
export function parityProblems(id: string, fa: PageInfo, en: PageInfo): string[];
export function platformSyncProblems(options: {
  pages: {id: string; set: string; platform?: string}[];
  setupIds: string[];
  setupShown: (locale: string, page: {id: string; set: string; platform?: string}) => string[];
}): {armed: boolean; problems: string[]};
export function bootstrapProblems(options?: {root?: string}): string[];
export function checkDocs(options?: {root?: string}): {problems: string[]; pages: number; platformSyncArmed: boolean};
