export interface Case {
  id: string;
  ran: boolean;
  name: string;
}
export interface Split {
  total: number;
  sizes: number[];
  sha: string;
}
export interface PartResult {
  total: number;
  shard: number;
  ran: number;
  sha: string;
}

export const APPS: string[];
export function listHash(ids: Iterable<string>): string;
export function readCases(path: string): Case[];
export function proveSplit(full: Case[], shards: Case[][]): Split;
export function judgeRun(listed: Case[], run: Case[]): {ran: number; left: number};
export function partLine(index: number, total: number, results: Record<string, PartResult>, reruns: number): string;
