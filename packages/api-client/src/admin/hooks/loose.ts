import {adminApi} from "../client.ts";

// The one seam for admin routes that the generated `admin.d.ts` does not hold yet (the P6 operations). The admin client with
// its path typing set aside, once, so that `opsCalls` types its own shapes in and out and nothing else casts. When a
// route lands in the OpenAPI document, its call becomes an ordinary typed `adminApi` call with the same arguments and this file loses a user.

export type Init = {
  params?: {path?: Record<string, string | number>; query?: Record<string, string | number | undefined>};
  body?: unknown;
  signal?: AbortSignal;
  headers?: Record<string, string>;
  bodySerializer?: (body: unknown) => unknown;
};
export type Loose = {
  GET(path: string, init?: Init): Promise<{data?: unknown}>;
  POST(path: string, init?: Init): Promise<{data?: unknown}>;
  PUT(path: string, init?: Init): Promise<{data?: unknown}>;
  PATCH(path: string, init?: Init): Promise<{data?: unknown}>;
  DELETE(path: string, init?: Init): Promise<{data?: unknown}>;
};
export const loose = adminApi as unknown as Loose;
