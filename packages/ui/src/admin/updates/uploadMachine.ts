import type {UploadCalls} from "@ctrlz/api-client/admin/hooks/ops.ts";
import {UPLOAD_CHUNK_BYTES, type BundleUpload} from "@ctrlz/api-client/admin/hooks/opsTypes.ts";

// p6-ops 10.1 and 10.2: the page upload. A bundle goes up in chunks of 1 MiB, one at a time, and every state-changing call of it is
// `admin-fresh`, so the fresh code can lapse in the middle of a 256 MiB file. Two things follow, and both live here and not in a component:
//
//   1. Every call goes through `call`, the page's `useCheckedWrite().send`. When a chunk is refused with `totp_fresh_required` the dialog
//      opens and, once the admin has typed a new code, the SAME chunk is sent again; nothing is lost and nothing is sent twice.
//   2. The server is the one that knows how far the upload got. A lost connection, a closed tab or a refused chunk ends the run with the
//      error, and the next run starts again from `next_chunk` of the server's own row (`resume`), never from what this page counted.
//
// What is checked here is the order and the shape of the calls. The bytes are the browser's `Blob.slice`, the hash was taken before the run.

type Api = Pick<UploadCalls, "create" | "chunk" | "finish">;

export type SendProgress = {chunk: number; chunks: number; sentBytes: number; totalBytes: number};

/** The server asked for the same chunk again, or an earlier one, more than this many times in a row: something is wrong and the run stops. */
export const STALL_LIMIT = 3;

export class UploadStalled extends Error {
  constructor() {
    super("The server keeps asking for the same chunk.");
    this.name = "UploadStalled";
  }
}

/** Whether the open upload of the server is this file: the same size and the same hash. Only then may a run go on from its `next_chunk`. */
export function matchesUpload(upload: Pick<BundleUpload, "state" | "size_bytes" | "sha256"> | null | undefined, size: number, sha256: string): boolean {
  return !!upload && upload.state === "open" && upload.size_bytes === size && upload.sha256 === sha256;
}

/**
 * What became of the upload the dialog follows, from the server's newest row. The import runs after `:finish` answered, so the row is the only
 * place the result can be read, and it is matched by id: a row kept from an earlier upload (a refetch that failed) must not be shown as this
 * one's result.
 */
export function uploadOutcome(row: Pick<BundleUpload, "id" | "state"> | null | undefined, followed: string | null): "checking" | "taken" | "failed" {
  if (!row || row.id !== followed) return "checking";
  return row.state === "taken" || row.state === "failed" ? row.state : "checking";
}

/**
 * Sends `file`: creates the upload (or goes on with `resume`, a row `matchesUpload` accepted), sends each chunk from the one the server wants,
 * then finishes. Returns the upload id once `:finish` was accepted (202); the result of the import is read afterwards from the upload's row.
 * Throws whatever a call throws, with the upload left as it is, so the next call of this function with the server's row resumes it.
 */
export async function sendFile(args: {
  api: Api;
  file: Blob;
  sha256: string;
  resume?: Pick<BundleUpload, "id" | "next_chunk"> | null;
  /** The page's `send`: opens the fresh-code dialog on `totp_fresh_required` and repeats the call once. */
  call: <T>(run: () => Promise<T>) => Promise<T>;
  signal?: AbortSignal;
  onId?: (id: string) => void;
  onProgress?: (progress: SendProgress) => void;
}): Promise<string> {
  const {api, file, sha256, resume, call, signal, onId, onProgress} = args;
  let id: string;
  let size: number;
  let next: number;
  if (resume) {
    id = resume.id;
    next = resume.next_chunk;
    // The chunk size of a resumed upload is the one it was made with, which is the one of 10.1.
    size = UPLOAD_CHUNK_BYTES;
  } else {
    const created = await call(() => api.create(file.size, sha256));
    id = created.id;
    size = created.chunk_bytes;
    next = 0;
  }
  onId?.(id);
  const chunks = Math.ceil(file.size / size);
  let stalls = 0;
  while (next < chunks) {
    signal?.throwIfAborted();
    const at = next;
    const bytes = file.slice(at * size, Math.min((at + 1) * size, file.size));
    onProgress?.({chunk: at, chunks, sentBytes: Math.min(at * size, file.size), totalBytes: file.size});
    const answer = await call(() => api.chunk(id, at, bytes, signal));
    // The server names the chunk it wants next. Usually that is the one after this; after a repeat or a lost answer it can be another.
    stalls = answer.next_chunk <= at ? stalls + 1 : 0;
    if (stalls > STALL_LIMIT) throw new UploadStalled();
    next = answer.next_chunk;
  }
  signal?.throwIfAborted();
  onProgress?.({chunk: chunks, chunks, sentBytes: file.size, totalBytes: file.size});
  await call(() => api.finish(id));
  return id;
}
