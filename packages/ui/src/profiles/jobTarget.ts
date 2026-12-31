// What the job dialog of a followed job is opened for (state only: a job's id is not in the address). A 202 names the job (`jobId`) and what
// it is for (`kind`, and for a rules batch or an upload the `action`, so the dialog and the toast have a title); a 409 `job_running` names
// none, and `resume` asks for the tenant's active one. The title of that job comes from its own `Job.kind`, because it may be something the
// person did not start from where they are.
export type JobTarget =
  | {jobId: string; kind: "import" | "duplicate"}
  | {jobId: string; kind: "rules_batch" | "upload"; action: FollowedAction}
  | {resume: true; jobId?: undefined; kind?: undefined};

/** Which rules batch or upload it was. Words are made from this when they are shown, so no translated string is kept in the store. */
export type FollowedAction = {do: "copy" | "move" | "edit" | "enable" | "disable" | "delete"} | {do: "upload"; folder?: string; made?: MadeFolder};

/** The folder an upload made for its file, so that it can be taken away again if the job fails. */
export type MadeFolder = {profileId: string; folderId: string};
