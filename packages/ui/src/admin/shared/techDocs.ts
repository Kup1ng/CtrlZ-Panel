// The technical documents the admin pages link to (p7 11.2): the ids of the pages of `content/<locale>/tech`. `TechDocLink` draws the link, and
// `admin.techLinks.<id>` holds its text in both languages. A test reads this list.
export const TECH_DOC_LINKS = ["add-a-node", "change-the-domain", "certificates", "sms-gateways", "backup", "restore", "key-rotation"] as const;
export type TechDocId = (typeof TECH_DOC_LINKS)[number];
