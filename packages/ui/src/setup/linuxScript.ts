import type {GeneratorId} from "@ctrlz/api-client/hooks/setup.ts";

import {LINUX_SCRIPT_FILE, LINUX_SCRIPT_SHA256} from "./linuxScript.generated.ts";

// The commands of the Linux script's Automatic Setup (p6-ops 9.9, T-367). They are built here and not written in the content files, so
// both languages give the same ones. No command holds the setup code: an argument is in the process list and in the shell history, so the
// script asks for the code on the terminal.

export type LinuxMode = "dot" | "doh";

/** The setup code of each mode, from the registry of generators (spec p3 8.2). Only the DoH one holds the token. */
export const LINUX_GENERATOR: Record<LinuxMode, GeneratorId> = {dot: "linux-dot", doh: "linux-doh"};

/**
 * Fetches the script from this panel and checks it against the hash of the file this build serves. `-f` makes an error answer fail instead
 * of being saved as the script. `sha256sum -c` reads the two spaces between the hash and the name.
 */
export const downloadCommands = (origin: string): string =>
  `curl -fsSLO ${origin}/${LINUX_SCRIPT_FILE}\necho '${LINUX_SCRIPT_SHA256}  ${LINUX_SCRIPT_FILE}' | sha256sum -c -`;

/**
 * The script as the browser saves it. A panel on its private certificate (Caddy's `local_certs`) is refused by `curl` and `wget`, while the
 * browser that shows the page already reaches it; the hash line above checks this copy too.
 */
export const DOWNLOAD_HREF = `/${LINUX_SCRIPT_FILE}`;
export const DOWNLOAD_NAME: string = LINUX_SCRIPT_FILE;

/**
 * `--trust-ca` only for a zone that the view says has a private root: the script refuses it when the code carries no CA, and nobody should
 * add a certificate authority they do not need.
 */
export const installCommand = (mode: LinuxMode, privateRoot: boolean): string =>
  ["sudo sh", LINUX_SCRIPT_FILE, "install", ...(mode === "doh" ? ["--doh"] : []), ...(privateRoot ? ["--trust-ca"] : [])].join(" ");

export const STATUS_COMMAND = `sudo sh ${LINUX_SCRIPT_FILE} status`;
export const REMOVE_COMMAND = `sudo sh ${LINUX_SCRIPT_FILE} uninstall`;
