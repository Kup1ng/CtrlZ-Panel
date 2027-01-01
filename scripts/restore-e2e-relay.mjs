#!/usr/bin/env node
// The line of the off-site pull that scripts/compose-restore-e2e.sh cuts in the middle: a TCP relay from one loopback address to
// the sshd on another, both on port 22, because the pull has no port option.
//
//   node scripts/restore-e2e-relay.mjs LISTEN TARGET LIMIT MARKER
//
// The first connection that has brought more than LIMIT bytes back from the server is ended at both ends, and MARKER is written so
// that the test can tell a pull that failed on this cut from one that failed by itself. Every later connection passes whole, so
// the same command run again meets a good line. A cut by byte count, not by time, falls in the same place on a fast runner and a
// slow one: the catalog is far below the limit and the objects are far above it.
import {writeFileSync} from "node:fs";
import {connect, createServer} from "node:net";

const [listen, target, limitText, marker] = process.argv.slice(2);
const limit = Number(limitText);
if (!listen || !target || !marker || !Number.isInteger(limit) || limit < 1) {
  console.error("usage: restore-e2e-relay.mjs LISTEN TARGET LIMIT MARKER");
  process.exit(2);
}

let cut = false;
createServer((client) => {
  const server = connect(22, target);
  let passed = 0;
  const drop = () => {
    client.destroy();
    server.destroy();
  };
  server.on("data", (chunk) => {
    passed += chunk.length;
    if (!cut && passed > limit) {
      cut = true;
      writeFileSync(marker, `${passed}\n`);
      drop();
      return;
    }
    if (!client.write(chunk)) {
      server.pause();
      client.once("drain", () => server.resume());
    }
  });
  server.on("end", () => client.end());
  client.pipe(server);
  client.on("error", drop);
  server.on("error", drop);
  client.on("close", () => server.destroy());
}).listen(22, listen, () => console.log("ready"));
