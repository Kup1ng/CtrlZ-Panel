// The stand-in of the two dashboards of the old layout on a CI runner, where the real web images cannot be built (they need the
// HeroUI token). Every path answers 200 on port 3000, which is what the healthcheck of docker-compose.yml asks of /fa/login.
import {createServer} from "node:http";

createServer((_, response) => {
  response.writeHead(200, {"content-type": "text/plain; charset=utf-8"});
  response.end("adoptlab stand-in\n");
}).listen(3000, "0.0.0.0");
