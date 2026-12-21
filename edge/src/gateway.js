// agentmirage-gateway: put in front of a site whose origin is already behind
// Cloudflare (e.g. a Tunnel), on a route such as `example.com/*`. A subrequest
// to the same hostname goes to the origin, not back into this Worker.
// AGENTMIRAGE_ORIGIN (local development only) rewrites requests to another origin.

import { withAgentMirage } from "./sensor.js";

async function passThrough(request, env) {
  if (env.AGENTMIRAGE_ORIGIN) {
    const url = new URL(request.url);
    const origin = new URL(env.AGENTMIRAGE_ORIGIN);
    url.protocol = origin.protocol;
    url.host = origin.host;
    return fetch(new Request(url, request));
  }
  return fetch(request);
}

export default { fetch: withAgentMirage(passThrough) };
