// functions/_middleware.js for a Cloudflare Pages project. Copy the edge/src
// folder next to it (or vendor it) and add the AGENTMIRAGE service binding plus the
// AGENTMIRAGE_* variables in the Pages project settings.
//
// Not yet exercised on a real Pages deployment; wrangler dev covers the
// Worker shapes (gateway.js, assets-site.js) only.

import { withAgentMirage } from "../agentmirage/sensor.js";

const guarded = withAgentMirage((request, env, ctx) => ctx.next(request));

export const onRequest = (context) =>
  guarded(context.request, context.env, { waitUntil: (p) => context.waitUntil(p), next: context.next });
