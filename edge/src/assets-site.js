// For a Workers static-assets site: the Worker runs first and
// serves the files through the ASSETS binding. Needs
// `"assets": {"binding": "ASSETS", "run_worker_first": true, ...}`.

import { withAgentMirage } from "./sensor.js";

export default { fetch: withAgentMirage((request, env) => env.ASSETS.fetch(request)) };
