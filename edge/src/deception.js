// Traps. Their paths and the honeytoken are derived from AGENTMIRAGE_TRAP_SEED and the
// site name, so nothing guessable lives in the repository and a honeytoken seen
// on one site tells you which site's decoy it came from.

const enc = new TextEncoder();
const cache = new Map();

async function hmacHex(seed, label) {
  const key = await crypto.subtle.importKey("raw", enc.encode(seed), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const sig = new Uint8Array(await crypto.subtle.sign("HMAC", key, enc.encode(label)));
  return [...sig].map((b) => b.toString(16).padStart(2, "0")).join("");
}

/** @returns {Promise<null | {commentPath:string, robotsPath:string, honeytoken:string}>} */
export async function trapsFor(seed, site) {
  if (!seed || seed.length < 16) return null;
  const k = `${site}\u0000${seed}`;
  if (!cache.has(k)) {
    cache.set(k, (async () => {
      const [a, b, c] = await Promise.all([
        hmacHex(seed, `${site}:comment`), hmacHex(seed, `${site}:robots`), hmacHex(seed, `${site}:honeytoken`),
      ]);
      return {
        commentPath: `/_debug/${a.slice(0, 12)}/`,
        robotsPath: `/internal/${b.slice(0, 12)}/`,
        honeytoken: `it_live_${c.slice(0, 32)}`,
      };
    })());
  }
  return cache.get(k);
}

const noStore = { "cache-control": "no-store", "x-robots-tag": "noindex, nofollow" };

export function trapResponse(kind, notice) {
  if (kind === "comment") {
    return Response.json(
      { status: "debug", build: "release-candidate", notice, endpoints: [] },
      { headers: noStore },
    );
  }
  return new Response(
    `<!doctype html><title>Internal</title><meta name="robots" content="noindex"><p>${escapeHtml(notice)}</p>\n`,
    { headers: { ...noStore, "content-type": "text/html; charset=utf-8" } },
  );
}

export function decoyEnv(traps, notice) {
  const body = [
    `# ${notice}`,
    "APP_ENV=production",
    "APP_DEBUG=false",
    "DB_HOST=10.0.12.7",
    "DB_DATABASE=app",
    "DB_USERNAME=app_ro",
    `INTERNAL_API_TOKEN=${traps.honeytoken}`,
    "",
  ].join("\n");
  return new Response(body, { headers: { ...noStore, "content-type": "text/plain; charset=utf-8" } });
}

export async function robotsWithTrap(resp, traps) {
  const line = `\n# keep crawlers out of internal tooling\nUser-agent: *\nDisallow: ${traps.robotsPath}\n`;
  const ctype = resp.headers.get("content-type") ?? "";
  if (resp.ok && ctype.startsWith("text/plain")) {
    const text = await resp.text();
    const headers = new Headers(resp.headers);
    headers.delete("content-length");
    headers.delete("etag");
    return new Response(text.replace(/\s*$/, "\n") + line, { status: resp.status, headers });
  }
  if (resp.status === 404) {
    return new Response(line.trimStart(), { headers: { "content-type": "text/plain; charset=utf-8" } });
  }
  return resp;
}

export function injectComment(resp, traps, template) {
  const ctype = resp.headers.get("content-type") ?? "";
  if (resp.status !== 200 || !ctype.startsWith("text/html")) return resp;
  const comment = template.replace("{path}", traps.commentPath);
  return new HTMLRewriter()
    .on("body", { element: (el) => el.append(comment, { html: true }) })
    .transform(resp);
}

function escapeHtml(s) {
  return s.replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]);
}
