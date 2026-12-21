// Minimal IPv4/IPv6 CIDR matching for the allowlist.

function parseV4(s) {
  const parts = s.split(".");
  if (parts.length !== 4) return null;
  let n = 0n;
  for (const p of parts) {
    if (!/^\d{1,3}$/.test(p) || Number(p) > 255) return null;
    n = (n << 8n) | BigInt(p);
  }
  return n;
}

function parseV6(s) {
  if (s.includes(".")) {
    // ::ffff:1.2.3.4 style tail
    const i = s.lastIndexOf(":");
    const v4 = parseV4(s.slice(i + 1));
    if (v4 === null) return null;
    s = `${s.slice(0, i + 1)}${(v4 >> 16n).toString(16)}:${(v4 & 0xffffn).toString(16)}`;
  }
  const halves = s.split("::");
  if (halves.length > 2) return null;
  const head = halves[0] ? halves[0].split(":") : [];
  const tail = halves.length === 2 && halves[1] ? halves[1].split(":") : [];
  const fill = 8 - head.length - tail.length;
  if (halves.length === 1 ? fill !== 0 : fill < 1) return null;
  const groups = [...head, ...Array(halves.length === 2 ? fill : 0).fill("0"), ...tail];
  let n = 0n;
  for (const g of groups) {
    if (!/^[0-9a-f]{1,4}$/i.test(g)) return null;
    n = (n << 16n) | BigInt(parseInt(g, 16));
  }
  return n;
}

export function parseIp(s) {
  if (!s) return null;
  const v4 = parseV4(s);
  if (v4 !== null) return { v: 4, n: v4 };
  const v6 = parseV6(s);
  return v6 === null ? null : { v: 6, n: v6 };
}

/** @returns {Array<{v:number,n:bigint,mask:bigint}>} */
export function parseCidrs(list) {
  const out = [];
  for (const raw of (list ?? "").split(",").map((x) => x.trim()).filter(Boolean)) {
    const [addr, bitsStr] = raw.split("/");
    const ip = parseIp(addr);
    if (!ip) continue;
    const width = ip.v === 4 ? 32 : 128;
    const bits = bitsStr === undefined ? width : Number(bitsStr);
    if (!Number.isInteger(bits) || bits < 0 || bits > width) continue;
    const mask = bits === 0 ? 0n : ((1n << BigInt(bits)) - 1n) << BigInt(width - bits);
    out.push({ v: ip.v, n: ip.n & mask, mask });
  }
  return out;
}

export function ipAllowed(ipStr, cidrs) {
  if (!cidrs.length) return false;
  const ip = parseIp(ipStr);
  if (!ip) return false;
  return cidrs.some((c) => c.v === ip.v && (ip.n & c.mask) === c.n);
}
