// Digest wording, kept apart from core.js so it can be tested under plain Node.

const LEVEL_RANK = { none: 0, watch: 1, suspect: 2, block: 3 };

/** One short Turkish message, or null when nothing reached `suspect`. */
export function digestText(s, mode, lang = "tr") {
  const t = (en, tr) => (lang === "en" ? en : tr);
  if (!s.levels.block && !s.levels.suspect) return null;
  const lines = [
    t(`AgentMirage · last ${s.hours} h`, `AgentMirage · son ${s.hours} saat`),
    t(`block level: ${s.levels.block} · suspect: ${s.levels.suspect} · watched: ${s.levels.watch}`, `engel düzeyi: ${s.levels.block} · şüpheli: ${s.levels.suspect} · izlenen: ${s.levels.watch}`),
  ];
  if (mode !== "block") lines.push(t("(observe mode: nobody was blocked)", "(izleme modu: kimse engellenmedi)"));
  const fw = s.top.filter((c) => c.frameworks.length);
  if (fw.length) {
    lines.push("", t("AI framework markers:", "Yapay zekâ çerçevesi işareti:"));
    for (const c of fw.slice(0, 5)) lines.push(`• ${c.frameworks.join(",")} — ${c.ip} (${c.sites})`);
  }
  const rest = s.top.filter((c) => !c.frameworks.length && LEVEL_RANK[c.max_level] >= 2);
  if (rest.length) {
    lines.push("", t("Highest scores:", "En yüksek puanlılar:"));
    for (const c of rest.slice(0, 5)) lines.push(`• ${c.ip} ${c.max_level}/${c.category} ${Math.round(c.points)}p (${c.sites})`);
  }
  return lines.join("\n");
}
