// JANUS Sprint 84: Compact Catalog & Lazy Per-Category Manifest Loader (T019)

let manifestPromise = null;
const categoryCache = new Map();

export async function loadManifest(base = "data") {
  if (!manifestPromise) {
    manifestPromise = fetch(`${base}/catalog_manifest.json`).then((r) => {
      if (!r.ok) throw new Error(`HTTP ${r.status} loading catalog_manifest.json`);
      return r.json();
    });
  }
  return manifestPromise;
}

export async function loadCategory(cat, base = "data") {
  const safe = String(cat || "featured").replace(/[^a-z0-9_-]/gi, "");
  if (categoryCache.has(safe)) return categoryCache.get(safe);
  const p = fetch(`${base}/cat_${safe}.json`).then((r) => {
    if (!r.ok) throw new Error(`HTTP ${r.status} loading cat_${safe}.json`);
    return r.json();
  });
  categoryCache.set(safe, p);
  return p;
}

export function fuzzyScore(query, haystack) {
  if (!query) return 1;
  const q = String(query).toLowerCase().trim();
  const h = String(haystack).toLowerCase();
  const idx = h.indexOf(q);
  if (idx >= 0) return 100 - idx;
  let qi = 0;
  for (let i = 0; i < h.length && qi < q.length; i++) {
    if (h[i] === q[qi]) qi++;
  }
  return qi === q.length ? 10 : 0;
}

export function searchDemos(demos, query, provenance = "all", limit = 24) {
  return demos
    .filter((d) => provenance === "all" || d.provenance === provenance)
    .map((d) => ({
      demo: d,
      score: fuzzyScore(query, `${d.label || ""} ${d.key || ""} ${d.category || ""} ${d.provenance || ""}`),
    }))
    .filter((x) => x.score > 0)
    .sort((a, b) => b.score - a.score)
    .slice(0, limit)
    .map((x) => x.demo);
}
