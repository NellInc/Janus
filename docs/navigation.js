(() => {
  "use strict";
  const header = document.getElementById("site-header");
  const toggle = document.getElementById("nav-toggle");
  const nav = document.getElementById("site-nav");
  if (!header || !toggle || !nav) return;

  function menu(open) {
    nav.classList.toggle("is-open", open);
    toggle.setAttribute("aria-expanded", String(open));
    toggle.textContent = open ? "Close" : "Menu";
  }
  toggle.addEventListener("click", () => menu(!nav.classList.contains("is-open")));
  document.addEventListener("click", e => {
    if (nav.classList.contains("is-open") && !toggle.contains(e.target)) menu(false);
  });
  document.addEventListener("focusin", e => {
    if (nav.classList.contains("is-open") && !header.contains(e.target)) menu(false);
  });
  document.addEventListener("keydown", e => {
    if (e.key === "Escape" && nav.classList.contains("is-open")) {
      menu(false);
      toggle.focus();
      return;
    }
    if (
      e.key === "/" &&
      !e.metaKey &&
      !e.ctrlKey &&
      !e.altKey &&
      !/INPUT|TEXTAREA|SELECT/.test(document.activeElement?.tagName || "") &&
      !document.activeElement?.isContentEditable
    ) {
      const candidates = ["#clsSearch", "#waveSearch", "#demo-search", "#cat-filter"];
      for (const sel of candidates) {
        const el = document.querySelector(sel);
        if (el && el.offsetParent !== null) {
          e.preventDefault();
          el.focus({ preventScroll: false });
          el.select?.();
          break;
        }
      }
    }
  });
  matchMedia("(max-width: 1024px)").addEventListener("change", () => menu(false));

  // Scroll-synced oxidized copper bus trace along the header bottom hairline
  const progress = document.createElement("span");
  progress.className = "site-header-progress";
  progress.setAttribute("aria-hidden", "true");
  header.appendChild(progress);

  let rafId = 0;
  const syncHeader = () => {
    rafId = 0;
    const y = window.scrollY || 0;
    header.classList.toggle("is-scrolled", y > 36);
    const maxScroll = Math.max(1, document.documentElement.scrollHeight - window.innerHeight);
    const ratio = Math.min(1, Math.max(0, y / maxScroll));
    progress.style.transform = `scaleX(${ratio.toFixed(4)})`;
  };
  const onScroll = () => {
    if (!rafId) rafId = window.requestAnimationFrame(syncHeader);
  };
  window.addEventListener("scroll", onScroll, { passive: true });
  window.addEventListener("resize", onScroll, { passive: true });
  syncHeader();

  // Subtle verdigris confirmation pulse for copy controls
  document.addEventListener("click", e => {
    const btn = e.target.closest?.(".copy-btn, #wasm-copy-verify, #drop-copy-c");
    if (!btn || btn.disabled) return;
    btn.classList.add("is-copied");
    window.clearTimeout(btn._copyTimer);
    btn._copyTimer = window.setTimeout(() => btn.classList.remove("is-copied"), 1600);
  });
})();
