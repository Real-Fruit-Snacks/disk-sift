// Apply the saved scheme before either the site or offline WebView paints.
"use strict";
const appearance = (() => {
  const root = document.documentElement;
  const scheme = document.querySelector('meta[name="color-scheme"]');
  const color = document.querySelector('meta[name="theme-color"]');
  let requested = "dark";
  let transition;
  function paint() {
    root.dataset.theme = scheme.content = requested;
    color.content = requested === "light" ? "#F5F7F9" : "#050507";
  }
  try {
    if (localStorage.getItem("rfs-theme") === "light") requested = "light";
  } catch { /* Storage is optional. */ }
  paint();

  return function bind(button, refresh) {
    const reduced = matchMedia("(prefers-reduced-motion: reduce)");
    const apply = () => {
      paint();
      refresh(requested);
    };
    const settle = () => {
      transition?.skipTransition();
      apply();
    };
    button.addEventListener("click", () => {
      // A second press can arrive before the first snapshot has painted.
      requested = requested === "light" ? "dark" : "light";
      try { localStorage.setItem("rfs-theme", requested); } catch {}
      if (transition || reduced.matches || !document.startViewTransition) return settle();
      const rect = button.getBoundingClientRect();
      const x = rect.left + rect.width / 2;
      const y = rect.top + rect.height / 2;
      const radius = Math.ceil(Math.hypot(Math.max(x, innerWidth - x), Math.max(y, innerHeight - y)));
      root.style.setProperty("--vt-x", x + "px");
      root.style.setProperty("--vt-y", y + "px");
      root.style.setProperty("--vt-r", radius + "px");
      transition = document.startViewTransition(apply);
      transition.ready.catch(() => {}); // Interrupted snapshots keep the latest choice.
      transition.finished.then(() => { transition = null; });
    });
    window.addEventListener("storage", event => {
      if (!["rfs-theme", "color-scheme"].includes(event.key)) return;
      const next = event.newValue === "light" ? "light" : "dark";
      if (requested === next) return;
      requested = next;
      settle();
    });
    reduced.addEventListener("change", () => { if (reduced.matches) transition?.skipTransition(); });
    refresh(requested);
  };
})();
