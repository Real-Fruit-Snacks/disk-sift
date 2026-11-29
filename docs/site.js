(() => {
  "use strict";
  const root = document.documentElement;
  const meta = document.querySelector('meta[name="color-scheme"]');
  const themeColor = document.querySelector('meta[name="theme-color"]');
  const themeBtn = document.getElementById("theme-btn");
  const toastEl = document.getElementById("site-toast");
  const liveEl = document.getElementById("site-live");

  const announce = (msg) => {
    if (liveEl) liveEl.textContent = msg;
    if (!toastEl) return;
    toastEl.textContent = msg;
    try { toastEl.showPopover(); } catch {}
    clearTimeout(announce._t);
    announce._t = setTimeout(() => {
      try { toastEl.hidePopover(); } catch {}
    }, 2200);
  };

  if (themeBtn && meta) {
    const syncTheme = () => {
      const isLight = meta.content === "light";
      themeBtn.setAttribute("aria-pressed", String(isLight));
      if (themeColor) themeColor.content = isLight ? "#f5f7f9" : "#050507";
    };

    themeBtn.addEventListener("click", (evt) => {
      const next = meta.content === "light" ? "dark" : "light";
      const apply = () => {
        meta.content = next;
        try {
          next === "dark"
            ? localStorage.removeItem("rfs-theme")
            : localStorage.setItem("rfs-theme", "light");
        } catch {}
        syncTheme();
      };
      if (!document.startViewTransition) {
        apply();
        return;
      }
      const r = themeBtn.getBoundingClientRect();
      const x = evt && evt.clientX ? evt.clientX : r.left + r.width / 2;
      const y = evt && evt.clientY ? evt.clientY : r.top + r.height / 2;
      const end = Math.hypot(Math.max(x, innerWidth - x), Math.max(y, innerHeight - y));
      root.style.setProperty("--vt-x", `${x.toFixed(1)}px`);
      root.style.setProperty("--vt-y", `${y.toFixed(1)}px`);
      root.style.setProperty("--vt-r", `${end.toFixed(1)}px`);
      document.startViewTransition(apply);
    });

    syncTheme();
  }

  const modeData = {
    standard: {
      scanner: "NtQueryDirectoryFile + relative NtOpenFile",
      scannerNote: "Parallel rayon pool (one thread per logical CPU). About 19 s warm / 55 s cold on 2.14M files. Never follows junctions or hydrates OneDrive files.",
      links: "Counted per directory entry",
      linksNote: "Hard-linked OS folders such as WinSxS read larger than physical disk usage until elevated.",
      usage: "Processes, Windows PCA, Steam, UserAssist",
      usageNote: "Matches active apps, Windows 11 PCA launch logs, Steam manifests/localconfig, and Explorer UserAssist across desktop and Store apps.",
      cleanup: "User temp, caches, build folders, Recycle Bin, uninstallers",
      cleanupNote: "System-owned caches such as C:\\Windows\\Temp and SoftwareDistribution\\Download stay read-only until elevated.",
    },
    admin: {
      scanner: "Direct NTFS $MFT sequential reader (2 MiB chunks)",
      scannerNote: "Reads the Master File Table straight from the volume handle in seconds, falling back to folder walk with SeBackupPrivilege if needed.",
      links: "Deduplicated by MFT file record",
      linksNote: "Each file record is counted once, so C:\\Windows\\WinSxS reflects actual allocated bytes.",
      usage: "All standard signals + Windows Prefetch",
      usageNote: "Adds %windir%\\Prefetch\\*.pf modified times so background or CLI-launched apps also report last-used dates.",
      cleanup: "Everything in standard mode + Windows temp & update cache",
      cleanupNote: "Can empty C:\\Windows\\Temp and C:\\Windows\\SoftwareDistribution\\Download while keeping the same hard protected-path guard.",
    },
  };

  const modeButtons = document.querySelectorAll("[data-mode-btn]");
  const setMode = (mode) => {
    const d = modeData[mode];
    if (!d) return;
    modeButtons.forEach((b) => b.setAttribute("aria-pressed", String(b.dataset.modeBtn === mode)));
    const set = (id, text) => {
      const el = document.getElementById(id);
      if (el) el.textContent = text;
    };
    set("m-scanner", d.scanner);
    set("m-scanner-note", d.scannerNote);
    set("m-links", d.links);
    set("m-links-note", d.linksNote);
    set("m-usage", d.usage);
    set("m-usage-note", d.usageNote);
    set("m-cleanup", d.cleanup);
    set("m-cleanup-note", d.cleanupNote);
  };
  modeButtons.forEach((btn) => {
    btn.addEventListener("click", () => setMode(btn.dataset.modeBtn));
  });

  const riskButtons = document.querySelectorAll("[data-risk-filter]");
  const ruleRows = document.querySelectorAll("#rules-body tr");
  riskButtons.forEach((btn) => {
    btn.addEventListener("click", () => {
      const want = btn.dataset.riskFilter;
      riskButtons.forEach((b) => b.setAttribute("aria-pressed", String(b === btn)));
      ruleRows.forEach((tr) => {
        const show = want === "all" || tr.dataset.risk === want;
        tr.hidden = !show;
      });
    });
  });

  document.querySelectorAll("[data-copy]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const text = btn.dataset.copy || "";
      try {
        await navigator.clipboard.writeText(text);
        const orig = btn.textContent;
        btn.textContent = "Copied";
        announce("[ok] Copied command to clipboard");
        setTimeout(() => { btn.textContent = orig; }, 1600);
      } catch {
        announce("[!] Clipboard unavailable");
      }
    });
  });
})();
