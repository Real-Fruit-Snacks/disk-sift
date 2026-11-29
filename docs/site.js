(() => {
  "use strict";
  const root = document.documentElement;
  const meta = document.querySelector('meta[name="color-scheme"]');
  const themeColor = document.querySelector('meta[name="theme-color"]');
  const themeBtn = document.getElementById("theme-btn");
  const toastRegion = document.getElementById("site-toasts");
  const liveEl = document.getElementById("site-live");

  const notify = (msg, tone = "is-ok") => {
    if (liveEl) liveEl.textContent = msg;
    if (!toastRegion) return;
    toastRegion.innerHTML = "";
    const item = document.createElement("div");
    item.className = `rfs-toast ${tone}`;
    item.textContent = msg;
    toastRegion.appendChild(item);
    try { toastRegion.showPopover(); } catch {}
    clearTimeout(notify._t);
    notify._t = setTimeout(() => {
      try { toastRegion.hidePopover(); } catch {}
      toastRegion.innerHTML = "";
    }, 2400);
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
      svgScan1: "NtQueryDirectoryFile",
      svgScan2: "28 threads · ~19 s warm",
      svgRank2: "PCA / Steam / UserAssist",
      scanner: "NtQueryDirectoryFile + relative NtOpenFile",
      scannerNote: "Parallel rayon pool (one thread per logical CPU). About 19 s warm / 55 s cold on 2.14M files. Never follows junctions or hydrates OneDrive files.",
      links: "Counted per directory entry",
      linksNote: "Hard-linked OS folders such as C:\\Windows\\WinSxS read larger than physical disk usage until elevated.",
      usage: "Processes, Windows PCA, Steam, UserAssist",
      usageNote: "Matches running processes, Windows 11 PCA launch logs, Steam manifests and localconfig.vdf, and Explorer UserAssist across desktop and Store apps.",
      cleanup: "User temp, caches, build folders, Recycle Bin, uninstallers",
      cleanupNote: "System-owned caches (C:\\Windows\\Temp and SoftwareDistribution\\Download) stay read-only until elevated.",
    },
    admin: {
      svgScan1: "Direct NTFS $MFT",
      svgScan2: "2 MiB chunks · deduplicated",
      svgRank2: "PCA / Steam / Prefetch",
      scanner: "Direct NTFS $MFT sequential reader (2 MiB chunks)",
      scannerNote: "Reads the Master File Table straight from the volume handle in seconds, falling back to folder walk with SeBackupPrivilege if needed.",
      links: "Deduplicated by MFT file record",
      linksNote: "Each file record is counted once, so C:\\Windows\\WinSxS reflects actual allocated bytes on disk.",
      usage: "All standard signals + Windows Prefetch",
      usageNote: "Adds %windir%\\Prefetch\\*.pf modified times so background or CLI-launched apps also report last-used dates.",
      cleanup: "Everything in standard mode + Windows temp & update cache",
      cleanupNote: "Can empty C:\\Windows\\Temp and C:\\Windows\\SoftwareDistribution\\Download while keeping the same hard protected-path guard.",
    },
  };

  const wireSegmented = (group, onChange) => {
    if (!group) return;
    const btns = Array.from(group.querySelectorAll('button[role="radio"]'));
    const activate = (idx) => {
      group.style.setProperty("--rfs-seg-idx", String(idx));
      btns.forEach((b, i) => {
        b.setAttribute("aria-checked", String(i === idx));
        b.tabIndex = i === idx ? 0 : -1;
      });
      onChange(btns[idx], idx);
    };
    btns.forEach((btn, idx) => {
      btn.addEventListener("click", () => activate(idx));
      btn.addEventListener("keydown", (e) => {
        if (e.key === "ArrowRight" || e.key === "ArrowDown") {
          e.preventDefault();
          const next = (idx + 1) % btns.length;
          activate(next);
          btns[next].focus();
        } else if (e.key === "ArrowLeft" || e.key === "ArrowUp") {
          e.preventDefault();
          const prev = (idx - 1 + btns.length) % btns.length;
          activate(prev);
          btns[prev].focus();
        }
      });
    });
  };

  wireSegmented(document.getElementById("mode-seg"), (btn) => {
    const d = modeData[btn.dataset.mode];
    if (!d) return;
    const set = (id, text) => {
      const el = document.getElementById(id);
      if (el) el.textContent = text;
    };
    set("svg-scan-1", d.svgScan1);
    set("svg-scan-2", d.svgScan2);
    set("svg-rank-2", d.svgRank2);
    set("m-scanner", d.scanner);
    set("m-scanner-note", d.scannerNote);
    set("m-links", d.links);
    set("m-links-note", d.linksNote);
    set("m-usage", d.usage);
    set("m-usage-note", d.usageNote);
    set("m-cleanup", d.cleanup);
    set("m-cleanup-note", d.cleanupNote);
  });

  const ruleRows = document.querySelectorAll("#rules-body tr");
  wireSegmented(document.getElementById("risk-seg"), (btn) => {
    const want = btn.dataset.risk;
    ruleRows.forEach((tr) => {
      tr.hidden = !(want === "all" || tr.dataset.risk === want);
    });
  });

  document.querySelectorAll("[data-copy]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const text = btn.dataset.copy || "";
      const label = btn.querySelector(".copy-label");
      try {
        await navigator.clipboard.writeText(text);
        btn.setAttribute("data-copied", "true");
        if (label) label.textContent = "Copied";
        notify("[ok] Copied command to clipboard", "is-ok");
        clearTimeout(btn._t);
        btn._t = setTimeout(() => {
          btn.removeAttribute("data-copied");
          if (label) label.textContent = "Copy";
        }, 1800);
      } catch {
        notify("[!] Clipboard unavailable", "is-warn");
      }
    });
  });
})();
