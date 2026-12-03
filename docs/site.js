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
      root.setAttribute("data-theme", isLight ? "light" : "dark");
      themeBtn.setAttribute("aria-pressed", String(isLight));
      if (themeColor) themeColor.content = isLight ? "#f5f7f9" : "#050507";
    };

    window.addEventListener("storage", (e) => {
      if (e.key !== "rfs-theme" && e.key !== "color-scheme") return;
      meta.content = e.newValue === "light" ? "light" : "dark";
      syncTheme();
    });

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
      if (!document.startViewTransition || window.matchMedia("(prefers-reduced-motion: reduce)").matches) {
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

  const tileInfo = {
    users: {
      path: "C:\\Users\\me",
      note: "Browser caches, package stores, Downloads, and project builds",
      badgeClass: "b-ok",
      badgeK: "[ok]",
      badgeText: "24.8 GB safe",
    },
    projects: {
      path: "C:\\Users\\me\\Projects",
      note: "Stale Rust target/ and node_modules untouched 14+ days",
      badgeClass: "b-ok",
      badgeK: "[ok]",
      badgeText: "18.4 GB reclaimable",
    },
    programs: {
      path: "C:\\Program Files",
      note: "Protected system path — apps removed only via their own uninstaller",
      badgeClass: "b-steel",
      badgeK: "[i]",
      badgeText: "protected",
    },
    windows: {
      path: "C:\\Windows",
      note: "Hard-protected except Temp, SoftwareDistribution\\Download, and Minidump",
      badgeClass: "b-warn",
      badgeK: "[!]",
      badgeText: "admin for caches",
    },
  };

  const tiles = document.querySelectorAll("[data-tile]");
  const rPath = document.getElementById("spec-path");
  const rNote = document.getElementById("spec-note");
  const rBadge = document.getElementById("spec-badge");
  tiles.forEach((tile) => {
    tile.addEventListener("click", () => {
      const info = tileInfo[tile.dataset.tile];
      if (!info) return;
      tiles.forEach((t) => t.setAttribute("aria-pressed", String(t === tile)));
      if (rPath) rPath.textContent = info.path;
      if (rNote) rNote.textContent = info.note;
      if (rBadge) {
        rBadge.className = `rfs-badge ${info.badgeClass}`;
        rBadge.innerHTML = `<span class="k">${info.badgeK}</span> ${info.badgeText}`;
      }
    });
  });

  const modeData = {
    standard: {
      svgScan1: "NtQueryDirectoryFile",
      svgScan2: "28 threads · ~19 s warm",
      svgRank2: "PCA / Steam / UserAssist",
      scanner: "NtQueryDirectoryFile + relative NtOpenFile",
      scannerNote: "Parallel rayon pool (one thread per logical CPU). About 19 s warm or 55 s cold on 2.14M files. Never follows junctions or hydrates OneDrive files.",
      links: "Counted per directory entry",
      linksNote: "Hard-linked OS folders such as <code>C:\\Windows\\WinSxS</code> read larger than physical disk usage until elevated.",
      usage: "Processes, Windows PCA, Steam, UserAssist",
      usageNote: "Matches running processes, Windows 11 PCA launch logs, Steam manifests and <code>localconfig.vdf</code>, and Explorer UserAssist across desktop and Store apps.",
      cleanup: "User temp, caches, build folders, Recycle Bin, uninstallers",
      cleanupNote: "System-owned caches (<code>C:\\Windows\\Temp</code> and <code>SoftwareDistribution\\Download</code>) stay read-only until elevated.",
    },
    admin: {
      svgScan1: "Direct NTFS $MFT",
      svgScan2: "2 MiB chunks · deduplicated",
      svgRank2: "PCA / Steam / Prefetch",
      scanner: "Direct NTFS $MFT sequential reader (2 MiB chunks)",
      scannerNote: "Reads the Master File Table straight from the volume handle in seconds, falling back to folder walk with <code>SeBackupPrivilege</code> if needed.",
      links: "Deduplicated by MFT file record",
      linksNote: "Each file record is counted once, so <code>C:\\Windows\\WinSxS</code> reflects actual allocated bytes on disk.",
      usage: "All standard signals + Windows Prefetch",
      usageNote: "Adds <code>%windir%\\Prefetch\\*.pf</code> modified times so background or CLI-launched apps also report last-used dates.",
      cleanup: "Everything in standard mode + Windows temp & update cache",
      cleanupNote: "Can empty <code>C:\\Windows\\Temp</code> and <code>C:\\Windows\\SoftwareDistribution\\Download</code> while keeping the same hard protected-path guard.",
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
    const setText = (id, text) => {
      const el = document.getElementById(id);
      if (el) el.textContent = text;
    };
    const setHtml = (id, html) => {
      const el = document.getElementById(id);
      if (el) el.innerHTML = html;
    };
    setText("svg-scan-1", d.svgScan1);
    setText("svg-scan-2", d.svgScan2);
    setText("svg-rank-2", d.svgRank2);
    setText("m-scanner", d.scanner);
    setHtml("m-scanner-note", d.scannerNote);
    setText("m-links", d.links);
    setHtml("m-links-note", d.linksNote);
    setText("m-usage", d.usage);
    setHtml("m-usage-note", d.usageNote);
    setText("m-cleanup", d.cleanup);
    setHtml("m-cleanup-note", d.cleanupNote);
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
