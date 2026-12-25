// disk-sift front end. Plain JS, no build step. All disk access happens in
// Rust; this file renders results and asks for confirmation before any change.
"use strict";

const { invoke } = window.__TAURI__.core;
const { listen } = window.__TAURI__.event;

const $ = (sel, root = document) => root.querySelector(sel);
const ICONS = "assets/rfs-icons.svg";

const state = {
  drives: [],
  summary: null,
  suggestions: [],
  dismissed: [],
  selected: new Set(),
  files: [],
  filesLoaded: false,
  filesSort: { key: "allocated", dir: "desc" },
  folder: null,
  folderMapItems: null,
  folderSort: { key: "allocated", dir: "desc" },
  dupes: null,
  dupesRunning: false,
  scanGen: 0,
  apps: [],
  appIcons: {},
  appsLoaded: false,
  elevated: false,
  scanning: false,
};

// ---------- formatting ----------
function bytes(n) {
  if (!n) return "0 B";
  const u = ["B", "KB", "MB", "GB", "TB"];
  let i = 0;
  let v = n;
  while (v >= 1024 && i < u.length - 1) { v /= 1024; i++; }
  if (i > 0 && v >= 1023.95 && i < u.length - 1) { v /= 1024; i++; }
  return i === 0 ? `${n} B` : `${v.toFixed(v >= 100 ? 0 : 1)} ${u[i]}`;
}
const num = (n) => Number(n || 0).toLocaleString("en-US");
// Keep the full count available even when the rail needs a compact label.
function tabCount(name, total) {
  const count = $("#" + name + "-count");
  const exact = total == null ? "" : String(total);
  count.textContent = total < 10000 ? exact : Number(total).toLocaleString("en-US", { notation: "compact", maximumFractionDigits: 0 });
  count.title = exact;
  const tab = $("#tab-" + name);
  if (exact) tab.setAttribute("aria-label", tab.title + " " + exact);
  else tab.removeAttribute("aria-label");
}
function ago(unix) {
  if (!unix) return "unknown";
  const secs = Math.max(0, Math.floor(Date.now() / 1000 - unix));
  const days = Math.floor(secs / 86400);
  if (days <= 0) return "today";
  if (days === 1) return "yesterday";
  if (days < 60) return `${days} days ago`;
  if (days < 365) return `${Math.floor(days / 30)} months ago`;
  if (days < 730) return "1 year ago";
  return `${Math.floor(days / 365)} years ago`;
}
function shortAgo(unix) {
  if (!unix) return "";
  const secs = Math.max(0, Math.floor(Date.now() / 1000 - unix));
  if (secs < 60) return "just now";
  if (secs < 3600) return `${Math.floor(secs / 60)}m ago`;
  if (secs < 86400) return `${Math.floor(secs / 3600)}h ago`;
  return ago(unix);
}
function esc(s) {
  return String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
}
const codeify = (s) => esc(s).replace(/`([^`]+)`/g, "<code>$1</code>");
const icon = (name, cls = "") => `<svg class="rfs-icon ${cls}" aria-hidden="true"><use href="${ICONS}#rfs-i-${name}"/></svg>`;
const badge = (kind, tag, label) => `<span class="rfs-badge b-${kind}"><span class="k">[${esc(tag)}]</span> ${esc(label)}</span>`;

async function copyText(text) {
  try {
    await navigator.clipboard.writeText(text);
    toast("ok", "Copied path.");
  } catch {
    toast("fail", "Clipboard write failed.");
  }
}

// ---------- toasts ----------
function toast(kind, message) {
  const region = $("#toasts");
  const removeToast = (el) => {
    el.remove();
    if (region.childElementCount === 0 && region.matches(":popover-open")) {
      region.hidePopover();
    }
  };
  const t = document.createElement("div");
  t.className = `rfs-toast is-${kind}`;
  t.setAttribute("role", kind === "fail" ? "alert" : "status");
  const tag = { ok: "[ok]", warn: "[!]", fail: "[x]", info: "[i]" }[kind];
  const msg = document.createElement("span");
  msg.textContent = `${tag} ${message}`;
  const close = document.createElement("button");
  close.className = "rfs-toast-close";
  close.type = "button";
  close.setAttribute("aria-label", "Dismiss");
  close.innerHTML = icon("close", "rfs-icon-sm");
  close.onclick = () => removeToast(t);
  t.append(msg, close);
  region.append(t);
  // Re-promote toast popover above any currently open modal <dialog>.
  if (region.matches(":popover-open")) region.hidePopover();
  region.showPopover();
  setTimeout(() => removeToast(t), kind === "fail" ? 10000 : 5500);
}

// Reset a reopened dialog without moving the workspace or an underlying review.
function openDialog(dlg) {
  hideMapOverlays();
  dlg.showModal();
  const body = dlg.querySelector(".rfs-scroll-region");
  if (body) body.scrollTop = 0;
}

// ---------- confirmation dialog ----------
function confirmAction({ title, copy, items = [], confirmLabel, kind = "destructive action" }) {
  const dlg = $("#confirm");
  if (dlg.open) return Promise.resolve(false);
  $("#confirm-h").textContent = title;
  $("#confirm-p").textContent = copy;
  $("#confirm-kind").textContent = kind;
  $("#confirm-ok").textContent = confirmLabel;
  const list = $("#confirm-list");
  list.replaceChildren(
    ...items.map(([label, size]) => {
      const li = document.createElement("li");
      const a = document.createElement("span");
      a.textContent = label;
      const b = document.createElement("span");
      b.textContent = size || "";
      li.append(a, b);
      return li;
    }),
  );
  dlg.returnValue = "";
  return new Promise((resolve) => {
    dlg.addEventListener("close", () => resolve(dlg.returnValue === "confirm"), { once: true });
    openDialog(dlg);
  });
}

// ---------- tabs ----------
const tabs = ["overview", "suggest", "folders", "files", "dupes", "changes", "apps"];
let activeTab = "overview";
function showTab(name) {
  activeTab = name;
  hideMapOverlays();
  updateWorkspace();
  for (const t of tabs) {
    const on = t === name;
    const btn = $(`#tab-${t}`);
    btn.setAttribute("aria-selected", String(on));
    btn.tabIndex = on ? 0 : -1;
    $(`#panel-${t}`).hidden = !on;
  }
  $("#page-scroll").scrollTop = 0;
  if (name === "apps" && !state.appsLoaded) loadApps();
  if (name !== "overview" && name !== "apps" && (state.scanning || !state.summary)) return;
  if (name === "files" && state.summary && !state.filesLoaded) loadFiles();
  if (name === "folders" && state.summary && !state.folder) loadFolder(0);
  if (name === "dupes") renderDupes();
  if (name === "changes") loadSnapshots();
  if (name === "folders") requestAnimationFrame(() => drawFolderMap());
  if (name === "overview") requestAnimationFrame(() => drawOverviewMap());
}
for (const t of tabs) $(`#tab-${t}`).addEventListener("click", () => showTab(t));
$(".rfs-tablist").addEventListener("keydown", (e) => {
  const idx = tabs.indexOf(activeTab);
  let next = idx;
  if (e.key === "ArrowRight" || e.key === "ArrowDown") next = (idx + 1) % tabs.length;
  else if (e.key === "ArrowLeft" || e.key === "ArrowUp") next = (idx - 1 + tabs.length) % tabs.length;
  else if (e.key === "Home") next = 0;
  else if (e.key === "End") next = tabs.length - 1;
  else return;
  e.preventDefault();
  showTab(tabs[next]);
  $(`#tab-${tabs[next]}`).focus();
});
document.addEventListener("click", (e) => {
  const g = e.target.closest("[data-goto]");
  if (g) {
    showTab(g.dataset.goto);
    $("#tab-" + activeTab).focus({preventScroll:true});
  }
});

// ---------- theme ----------
function syncTheme(name) {
  const light = name === "light";
  const btn = $("#theme-btn");
  btn.title = light ? "Switch to dark mode" : "Switch to light mode";
  btn.setAttribute("aria-pressed", String(light));
  invoke("set_caption", { light }).catch(() => {});
  drawOverviewMap();
  drawFolderMap();
}

// ---------- drives and scan states ----------
const scanViews = {
  suggest: ["Suggestions", "See which caches, apps and files are worth reviewing.", "check-circle"],
  folders: ["Folders", "Explore folders by size and open the storage map.", "folder"],
  files: ["Large files", "Find the largest files and their locations.", "file"],
  dupes: ["Duplicates", "Choose where to look for identical files.", "copy"],
  changes: ["Changes", "Compare a complete scan with an earlier scan of the same location.", "diff"],
};

for (const [key, [title, hint, symbol]] of Object.entries(scanViews)) {
  const panel = $(`#panel-${key}`);
  const content = document.createElement("div");
  content.className = "scan-content";
  content.append(...panel.childNodes);
  const gate = document.createElement("div");
  gate.className = "scan-required";
  gate.innerHTML = `${icon(symbol)}<h2>${title}</h2><p></p><button type="button" class="rfs-btn rfs-btn-outline" data-goto="overview"></button>`;
  gate.dataset.hint = hint;
  panel.append(content, gate);
}

function updateWorkspace() {
  const leavingProgress = !state.scanning && $("#scan-progress").contains(document.activeElement);
  const leavingGate = state.summary && document.activeElement.closest(".scan-required");
  const ready = !!state.summary && !state.scanning;
  $("#overview-empty").hidden = state.scanning || ready;
  $("#overview-result").hidden = !ready;
  $("#scan-progress").hidden = !state.scanning;
  $("#search-open-btn").disabled = !ready;
  if (leavingProgress && activeTab === "overview") {
    $(ready ? "#rescan" : "#welcome-folder").focus({ preventScroll: true });
  } else if (ready && leavingGate) {
    $("#tab-" + activeTab).focus({ preventScroll: true });
  }
  $("#new-scan").hidden = state.scanning || (!ready && activeTab === "overview");
  for (const gate of document.querySelectorAll(".scan-required")) {
    gate.hidden = ready;
    gate.previousElementSibling.hidden = !ready;
    if (!ready) {
      $("p", gate).textContent = state.scanning ? "This view will be ready when the scan finishes." : gate.dataset.hint;
      $("button", gate).textContent = state.scanning ? "View progress" : "Choose a location";
    }
  }
}

const DRIVE_KIND_LABELS = {
  fixed: ["Local drives", "steel", "local"],
  network: ["Network drives", "warn", "network"],
  removable: ["Removable drives", "beacon", "usb"],
  ram_disk: ["RAM drives", "steel", "ram"],
};

function driveKindForPath(path) {
  if (!path) return null;
  const norm = path.replace(/\//g, "\\");
  if (norm.startsWith("\\\\")) return "network";
  if (state.summary && state.summary.root) {
    const r = state.summary.root.replace(/\//g, "\\").replace(/\\+$/, "").toLowerCase();
    const p = norm.replace(/\\+$/, "").toLowerCase();
    if (r && (p === r || p.startsWith(`${r}\\`)) && state.summary.drive_kind) {
      return state.summary.drive_kind;
    }
  }
  const drv = norm.slice(0, 3).toUpperCase();
  const matched = state.drives.find((d) => (d.root || "").toUpperCase() === drv);
  return matched ? (matched.kind || "fixed") : null;
}

function isPermanentPath(path) {
  if (!path) return false;
  const norm = path.replace(/\//g, "\\");
  if (norm.startsWith("\\\\")) return true;
  if (state.summary && state.summary.supports_recycle_bin === false) {
    const r = (state.summary.root || "").replace(/\//g, "\\").replace(/\\+$/, "").toLowerCase();
    const p = norm.replace(/\\+$/, "").toLowerCase();
    if (r && (p === r || p.startsWith(`${r}\\`))) return true;
  }
  const drv = norm.slice(0, 3).toUpperCase();
  const matched = state.drives.find((d) => (d.root || "").toUpperCase() === drv);
  if (matched) return matched.supports_recycle_bin === false;
  return false;
}

function removeBtnAttrs(path, name) {
  if (isPermanentPath(path)) {
    return {
      title: "Delete permanently (no Recycle Bin)",
      aria: `Permanently delete ${name}`,
    };
  }
  return {
    title: "Move to Recycle Bin",
    aria: `Move ${name} to the Recycle Bin`,
  };
}

function normRootKey(root) {
  if (!root) return "";
  const s = root.trim().replace(/\//g, "\\");
  if (/^[a-zA-Z]:\\?$/.test(s)) return `${s[0].toUpperCase()}:\\`;
  return s.replace(/\\+$/, "").toLowerCase();
}

function syncDriveSelect(activeRoot) {
  const sel = $("#drive-select");
  if (!sel) return;
  for (const el of [...sel.querySelectorAll("[data-custom-root]")]) el.remove();
  if (!activeRoot) return;
  const targetKey = normRootKey(activeRoot);
  const existing = [...sel.options].find((o) => !o.disabled && normRootKey(o.value) === targetKey);
  if (existing) {
    sel.value = existing.value;
    return;
  }
  const og = document.createElement("optgroup");
  og.label = "Active target";
  og.dataset.customRoot = "1";
  const opt = document.createElement("option");
  opt.value = activeRoot;
  opt.textContent = activeRoot;
  og.appendChild(opt);
  sel.appendChild(og);
  sel.value = activeRoot;
}

function driveOptionText(d) {
  const letter = d.root.slice(0, 2);
  if (d.kind === "network") {
    const target = d.remote_path || d.label || "Network drive";
    return d.unavailable
      ? `${target} (${letter}) · offline`
      : d.total > 0
        ? `${target} (${letter}) · ${bytes(d.free)} free`
        : `${target} (${letter}) · mounted share`;
  }
  const fallback = d.kind === "removable" ? "Removable disk" : d.kind === "ram_disk" ? "RAM disk" : "Local disk";
  return `${d.label || fallback} (${letter}) · ${bytes(d.free)} free`;
}

function renderDrives() {
  const sel = $("#drive-select");
  const prev = sel.value;
  const kinds = [...new Set(state.drives.map((d) => d.kind || "fixed"))];
  const makeOpt = (d) => {
    const o = document.createElement("option");
    o.value = d.root;
    o.disabled = Boolean(d.unavailable);
    o.textContent = driveOptionText(d);
    return o;
  };
  if (kinds.length > 1) {
    sel.replaceChildren(
      ...kinds.map((k) => {
        const og = document.createElement("optgroup");
        og.label = (DRIVE_KIND_LABELS[k] || DRIVE_KIND_LABELS.fixed)[0];
        for (const d of state.drives.filter((x) => (x.kind || "fixed") === k)) {
          og.appendChild(makeOpt(d));
        }
        return og;
      }),
    );
  } else {
    sel.replaceChildren(...state.drives.map(makeOpt));
  }
  if (state.summary && state.summary.root) {
    syncDriveSelect(state.summary.root);
  } else if (prev && [...sel.options].some((o) => o.value === prev && !o.disabled)) {
    sel.value = prev;
  } else {
    const firstEnabled = [...sel.options].find((o) => !o.disabled);
    if (firstEnabled) sel.value = firstEnabled.value;
  }
  const hasEnabled = [...sel.options].some((o) => !o.disabled && Boolean(o.value));
  if (!state.drives.length && !hasEnabled) sel.add(new Option("No drives available", ""));
  sel.disabled = $("#scan-btn").disabled = !hasEnabled;

  $("#drive-grid").innerHTML = state.drives.map((d) => {
    const kind = d.kind || "fixed";
    const [, bTone, bTag] = DRIVE_KIND_LABELS[kind] || DRIVE_KIND_LABELS.fixed;
    const fallbackLabel = kind === "network" ? "Network drive" : kind === "removable" ? "Removable disk" : kind === "ram_disk" ? "RAM disk" : "Local disk";
    const label = d.label || fallbackLabel;
    const name = d.root.slice(0, 2);
    const used = d.total > 0 ? Math.max(0, d.total - d.free) : 0;
    const pct = d.total > 0 ? Math.min(100, (used * 100) / d.total) : 0;
    const kindBadge = d.unavailable
      ? `<span class="rfs-badge b-fail"><span class="k">[offline]</span></span>`
      : `<span class="rfs-badge b-${bTone}"><span class="k">[${bTag}]</span></span>`;
    const metaFallback = kind === "network" ? "Network share" : kind === "removable" ? "Removable drive" : kind === "ram_disk" ? "RAM drive" : "Local drive";
    const remoteLine = d.remote_path
      ? `<span class="drive-remote mono" title="${esc(d.remote_path)}">${esc(d.remote_path)}</span>`
      : `<span>${esc(d.filesystem || metaFallback)}</span>`;
    const capHtml = d.unavailable
      ? `<div><span>Offline</span><span>Reconnect in Explorer, then refresh</span></div>
         <div class="meter" aria-hidden="true"><span style="inline-size:0%"></span></div>`
      : d.total > 0
        ? `<div><span>${bytes(d.free)} free of ${bytes(d.total)}</span><span>${pct.toFixed(0)}% used</span></div>
           <div class="meter ${pct >= 90 ? "is-full" : ""}" aria-hidden="true"><span style="inline-size:${pct.toFixed(1)}%"></span></div>`
        : `<div><span>Mounted share</span><span>Capacity unknown</span></div>
           <div class="meter" aria-hidden="true"><span style="inline-size:0%"></span></div>`;
    const noteLine = !d.unavailable && d.supports_recycle_bin === false
      ? `<div class="drive-note">No Recycle Bin — confirmed deletions are permanent.</div>`
      : "";
    return `<article class="drive ${d.unavailable ? "is-offline" : ""}">
      <div class="drive-head">
        <span class="drive-letter">${esc(name)}</span>
        <div class="drive-info">
          <div class="drive-title-row"><h4>${esc(label)}</h4>${kindBadge}</div>
          ${remoteLine}
        </div>
      </div>
      <div class="capacity">
        ${capHtml}
        ${noteLine}
      </div>
      <button class="rfs-btn rfs-btn-outline" type="button" data-scan="${esc(d.root)}" ${d.unavailable ? "disabled" : ""} aria-label="${d.unavailable ? `${esc(name)} ${esc(label)} is offline` : `Scan ${esc(name)} ${esc(label)}`}">${d.unavailable ? "Offline" : `Scan ${esc(name)} ${icon("arrow-right", "rfs-icon-sm")}`}</button>
    </article>`;
  }).join("") || '<div class="rfs-state-box is-empty">No drives found. Refresh the list, choose a folder, or enter a network path.</div>';
}

let driveRequest = 0;
async function loadDrives() {
  const request = ++driveRequest;
  $("#reload-drives").disabled = true;
  try {
    const drives = await invoke("list_drives");
    if (request !== driveRequest) return;
    state.drives = drives;
    renderDrives();
  } catch (err) {
    if (request !== driveRequest) return;
    state.drives = [];
    renderDrives();
    $("#drive-grid").textContent = "Couldn’t load drives. Try Refresh, choose a folder, or enter a network path.";
    toast("fail", String(err));
  } finally {
    if (request === driveRequest) $("#reload-drives").disabled = false;
  }
}

$("#reload-drives").addEventListener("click", loadDrives);
$("#drive-grid").addEventListener("click", e => {
  const button = e.target.closest("[data-scan]");
  if (button && !button.disabled) {
    syncDriveSelect(button.dataset.scan);
    startScan(button.dataset.scan);
  }
});
$("#new-scan").addEventListener("click", async () => {
  await loadDrives();
  if (state.summary?.root) syncDriveSelect(state.summary.root);
  if (!state.scanning && !$("#choose-scan").open) openDialog($("#choose-scan"));
});
$("#cancel-choose").addEventListener("click", () => $("#choose-scan").close());
$("#choose-scan form").addEventListener("submit", e => {
  e.preventDefault();
  const sel = $("#drive-select");
  const opt = sel.selectedOptions[0];
  if (!sel.value || (opt && opt.disabled)) return;
  $("#choose-scan").close();
  startScan(sel.value);
});
$("#rescan").addEventListener("click", () => startScan(state.summary?.root));
async function chooseFolder() {
  if (state.scanning) return;
  try {
    const folder = await invoke("pick_folder");
    if (!folder) return;
    $("#choose-scan").close();
    await startScan(folder);
  } catch (err) {
    toast("fail", String(err));
  }
}
$("#welcome-folder").addEventListener("click", chooseFolder);
$("#pick-folder-btn").addEventListener("click", chooseFolder);

let uncSubmitting = false;
function setUncError(msg) {
  const inp = $("#unc-path-input");
  const err = $("#unc-error");
  if (msg) {
    err.textContent = msg;
    err.hidden = false;
    inp.setCustomValidity(msg);
    inp.setAttribute("aria-invalid", "true");
    inp.focus();
  } else {
    err.hidden = true;
    err.textContent = "";
    inp.setCustomValidity("");
    inp.removeAttribute("aria-invalid");
  }
}
function openUncDialog() {
  if (state.scanning) return;
  if ($("#choose-scan").open) $("#choose-scan").close();
  const dlg = $("#unc-dlg");
  const inp = $("#unc-path-input");
  setUncError("");
  dlg.returnValue = "";
  if (!dlg.open) openDialog(dlg);
  inp.focus();
  inp.select();
}
$("#welcome-unc").addEventListener("click", openUncDialog);
$("#choose-unc-btn").addEventListener("click", openUncDialog);
$("#unc-cancel-btn").addEventListener("click", () => {
  if (!uncSubmitting) $("#unc-dlg").close();
});
$("#unc-dlg").addEventListener("cancel", (e) => {
  if (uncSubmitting) e.preventDefault();
});
$("#unc-path-input").addEventListener("input", () => {
  setUncError("");
});
$("#unc-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  if (uncSubmitting || state.scanning) return;
  const dlg = $("#unc-dlg");
  const inp = $("#unc-path-input");
  const btn = $("#unc-scan-btn");
  if (state.dupesRunning) {
    setUncError("Finish or stop the duplicate check before starting a new scan.");
    return;
  }
  const raw = inp.value.trim().replace(/^"+|"+$/g, "").trim();
  const normalized = raw.replace(/\//g, "\\");
  const validDrive = /^[a-zA-Z]:($|\\)/.test(normalized);
  const validUnc = /^\\\\[^\\/?*.][^\\/?*]*\\[^\\/?*]+/.test(normalized);
  const validExtUnc = /^\\\\\?\\UNC\\[^\\/?*.][^\\/?*]*\\[^\\/?*]+/i.test(normalized);
  const validExtDrive = /^\\\\\?\\[a-zA-Z]:\\/i.test(normalized);
  if (!raw || (!validDrive && !validUnc && !validExtUnc && !validExtDrive)) {
    setUncError("Enter a drive path (like U:\\) or UNC share (like \\\\fileserver\\share).");
    return;
  }
  uncSubmitting = true;
  btn.disabled = true;
  try {
    const id = await invoke("start_scan", { root: raw });
    dlg.close();
    await startScan(raw, id);
  } catch (ex) {
    if (dlg.open) {
      setUncError(String(ex) || "Could not start scan for that path.");
    }
  } finally {
    uncSubmitting = false;
    btn.disabled = false;
  }
});

const phases = {
  scanning: ["Scanning", "Reading files and folders…"],
  apps: ["Reading installed apps", "Matching installed apps to the scanned folders."],
  suggestions: ["Checking suggestions", "Checking possible cleanup items against your exclusions."],
  preparing: ["Preparing results", "Opening the storage map."],
};
let currentScan = null;

function showProgress(p, stopping) {
  const [label, description] = phases[p.phase];
  const title = stopping ? "Stopping scan" : label;
  if ($("#scan-state").textContent !== title) $("#scan-state").textContent = title;
  $("#prog-files").textContent = num(p.files);
  $("#prog-dirs").textContent = num(p.dirs);
  $("#prog-bytes").textContent = bytes(p.bytes);
  $("#prog-elapsed").textContent = `${(p.elapsed_ms / 1000).toFixed(1)} s`;
  const rate = p.elapsed_ms > 0 ? Math.round((p.files * 1000) / p.elapsed_ms) : 0;
  $("#prog-rate").textContent = `${num(rate)} files/s`;
  const detail = stopping ? "Keeping the results collected so far." : p.current || description;
  $("#prog-current").textContent = detail;
  $("#prog-current").title = detail;
}

function showSave(p, stopping) {
  const saving = p.phase === "saving" || p.phase === "committing";
  const stop = $("#stop-save");
  const focused = document.activeElement === stop;
  $("#save-progress").hidden = !saving;
  stop.disabled = stopping || p.phase === "committing";
  if (saving) {
    const label = p.phase === "committing" ? "Finishing save" : stopping ? "Stopping save" : "Saving scan";
    if ($("#save-state").textContent !== label) $("#save-state").textContent = label;
    $("#save-percent").textContent = p.percent + "%";
    $("#save-bar").value = p.percent;
  }
  const note = $("#save-note");
  const messages = {
    stopped: p.summary.cancelled ? "" : "Saving stopped. You can use these results until you close Disk Sift or scan again.",
    latest_only: "Saved for reopening. Disk Sift couldn’t add a copy to the comparison history.",
    save_failed: "Disk Sift couldn’t save this scan. You can still use the results. Check free space and folder permissions before rescanning.",
  };
  const message = messages[p.phase] || "";
  if (note.textContent !== message) note.textContent = message;
  note.hidden = !message;
  if (focused && (!saving || stop.disabled)) $("#rescan").focus({ preventScroll: true });
  return saving;
}

async function startScan(customRoot, resumeId) {
  if (state.scanning) return;
  if (state.dupesRunning) { toast("info", "Finish or stop the duplicate check before a new scan."); return; }
  const root = customRoot || $("#drive-select").value;
  if (!root) { chooseFolder(); return; }
  const run = {id:resumeId, stopping:false};
  currentScan = run;
  ++state.scanGen;
  state.scanning = true;
  const heading = $("#prog-root");
  heading.textContent = root;
  heading.title = root;
  $("#cancel-btn").disabled = false;
  $("#save-progress").hidden = $("#save-note").hidden = true;
  showProgress({phase:"scanning", files:0, dirs:0, bytes:0, elapsed_ms:0, current:"Preparing scan…"});
  showTab("overview");
  $("#cancel-btn").focus({preventScroll:true});
  try {
    run.id ??= await invoke("start_scan", { root });
    if (currentScan !== run) return;
    if (run.stopping) await requestStop(run);
    pollScan(run);
  } catch (e) {
    if (currentScan !== run) return;
    currentScan = null;
    state.scanning = false;
    updateWorkspace();
    toast("fail", String(e));
  }
}

async function requestStop(run) {
  if (!run || run !== currentScan) return;
  run.stopping = true;
  const btn = state.scanning ? $("#cancel-btn") : $("#stop-save");
  if (document.activeElement === btn) {
    $(state.scanning ? "#scan-state" : "#rescan").focus({ preventScroll: true });
  }
  btn.disabled = true;
  if (state.scanning) {
    $("#scan-state").textContent = "Stopping scan";
    $("#prog-current").textContent = "Keeping the results collected so far.";
  } else {
    $("#save-state").textContent = "Stopping save";
  }
  if (run.id == null) return; // start_scan is still registering this request.
  try { await invoke("cancel_scan", { id:run.id }); }
  catch (e) {
    if (currentScan !== run) return;
    run.stopping = false;
    btn.disabled = false;
    toast("fail", String(e));
  }
}
$("#cancel-btn").addEventListener("click", () => requestStop(currentScan));
$("#stop-save").addEventListener("click", () => requestStop(currentScan));

// One request at a time. The backend retains the final state, so even a
// tiny scan or a busy WebView cannot miss the completion notification.
async function pollScan(run) {
  let p;
  try {
    p = await invoke("scan_update", {id:run.id});
  } catch (e) {
    if (currentScan !== run) return;
    if ((run.retries = (run.retries || 0) + 1) < 3) {
      setTimeout(() => pollScan(run), 250);
      return;
    }
    currentScan = null;
    state.scanning = false;
    if (document.activeElement === $("#stop-save")) $("#rescan").focus({ preventScroll: true });
    $("#save-progress").hidden = true;
    const st = await invoke("status").catch(() => null);
    if (currentScan) return;
    if (st?.active_scan) {
      const [id, root] = st.active_scan;
      startScan(root, id);
    } else {
      if (st?.summary) applySummary(st.summary);
      else updateWorkspace();
      toast("fail", String(e));
    }
    return;
  }
  if (currentScan !== run) return;
  run.retries = 0;
  if (!p.summary) {
    showProgress(p, run.stopping || p.stopping);
  } else {
    const s = p.summary;
    if (state.scanning) {
      state.scanning = false;
      applySummary(s);
      if (activeTab !== "overview" && s.cancelled) toast("warn", `Stopped at ${num(s.files)} files. Results are partial.`);
      else if (activeTab !== "overview" && p.phase !== "stopped") toast("ok", `Scanned ${num(s.files)} files in ${(s.elapsed_ms / 1000).toFixed(1)} s.`);
    }
    if (!showSave(p, run.stopping || p.stopping)) {
      currentScan = null;
      if (s.saved_at && !state.summary.saved_at) {
        state.summary.saved_at = s.saved_at;
        renderSummary(state.summary);
        if (activeTab === "changes") loadSnapshots();
      }
      return;
    }
  }
  setTimeout(() => pollScan(run), 100);
}

const cacheListener = listen("cache-loaded", ({payload:s}) => {
  if (!state.scanning && !state.summary) applySummary(s);
});

function renderSummary(s) {
  syncDriveSelect(s.root);
  $("#sum-safe").textContent = bytes(s.reclaim_safe);
  $("#sum-review").textContent = bytes(s.reclaim_review);
  $("#sum-scan-tag").textContent = s.cancelled ? "Partial scan" : s.cached ? "Saved scan"
    : (s.method === "mft" ? "NTFS scan" : "Scan results") + (s.saved_at ? " · Saved" : "");
  $("#result-path").textContent = s.root;
  $("#sum-scan").textContent = num(s.files);
  $("#sum-scan-note").textContent = `${num(s.dirs)} folders · ${bytes(s.allocated)} on disk · ${(s.elapsed_ms / 1000).toFixed(1)} s`;
  const cacheNote = $("#cache-note");
  cacheNote.hidden = !s.cached;
  cacheNote.textContent = s.cached ? `Saved ${s.saved_at ? shortAgo(s.saved_at) : "previously"}. Rescan to see current sizes.` : "";
  const partial = $("#partial-note");
  partial.hidden = !s.cancelled && !s.suggestions_skipped;
  partial.textContent = s.cancelled
    ? "Scan stopped. These totals are partial. Disk Sift skipped suggestions and kept your previous saved scan."
    : s.suggestions_skipped ? "File totals are complete. You stopped the scan before Disk Sift finished checking suggestions." : "";
  const remoteNote = $("#remote-note");
  if (s.supports_recycle_bin === false) {
    const kindWord = s.drive_kind === "removable"
      ? "Removable drive"
      : s.drive_kind === "ram_disk"
        ? "RAM disk"
        : s.drive_kind === "fixed"
          ? "Mounted volume"
          : "Network share";
    const serverHint = s.drive_kind === "network" ? " (unless your server keeps Previous Versions)" : "";
    remoteNote.hidden = false;
    remoteNote.innerHTML = `<strong>${kindWord}</strong>Windows does not have a Recycle Bin on <span class="mono">${esc(s.root)}</span>. Any deletion you confirm on this target permanently removes those files${serverHint}.`;
  } else {
    remoteNote.hidden = true;
    remoteNote.textContent = "";
  }
  const note = $("#denied-note");
  note.hidden = !s.denied;
  if (s.denied) {
    if (s.drive_kind === "network") {
      note.textContent = `Disk Sift could not read ${num(s.denied)} network ${s.denied === 1 ? "folder" : "folders"} under your current credentials. These totals may be low.`;
    } else {
      note.textContent = `Disk Sift could not read ${num(s.denied)} ${s.denied === 1 ? "folder" : "folders"}. These totals may be low. `;
      if (!s.elevated) {
        const admin = document.createElement("button");
        admin.type = "button";
        admin.className = "rfs-btn rfs-btn-ghost rfs-btn-sm";
        admin.id = "denied-elevate";
        admin.textContent = "About admin mode";
        admin.onclick = askElevate;
        note.append(admin);
      }
    }
  }
}

async function applySummary(s) {
  state.summary = s;
  const gen = ++state.scanGen;
  ++folderReq; ++filesReq; ++searchReq;
  clearTimeout(folderFilterTimer);
  clearTimeout(fileFilterTimer);
  clearTimeout(searchTimer);
  state.files = [];
  state.filesLoaded = state.appsLoaded = false;
  state.folder = state.folderMapItems = state.dupes = null;
  state.selected.clear();
  state.suggestions = [];
  state.dismissed = [];
  state.overviewItems = [];
  state.overviewRects = [];
  state.folderRects = [];
  $("#select-safe-btn").disabled = true;
  updateCleanButton();
  $("#folder-filter").value = $("#file-filter").value = "";
  $("#folder-table tbody").replaceChildren();
  $("#file-table tbody").replaceChildren();
  $("#breakdown-section").hidden = true;
  tabCount("dupes", null);
  tabCount("apps", null);
  tabCount("suggest", null);
  $("#top-suggest").replaceChildren();
  $("#suggest-body").replaceChildren();
  $("#dismissed-box").hidden = true;
  renderSummary(s);
  updateWorkspace();
  showTab(activeTab);
  try {
    const [, , top] = await Promise.all([loadSuggestions(), loadBreakdown(), invoke("children", { id:0, limit:80 }), loadDrives()]);
    if (gen === state.scanGen) {
      state.overviewItems = top.items;
      drawOverviewMap();
    }
  } catch (error) {
    if (gen === state.scanGen) toast("fail", String(error));
  }
}

// ---------- suggestions ----------
const RISKS = [
  ["safe", "ok", "ok", "Lower risk"],
  ["review", "warn", "!", "Review first"],
  ["info", "steel", "i", "Information"],
];
const selectable = (s) => ["clear_contents", "recycle", "delete_permanent", "empty_recycle_bin"].includes(s.action.kind);

let suggestReq = 0;
async function loadSuggestions() {
  const gen = state.scanGen;
  const req = ++suggestReq;
  const payload = await invoke("suggestions");
  if (gen !== state.scanGen || req !== suggestReq) return;
  state.suggestions = payload.active || [];
  state.dismissed = payload.dismissed || [];
  const ids = new Set(state.suggestions.map((s) => s.id));
  for (const id of [...state.selected]) if (!ids.has(id)) state.selected.delete(id);
  renderSuggestions();
}

const actionLabels = {
  clear_contents: "Permanently empty folder",
  delete_permanent: "Permanently delete",
  empty_recycle_bin: "Permanently empty Recycle Bin on all drives",
  uninstall: "Uninstall",
  recycle: "Move to Recycle Bin",
  compress_lzx: "Compress",
};
const irreversible = kind => ["clear_contents", "empty_recycle_bin", "delete_permanent"].includes(kind);

function reviewLabel(kind, target) {
  const action = actionLabels[kind] || kind;
  // The bin action already names its full scope. It has no individual path.
  return kind === "empty_recycle_bin" || !target ? action : action + " · " + target;
}

// Only reorder the approved subset. All other changes keep their relative order.
function reviewOrder(selected) {
  const empty = item => item.action.kind === "empty_recycle_bin";
  const mixed = selected.some(empty) && selected.some(item => item.action.kind === "recycle");
  return {
    items: mixed ? selected.sort((a, b) => Number(empty(b)) - Number(empty(a))) : selected,
    notice: mixed ? "First, permanently empty the Recycle Bin on all drives. Files recycled afterward stay in the bin." : "",
  };
}

// Recyclable files have moved. Their bytes still count against disk space.
function cleanupTotals(removed, recycled, skipped = 0, failed = 0) {
  const parts = [];
  if (removed) parts.push(`${bytes(removed)} deleted`);
  if (recycled) parts.push(`${bytes(recycled)} moved to the Recycle Bin`);
  if (skipped) parts.push(`${num(skipped)} skipped`);
  if (failed) parts.push(`${num(failed)} failed`);
  return parts.join(" · ") || "No bytes removed";
}

function receiptTotals(plan) {
  // Existing receipts include recycled sizes in total_freed_bytes.
  const receipt = plan.receipt;
  const movedIds = new Set(plan.items.filter(i => i.action.kind === "recycle").map(i => i.item_id));
  const moved = receipt.results.reduce((sum, r) =>
    movedIds.has(r.item_id) && r.status === "executed" ? sum + r.freed_bytes : sum, 0);
  const deleted = Math.max(0, receipt.total_freed_bytes - moved);
  const parts = [];
  if (deleted || moved) parts.push(cleanupTotals(deleted, moved));
  if (receipt.total_compressed_saved_bytes) parts.push(`${bytes(receipt.total_compressed_saved_bytes)} saved by compression`);
  return parts.join(" · ") || "No bytes removed";
}

function suggRow(s, withControls) {
  const check = withControls && selectable(s)
    ? `<input type="checkbox" class="rfs-check" data-sel="${esc(s.id)}" ${state.selected.has(s.id) ? "checked" : ""} aria-label="Select ${esc(s.title)}" aria-description="${esc([actionLabels[s.action.kind], s.path, s.reason].filter(Boolean).join(". "))}">`
    : "";
  const acts = [];
  if (s.path) {
    acts.push(`<button class="rfs-btn rfs-btn-ghost rfs-btn-sm icon-btn" type="button" data-jump="${esc(s.path)}" title="View in Folders" aria-label="View ${esc(s.title)} in Folders">${icon("search", "rfs-icon-sm")}</button>`);
    acts.push(`<button class="rfs-btn rfs-btn-ghost rfs-btn-sm icon-btn" type="button" data-copy="${esc(s.path)}" title="Copy path" aria-label="Copy path of ${esc(s.title)}">${icon("copy", "rfs-icon-sm")}</button>`);
    acts.push(`<button class="rfs-btn rfs-btn-ghost rfs-btn-sm icon-btn" type="button" data-reveal="${esc(s.path)}" title="Show in Explorer" aria-label="Show ${esc(s.title)} in Explorer">${icon("folder", "rfs-icon-sm")}</button>`);
  }
  if (s.action.kind === "uninstall") {
    acts.push(`<button class="rfs-btn rfs-btn-fault-outline rfs-btn-sm" type="button" data-uninstall="${esc(s.action.app_id)}" data-name="${esc(s.title)}">Uninstall</button>`);
  }
  if (withControls) {
    acts.push(`<button class="rfs-btn rfs-btn-ghost rfs-btn-sm icon-btn" type="button" data-dismiss="${esc(s.id)}" title="Dismiss suggestion" aria-label="Dismiss ${esc(s.title)}">${icon("eye-off", "rfs-icon-sm")}</button>`);
  }
  return `<div class="sugg">
    <div class="check-slot">${check}</div>
    <div class="body">
      <div class="title"><span>${esc(s.title)}</span><span class="rfs-badge b-steel"><span class="k">[${esc(s.category.toLowerCase())}]</span></span>${irreversible(s.action.kind) ? `<span class="rfs-badge b-fail"><span class="k">[!]</span> permanent</span>` : ""}</div>
      ${s.path ? `<div class="path mono" title="${esc(s.path)}">${esc(s.path)}</div>` : ""}
      <div class="reason">${codeify(s.reason)}</div>
    </div>
    <div class="size">${bytes(s.bytes)}</div>
    <div class="acts">${acts.join("")}</div>
  </div>`;
}

const skippedSuggestions = `<div class="rfs-state-box is-empty">${badge("steel", "i", "skipped")}<p>Complete a scan to see cleanup suggestions.</p></div>`;
function renderSuggestions() {
  const list = state.suggestions;
  tabCount("suggest", list.length || null);

  const body = $("#suggest-body");
  if (!state.summary) {
    body.innerHTML = `<div class="rfs-state-box is-empty">${badge("steel", "empty", "no scan yet")}<p>Scan a drive to get suggestions.</p></div>`;
  } else if (state.summary.suggestions_skipped && !list.length) {
    body.innerHTML = skippedSuggestions;
  } else if (list.length === 0) {
    body.innerHTML = `<div class="rfs-state-box is-empty">${badge("ok", "ok", "nothing to suggest")}<p>No active suggestions on this drive.</p></div>`;
  } else {
    body.innerHTML = RISKS.map(([risk, kind, tag, label]) => {
      const items = list.filter((s) => s.risk === risk);
      if (!items.length) return "";
      const total = items.reduce((a, s) => a + s.bytes, 0);
      const groupSel = items.filter(selectable);
      const allIn = groupSel.length > 0 && groupSel.every((s) => state.selected.has(s.id));
      const toggleBtn = groupSel.length
        ? `<button class="rfs-btn rfs-btn-ghost rfs-btn-sm" type="button" data-group-sel="${risk}">${allIn ? "Deselect group" : "Select group"}</button>`
        : "";
      return `<div class="sugg-group"><header><div class="row">${badge(kind, tag, label)}${toggleBtn}</div><span class="total">${bytes(total)}</span></header>
        <div class="sugg-list">${items.map((s) => suggRow(s, true)).join("")}</div></div>`;
    }).join("");
  }

  const dbox = $("#dismissed-box");
  if (state.dismissed.length > 0) {
    dbox.hidden = false;
    $("#dismissed-summary").textContent = `Dismissed suggestions (${state.dismissed.length})`;
    $("#dismissed-list").innerHTML = state.dismissed
      .map((s) => `<div class="sugg">
        <div class="check-slot"></div>
        <div class="body">
          <div class="title"><span>${esc(s.title)}</span><span class="rfs-badge b-steel"><span class="k">[${esc(s.category.toLowerCase())}]</span></span>${irreversible(s.action.kind) ? `<span class="rfs-badge b-fail"><span class="k">[!]</span> permanent</span>` : ""}</div>
          ${s.path ? `<div class="path mono" title="${esc(s.path)}">${esc(s.path)}</div>` : ""}
        </div>
        <div class="size">${bytes(s.bytes)}</div>
        <div class="acts"><button class="rfs-btn rfs-btn-outline rfs-btn-sm" type="button" data-restore="${esc(s.id)}">Restore</button></div>
      </div>`)
      .join("");
  } else {
    dbox.hidden = true;
  }

  const top = list.filter((s) => s.risk !== "info").slice(0, 5);
  $("#top-suggest").innerHTML = top.length
    ? top.map((s) => suggRow(s, false)).join("")
    : state.summary?.suggestions_skipped ? skippedSuggestions
    : `<div class="rfs-state-box is-empty">${badge("ok", "ok", "clean")}<p>Nothing crossed the size thresholds.</p></div>`;
  syncSuggestionSelection();
}

function syncSuggestionSelection() {
  const included = s => state.selected.has(s.id);
  for (const button of document.querySelectorAll("[data-group-sel]")) {
    const selectableItems = state.suggestions.filter(s => s.risk === button.dataset.groupSel && selectable(s));
    button.textContent = selectableItems.every(included) ? "Deselect group" : "Select group";
  }
  const safe = state.suggestions.filter(s => s.risk === "safe" && selectable(s));
  $("#select-safe-btn").textContent = safe.length && safe.every(included)
    ? "Deselect lower risk" : "Select lower risk";
  $("#select-safe-btn").disabled = !safe.length;
  for (const box of document.querySelectorAll("[data-sel]")) box.checked = state.selected.has(box.dataset.sel);
  updateCleanButton();
}

function updateCleanButton() {
  const chosen = state.suggestions.filter((s) => state.selected.has(s.id));
  const total = chosen.reduce((a, s) => a + s.bytes, 0);
  $("#clean-btn").disabled = chosen.length === 0;
  $("#clean-summary").textContent = `${num(chosen.length)} selected · ${bytes(total)}`;
}

$("#select-safe-btn").addEventListener("click", () => {
  const safe = state.suggestions.filter((s) => s.risk === "safe" && selectable(s));
  const allOn = safe.length > 0 && safe.every((s) => state.selected.has(s.id));
  for (const s of safe) allOn ? state.selected.delete(s.id) : state.selected.add(s.id);
  syncSuggestionSelection();
});
$("#restore-all-btn").addEventListener("click", async () => {
  await invoke("restore_suggestion", { id: null });
  await refreshAfterChange();
  toast("ok", "Restored all dismissed suggestions.");
});

document.addEventListener("change", (e) => {
  const c = e.target.closest("[data-sel]");
  if (!c) return;
  c.checked ? state.selected.add(c.dataset.sel) : state.selected.delete(c.dataset.sel);
  syncSuggestionSelection();
});

$("#clean-btn").addEventListener("click", async () => {
  const { items: chosen, notice } = reviewOrder(state.suggestions.filter(s => state.selected.has(s.id)));
  if (!chosen.length) return;
  const deletes = chosen.filter((s) => s.action.kind === "clear_contents").length;
  const perms = chosen.filter((s) => s.action.kind === "delete_permanent").length;
  const recycles = chosen.filter((s) => s.action.kind === "recycle").length;
  const parts = notice ? [notice] : [];
  if (deletes) parts.push("Permanently clear the contents of " + deletes + (deletes === 1 ? " folder." : " folders."));
  if (!notice && chosen.some((s) => s.action.kind === "empty_recycle_bin")) {
    parts.push("Permanently empty the Recycle Bin on all drives.");
  }
  if (perms) parts.push("Permanently delete " + perms + (perms === 1 ? " item" : " items") + " without using the Recycle Bin.");
  if (recycles && !notice) parts.push("Move " + recycles + (recycles === 1 ? " item" : " items") + " to the Recycle Bin.");
  const permanent = chosen.some(s => irreversible(s.action.kind));
  const count = chosen.length + (chosen.length === 1 ? " item" : " items");
  const ok = await confirmAction({
    title: permanent ? "Apply permanent changes?" : `Recycle ${count}?`,
    copy: parts.join(" ") + " Files in use are skipped.",
    items: chosen.map(s => [
      reviewLabel(s.action.kind, s.path || s.title), bytes(s.bytes),
    ]),
    confirmLabel: permanent ? "Apply permanent changes" : "Move to Recycle Bin",
    kind: permanent ? "permanent deletion" : "move to Recycle Bin",
  });
  if (!ok) return;
  $("#clean-btn").disabled = true;
  let removed = 0, recycled = 0, skipped = 0, failed = 0;
  for (const s of chosen) {
    try {
      const out = await invoke("act", { action: s.action, id: s.id });
      if (out.ok) {
        if (s.action.kind === "recycle") recycled += out.freed;
        else removed += out.freed;
        skipped += out.skipped;
        state.selected.delete(s.id);
      }
      else { failed++; toast("fail", out.message); }
    } catch (e) { failed++; toast("fail", String(e)); }
  }
  toast(failed || skipped ? "warn" : "ok", cleanupTotals(removed, recycled, skipped, failed));
  await refreshAfterChange();
});

async function refreshAfterChange() {
  const gen = state.scanGen;
  await loadSuggestions();
  const st = await invoke("status");
  if (gen !== state.scanGen || state.scanning) return;
  if (st.summary) {
    state.summary = st.summary;
    renderSummary(st.summary);
  }
  state.files = [];
  state.filesLoaded = false;
  await loadBreakdown();
  if (activeTab === "files" && state.summary) await loadFiles();
  if (state.folder) await loadFolder(state.folder.id, true);
  if ($("#search-dlg").open) await runSearch();
  const top = await invoke("children", { id: 0, limit: 80 }).catch(() => null);
  if (top && gen === state.scanGen) { state.overviewItems = top.items; drawOverviewMap(); }
  await loadDrives();
}

// Global delegated buttons.
document.addEventListener("click", async (e) => {
  const gs = e.target.closest("[data-group-sel]");
  if (gs) {
    const items = state.suggestions.filter((s) => s.risk === gs.dataset.groupSel && selectable(s));
    const allOn = items.length > 0 && items.every((s) => state.selected.has(s.id));
    for (const s of items) allOn ? state.selected.delete(s.id) : state.selected.add(s.id);
    syncSuggestionSelection();
    return;
  }
  const dis = e.target.closest("[data-dismiss]");
  if (dis) {
    await invoke("dismiss_suggestion", { id: dis.dataset.dismiss });
    state.selected.delete(dis.dataset.dismiss);
    await refreshAfterChange();
    toast("info", "Suggestion dismissed.");
    return;
  }
  const res = e.target.closest("[data-restore]");
  if (res) {
    await invoke("restore_suggestion", { id: res.dataset.restore });
    await refreshAfterChange();
    toast("ok", "Suggestion restored.");
    return;
  }
  const ex = e.target.closest("[data-export]");
  if (ex) {
    const kind = ex.dataset.export;
    const format = ex.dataset.fmt || "csv";
    const folderId = kind === "folder" && state.folder ? state.folder.id : null;
    const query = kind === "folder"
      ? $("#folder-filter").value.trim()
      : kind === "files"
        ? $("#file-filter").value.trim()
        : null;
    try {
      const saved = await invoke("export_report", { kind, format, folderId, query });
      if (saved) toast("ok", `Saved report to ${saved}`);
    } catch (err) { toast("fail", String(err)); }
    return;
  }
  const cp = e.target.closest("[data-copy]");
  if (cp) { copyText(cp.dataset.copy); return; }
  const jp = e.target.closest("[data-jump]");
  if (jp) {
    const req = ++folderReq;
    const id = await invoke("find_path", { path: jp.dataset.jump });
    if (req !== folderReq) return;
    if (id === null || id === undefined) { toast("warn", "Path is not in the current scan."); return; }
    if ($("#search-dlg").open) $("#search-dlg").close();
    showTab("folders");
    await loadFolder(id);
    return;
  }
  const rv = e.target.closest("[data-reveal]");
  if (rv) {
    const out = await invoke("reveal", { path: rv.dataset.reveal });
    if (!out.ok) toast("fail", out.message);
    return;
  }
  const lv = e.target.closest("[data-leftovers]");
  if (lv) { showLeftovers(lv.dataset.leftovers, lv.dataset.name); return; }
  const un = e.target.closest("[data-uninstall]");
  if (un) {
    const app = state.apps.find((a) => a.id === un.dataset.uninstall);
    const isStore = app && app.store;
    const ok = await confirmAction({
      title: `Uninstall ${un.dataset.name}?`,
      copy: isStore
        ? `Are you sure? This removes Microsoft Store app ${un.dataset.name} for your user account.`
        : `Are you sure? This starts ${un.dataset.name}'s own uninstaller. Click Reload on Apps when it finishes.`,
      items: app ? [[app.uninstall || app.quiet_uninstall || "", bytes(app.size)]] : [],
      confirmLabel: isStore ? "Remove Store App" : "Start Uninstaller",
    });
    if (!ok) return;
    try {
      const out = await invoke("act", { action: { kind: "uninstall", app_id: un.dataset.uninstall }, id: null });
      toast(out.ok ? (isStore ? "ok" : "info") : "fail", out.message);
      if (out.ok && isStore) await reloadApps();
    } catch (err) { toast("fail", String(err)); }
    return;
  }
  const rc = e.target.closest("[data-recycle]");
  if (rc) {
    const targetPath = rc.dataset.recycle;
    const perm = isPermanentPath(targetPath);
    const kind = driveKindForPath(targetPath);
    const serverHint = kind === "network" ? " (unless your server keeps Previous Versions)" : "";
    const driveLabel = kind === "removable"
      ? "Removable drives"
      : kind === "ram_disk"
        ? "RAM disks"
        : "Network and removable drives";
    const ok = await confirmAction(perm ? {
      title: `Permanently delete ${rc.dataset.name}?`,
      copy: `${driveLabel} have no Windows Recycle Bin. ${targetPath} will be permanently deleted and cannot be undone locally${serverHint}.`,
      items: [[targetPath, rc.dataset.size]],
      confirmLabel: "Delete permanently",
      kind: "permanent deletion",
    } : {
      title: `Move ${rc.dataset.name} to the Recycle Bin?`,
      copy: `${targetPath} will move to the Recycle Bin. It still uses disk space until the bin is emptied.`,
      items: [[targetPath, rc.dataset.size]],
      confirmLabel: "Move to Recycle Bin",
    });
    if (!ok) return;
    try {
      const out = await invoke("act", { action: { kind: perm ? "delete_permanent" : "recycle", path: targetPath }, id: null });
      if (out.ok) {
        if (out.skipped > 0) {
          toast("warn", `Partially deleted (${bytes(out.freed)} freed; ${num(out.skipped)} items in use were skipped).`);
        } else {
          toast("ok", perm ? `Permanently deleted (${bytes(out.freed)}).` : `Moved to the Recycle Bin (${bytes(out.freed)}).`);
        }
        if (state.dupes && !(out.skipped > 0)) {
          for (const g of state.dupes.groups) {
            g.files = g.files.filter((f) => f.path !== targetPath);
            if (g.files.length && !g.files.some((f) => f.keep_recommended)) {
              g.files[0].keep_recommended = true;
            }
          }
          state.dupes.groups = state.dupes.groups.filter((g) => g.files.length >= 2);
          state.dupes.wasted_bytes = state.dupes.groups.reduce((a, g) => a + g.size * (g.files.length - 1), 0);
          renderDupes();
        }
        await refreshAfterChange();
      } else {
        toast("fail", out.message);
      }
    } catch (err) { toast("fail", String(err)); }
  }
});

// ---------- table sorting ----------
function syncSortHeaders(tableName, sort) {
  document.querySelectorAll(`[data-sort-table="${tableName}"]`).forEach((btn) => {
    const active = btn.dataset.sortKey === sort.key;
    btn.dataset.dir = active ? sort.dir : "";
    const th = btn.closest("th");
    if (th) th.setAttribute("aria-sort", active ? (sort.dir === "asc" ? "ascending" : "descending") : "none");
  });
}
document.addEventListener("click", (e) => {
  const btn = e.target.closest("[data-sort-table]");
  if (!btn) return;
  const tbl = btn.dataset.sortTable;
  const key = btn.dataset.sortKey;
  const sort = tbl === "folder" ? state.folderSort : state.filesSort;
  if (sort.key === key) sort.dir = sort.dir === "desc" ? "asc" : "desc";
  else { sort.key = key; sort.dir = key === "name" || key === "path" ? "asc" : "desc"; }
  if (tbl === "folder") fetchFolderRows();
  if (tbl === "files") loadFiles();
});

// ---------- folders ----------
let folderReq = 0;
let folderFilterTimer = null;
async function loadFolder(id, keepFilter = false) {
  const req = ++folderReq;
  if (!keepFilter) $("#folder-filter").value = "";
  let mapListing;
  try {
    mapListing = await invoke("children", { id, limit: 400, query: "", sortKey: "allocated", sortDir: "desc" });
  } catch (e) {
    toast("fail", String(e));
    return;
  }
  if (req !== folderReq) return;
  state.folderMapItems = mapListing.items;
  const q = $("#folder-filter").value.trim();
  if (!q && state.folderSort.key === "allocated" && state.folderSort.dir === "desc") {
    state.folder = mapListing;
  } else {
    try {
      const filtered = await invoke("children", {
        id,
        limit: 400,
        query: q,
        sortKey: state.folderSort.key,
        sortDir: state.folderSort.dir,
      });
      if (req !== folderReq) return;
      state.folder = filtered;
    } catch (e) {
      toast("fail", String(e));
      return;
    }
  }
  const f = state.folder;
  $("#crumbs").innerHTML = f.crumbs
    .map(([cid, name], i) => (i === f.crumbs.length - 1
      ? `<span class="here" aria-current="page" title="${esc(name)}">${esc(name)}</span>`
      : `<button type="button" title="${esc(name)}" data-folder="${cid}">${esc(name)}</button><span class="sep">\\</span>`))
    .join("");
  renderFolderRows();
  drawFolderMap();
}
async function fetchFolderRows() {
  if (!state.folder) return;
  const req = ++folderReq;
  const q = $("#folder-filter").value.trim();
  try {
    const listing = await invoke("children", {
      id: state.folder.id,
      limit: 400,
      query: q,
      sortKey: state.folderSort.key,
      sortDir: state.folderSort.dir,
    });
    if (req !== folderReq) return;
    state.folder = listing;
    renderFolderRows();
  } catch (e) {
    toast("fail", String(e));
  }
}
function renderFolderRows() {
  const f = state.folder;
  if (!f) return;
  syncSortHeaders("folder", state.folderSort);
  const max = f.allocated || 1;
  const rows = f.items;
  $("#folder-table tbody").innerHTML = rows.length
    ? rows.map((it) => {
        const pct = (it.allocated / max) * 100;
        const kind = it.is_dir ? "folder" : "file";
        const flags = [it.denied ? badge("warn", "!", "no access") : "", it.link ? badge("steel", "i", "link skipped") : "", it.cloud ? badge("steel", "i", it.is_dir ? "cloud folder" : "online only") : ""].join(" ");
        const name = it.is_dir && it.children > 0
          ? `<button class="dirlink" type="button" data-folder="${it.id}" title="${esc(it.name)}">${icon("folder", "rfs-icon-sm rfs-icon-steel")}<span>${esc(it.name)}</span></button>`
          : `<span class="name" title="${esc(it.name)}">${icon(kind, "rfs-icon-sm rfs-icon-mute")}<span>${esc(it.name)}</span></span>`;
        const path = `${f.path.replace(/\\$/, "")}\\${it.name}`;
        const rm = removeBtnAttrs(path, it.name);
        return `<tr>
          <td><div class="name">${name} ${flags}<span class="share-info mute">${pct.toFixed(1)}%</span></div></td>
          <td><div class="share" title="${pct.toFixed(1)}%"><span style="inline-size:${pct.toFixed(2)}%"></span></div></td>
          <td class="num">${bytes(it.allocated)}</td>
          <td class="num">${it.is_dir ? num(it.files) : ""}</td>
          <td class="mute">${ago(it.modified)}</td>
          <td><div class="acts">
            <button class="rfs-btn rfs-btn-ghost rfs-btn-sm icon-btn" type="button" data-copy="${esc(path)}" title="Copy path" aria-label="Copy path of ${esc(it.name)}">${icon("copy", "rfs-icon-sm")}</button>
            <button class="rfs-btn rfs-btn-ghost rfs-btn-sm icon-btn" type="button" data-reveal="${esc(path)}" title="Show in Explorer" aria-label="Show ${esc(it.name)} in Explorer">${icon("folder", "rfs-icon-sm")}</button>
            <button class="rfs-btn rfs-btn-ghost rfs-btn-sm icon-btn" type="button" data-recycle="${esc(path)}" data-name="${esc(it.name)}" data-size="${bytes(it.allocated)}" title="${rm.title}" aria-label="${esc(rm.aria)}">${icon("trash", "rfs-icon-sm rfs-icon-fail")}</button>
          </div></td></tr>`;
      }).join("")
    : `<tr><td colspan="6" class="mute">[empty] no items match the filter</td></tr>`;
  $("#folder-more").textContent = f.more ? `${num(f.more)} more matching items not shown.` : "";
}
$("#folder-filter").addEventListener("input", () => {
  clearTimeout(folderFilterTimer);
  folderFilterTimer = setTimeout(fetchFolderRows, 120);
});
document.addEventListener("click", (e) => {
  const b = e.target.closest("[data-folder]");
  if (!b) return;
  loadFolder(Number(b.dataset.folder));
});

// ---------- treemap ----------
function squarify(items, x, y, w, h) {
  const total = items.reduce((a, it) => a + it.v, 0);
  const out = [];
  if (total <= 0 || w <= 0 || h <= 0) return out;
  const scale = (w * h) / total;
  const areas = items.map((it) => ({ it, a: it.v * scale }));
  let row = [];
  let rx = x, ry = y, rw = w, rh = h;
  const worst = (r, side) => {
    const s = r.reduce((a, q) => a + q.a, 0);
    let mx = 0, mn = Infinity;
    for (const q of r) { mx = Math.max(mx, q.a); mn = Math.min(mn, q.a); }
    return Math.max((side * side * mx) / (s * s), (s * s) / (side * side * mn));
  };
  const layout = (r) => {
    const s = r.reduce((a, q) => a + q.a, 0);
    if (rw >= rh) {
      const cw = s / rh;
      let cy = ry;
      for (const q of r) { const ch = q.a / cw; out.push({ ...q.it, x: rx, y: cy, w: cw, h: ch }); cy += ch; }
      rx += cw; rw -= cw;
    } else {
      const ch = s / rw;
      let cx = rx;
      for (const q of r) { const cw = q.a / ch; out.push({ ...q.it, x: cx, y: ry, w: cw, h: ch }); cx += cw; }
      ry += ch; rh -= ch;
    }
  };
  for (const q of areas) {
    const side = Math.min(rw, rh);
    if (row.length === 0 || worst([...row, q], side) <= worst(row, side)) row.push(q);
    else { layout(row); row = [q]; }
  }
  if (row.length) layout(row);
  return out;
}

function drawMap(canvas, items, onRects) {
  if (!canvas || !items || canvas.offsetParent === null) return;
  // The height attribute describes physical pixels once the bitmap is sized.
  // Read the layout size from CSS for every draw, including on a monitor change.
  const w = canvas.clientWidth, h = canvas.clientHeight;
  if (!w || !h) return;
  const dpr = window.devicePixelRatio || 1;
  canvas.width = Math.round(w * dpr);
  canvas.height = Math.round(h * dpr);
  const ctx = canvas.getContext("2d");
  ctx.setTransform(canvas.width / w, 0, 0, canvas.height / h, 0, 0);
  const styles = getComputedStyle(document.documentElement);
  const color = token => styles.getPropertyValue("--rfs-" + token).trim();
  const list = items.filter(it => it.allocated > 0).slice(0, 120).map(it => ({ ...it, v:it.allocated }));
  const rects = squarify(list, 0, 0, w, h);
  const total = list.reduce((sum, item) => sum + item.v, 0);
  const light = document.documentElement.dataset.theme === "light";
  const contrast = matchMedia("(forced-colors: active)").matches;
  const range = light
    ? ["#E3AC83", "#92C5E9", "#B6D9EE", "#D9E8F1", "#CCDFEE", "#BDD1E0"]
    : ["#F06E2B", "#1F547A", "#194669", "#143857", "#102D48", "#102239"];
  const fit = (word, width) => {
    if (ctx.measureText(word).width <= width) return word;
    const chars = Array.from(word);
    let a = 0, b = chars.length;
    while (a + 1 < b) {
      const mid = Math.floor((a + b) / 2);
      if (ctx.measureText(chars.slice(0, mid).join("") + "…").width <= width) a = mid;
      else b = mid;
    }
    return chars.slice(0, a).join("") + "…";
  };
  ctx.fillStyle = contrast ? "CanvasText" : color("bg");
  ctx.fillRect(0, 0, w, h);
  if (!rects.length) {
    ctx.fillStyle = contrast ? "Canvas" : color("mute");
    ctx.textAlign = "center";
    ctx.font = "600 15px 'Albert Sans', sans-serif";
    ctx.fillText("No items with a size on disk", w / 2, h / 2);
  }
  rects.forEach((r, index) => {
    const width = Math.round(r.x + r.w) - Math.round(r.x) - 3;
    const height = Math.round(r.y + r.h) - Math.round(r.y) - 3;
    if (width < 1 || height < 1) return;
    const x = Math.round(r.x) + 1.5, y = Math.round(r.y) + 1.5;
    ctx.fillStyle = contrast ? "Canvas" : range[index < 3 ? index : 3 + (index % 3)];
    ctx.beginPath();
    ctx.roundRect(x, y, width, height, Math.min(6, width / 4, height / 4));
    ctx.fill();
    if (width < 48 || height < 26) return;
    const roomy = width >= 148 && height >= 84;
    const pad = roomy ? 15 : 7;
    const room = width - 2 * pad;
    ctx.fillStyle = contrast ? "CanvasText" : index === 0 || light ? "#050507" : "#F5F7F9";
    ctx.font = `680 ${roomy ? 17 : 13}px 'Albert Sans', sans-serif`;
    ctx.fillText(fit(r.name, room), x + pad, y + pad + (roomy ? 15 : 12));
    if (height >= 47) {
      ctx.font = `500 ${roomy ? 13 : 11}px 'Azeret Mono', monospace`;
      const size = bytes(r.allocated);
      if (ctx.measureText(size).width <= room) ctx.fillText(size, x + pad, y + pad + (roomy ? 38 : 30));
    }
    if (roomy && height > 107) {
      ctx.font = "620 13px 'Albert Sans', sans-serif";
      ctx.fillText(`${(100 * r.v / total).toFixed(1)}% of map`, x + pad, y + height - pad);
    }
  });
  onRects(rects);
}

let menuSource = null;
function hideMapMenu() {
  const menu = $("#map-menu");
  if (menu.hidden) return;
  const restore = menu.contains(document.activeElement);
  menu.hidden = true;
  if (restore) menuSource?.focus({ preventScroll: true });
  menuSource = null;
}
document.addEventListener("click", (e) => {
  if (!e.target.closest("#map-menu")) hideMapMenu();
});
document.addEventListener("contextmenu", (e) => {
  if (!e.target.closest(".treemap, #map-menu")) hideMapMenu();
});
function hideMapOverlays() {
  hideMapMenu();
  $("#map-tip").hidden = true;
}
$("#page-scroll").addEventListener("scroll", hideMapOverlays, { passive: true });
window.addEventListener("blur", hideMapOverlays);
window.addEventListener("resize", hideMapOverlays);

function wireMap(canvas, getRects, getBasePath) {
  const tip = $("#map-tip");
  const hit = (e) => {
    const b = canvas.getBoundingClientRect();
    const x = e.clientX - b.left, y = e.clientY - b.top;
    return (getRects() || []).find((r) => x >= r.x && x < r.x + r.w && y >= r.y && y < r.y + r.h);
  };
  canvas.addEventListener("mousemove", (e) => {
    if (!$("#map-menu").hidden) return;
    const r = hit(e);
    canvas.style.cursor = r && r.is_dir && r.children > 0 ? "pointer" : "default";
    if (!r) { tip.hidden = true; return; }
    tip.textContent = `${r.name}  ${bytes(r.allocated)}${r.is_dir ? `  ${num(r.files)} files` : ""}`;
    tip.hidden = false;
    tip.style.left = `${Math.min(e.clientX + 14, window.innerWidth - tip.offsetWidth - 8)}px`;
    tip.style.top = `${Math.min(e.clientY + 16, window.innerHeight - tip.offsetHeight - 8)}px`;
  });
  canvas.addEventListener("mouseleave", () => {
    tip.hidden = true;
    canvas.style.cursor = "default";
  });
  canvas.addEventListener("click", (e) => {
    hideMapMenu();
    const r = hit(e);
    if (r && r.is_dir && r.children > 0) {
      tip.hidden = true;
      showTab("folders");
      loadFolder(r.id);
    }
  });
  canvas.addEventListener("contextmenu", (e) => {
    const r = hit(e);
    const base = getBasePath();
    if (!r || !base) return;
    e.preventDefault();
    tip.hidden = true;
    const fullPath = `${base.replace(/\\$/, "")}\\${r.name}`;
    const menu = $("#map-menu");
    menuSource = canvas;
    const items = [];
    items.push(`<div class="map-menu-head mono" title="${esc(fullPath)}">${esc(r.name)} · ${bytes(r.allocated)}</div>`);
    if (r.is_dir && r.children > 0) {
      items.push(`<button type="button" role="menuitem" data-map-open="${r.id}"><span>Open folder</span></button>`);
    }
    items.push(`<button type="button" role="menuitem" data-copy="${esc(fullPath)}"><span>Copy path</span></button>`);
    items.push(`<button type="button" role="menuitem" data-reveal="${esc(fullPath)}"><span>Show in Explorer</span></button>`);
    items.push(`<button type="button" role="menuitem" class="is-fault" data-recycle="${esc(fullPath)}" data-name="${esc(r.name)}" data-size="${bytes(r.allocated)}"><span>${isPermanentPath(fullPath) ? "Delete permanently…" : "Move to Recycle Bin…"}</span></button>`);
    menu.innerHTML = items.join("");
    menu.hidden = false;
    const x = Math.min(e.clientX, window.innerWidth - menu.offsetWidth - 10);
    const y = Math.min(e.clientY, window.innerHeight - menu.offsetHeight - 10);
    menu.style.left = `${Math.max(8, x)}px`;
    menu.style.top = `${Math.max(8, y)}px`;
    const firstBtn = menu.querySelector('button[role="menuitem"]');
    if (firstBtn) firstBtn.focus();
  });
}
$("#map-menu").addEventListener("keydown", (e) => {
  const items = [...$("#map-menu").querySelectorAll('button[role="menuitem"]')];
  if (!items.length) return;
  const idx = items.indexOf(document.activeElement);
  if (e.key === "ArrowDown") {
    e.preventDefault();
    items[(idx + 1) % items.length].focus();
  } else if (e.key === "ArrowUp") {
    e.preventDefault();
    items[(idx - 1 + items.length) % items.length].focus();
  } else if (e.key === "Home") {
    e.preventDefault();
    items[0].focus();
  } else if (e.key === "End") {
    e.preventDefault();
    items[items.length - 1].focus();
  } else if (e.key === "Escape") {
    e.preventDefault();
    hideMapMenu();
  }
});
$("#map-menu").addEventListener("click", (e) => {
  const openBtn = e.target.closest("[data-map-open]");
  if (openBtn) {
    hideMapMenu();
    showTab("folders");
    loadFolder(Number(openBtn.dataset.mapOpen));
    return;
  }
  hideMapMenu();
});

function drawOverviewMap() { drawMap($("#overview-map"), state.overviewItems, (r) => { state.overviewRects = r; }); }
function drawFolderMap() { drawMap($("#folder-map"), state.folderMapItems || state.folder?.items, (r) => { state.folderRects = r; }); }
wireMap($("#overview-map"), () => state.overviewRects, () => state.summary?.root || "");
wireMap($("#folder-map"), () => state.folderRects, () => state.folder?.path || "");
const repaintMaps = () => { drawOverviewMap(); drawFolderMap(); };
const mapObserver = new ResizeObserver(repaintMaps);
mapObserver.observe($("#overview-map"));
mapObserver.observe($("#folder-map"));
window.addEventListener("resize", repaintMaps);
matchMedia("(forced-colors: active)").addEventListener("change", repaintMaps);
document.fonts.ready.then(repaintMaps);

// ---------- large files ----------
let filesReq = 0;
let fileFilterTimer = null;
async function loadFiles() {
  if (!state.summary) {
    renderFiles();
    return;
  }
  const req = ++filesReq;
  const q = $("#file-filter").value.trim();
  try {
    const rows = await invoke("top_files", {
      limit: 500,
      query: q,
      sortKey: state.filesSort.key,
      sortDir: state.filesSort.dir,
    });
    if (req !== filesReq) return;
    state.files = rows;
    state.filesLoaded = true;
  } catch (e) {
    if (req !== filesReq) return;
    state.filesLoaded = false;
    state.files = [];
    $("#file-table tbody").innerHTML = '<tr><td colspan="5">Couldn’t load files. Retry the filter or reopen Large files.</td></tr>';
    toast("fail", String(e));
    return;
  }
  renderFiles();
}
function renderFiles() {
  syncSortHeaders("files", state.filesSort);
  const rows = state.files;
  $("#file-table tbody").innerHTML = rows.length
    ? rows.map((f) => {
        let folder = f.path.slice(0, f.path.lastIndexOf("\\"));
        if (folder.endsWith(":")) folder += "\\";
        const rm = removeBtnAttrs(f.path, f.name);
        return `<tr>
          <td><span class="name">${icon("file", "rfs-icon-sm rfs-icon-mute")}<span title="${esc(f.name)}">${esc(f.name)}</span></span></td>
          <td><div class="folder" title="${esc(folder)}">${esc(folder)}</div></td>
          <td class="num">${bytes(f.allocated)}</td>
          <td class="mute">${ago(f.modified)}</td>
          <td><div class="acts">
            <button class="rfs-btn rfs-btn-ghost rfs-btn-sm icon-btn" type="button" data-jump="${esc(f.path)}" title="View in Folders" aria-label="View ${esc(f.name)} in Folders">${icon("search", "rfs-icon-sm")}</button>
            <button class="rfs-btn rfs-btn-ghost rfs-btn-sm icon-btn" type="button" data-copy="${esc(f.path)}" title="Copy path" aria-label="Copy path of ${esc(f.name)}">${icon("copy", "rfs-icon-sm")}</button>
            <button class="rfs-btn rfs-btn-ghost rfs-btn-sm icon-btn" type="button" data-reveal="${esc(f.path)}" title="Show in Explorer" aria-label="Show ${esc(f.name)} in Explorer">${icon("folder", "rfs-icon-sm")}</button>
            <button class="rfs-btn rfs-btn-ghost rfs-btn-sm icon-btn" type="button" data-recycle="${esc(f.path)}" data-name="${esc(f.name)}" data-size="${bytes(f.allocated)}" title="${rm.title}" aria-label="${esc(rm.aria)}">${icon("trash", "rfs-icon-sm rfs-icon-fail")}</button>
          </div></td></tr>`;
      }).join("")
    : `<tr><td colspan="5" class="mute">${state.summary ? "[empty] no files match the filter" : "[empty] scan a drive first"}</td></tr>`;
}
$("#file-filter").addEventListener("input", () => {
  clearTimeout(fileFilterTimer);
  fileFilterTimer = setTimeout(loadFiles, 150);
});

// ---------- duplicates ----------
let dupeReq = 0;
$("#dupe-run-btn").addEventListener("click", async () => {
  if (!state.summary) { toast("warn", "Scan a drive or folder first."); return; }
  const gen = state.scanGen;
  const req = ++dupeReq;
  state.dupesRunning = true;
  const find = $("#dupe-run-btn");
  const stop = $("#dupe-stop-btn");
  const focused = document.activeElement === find;
  find.disabled = find.hidden = true;
  stop.hidden = false;
  if (focused) stop.focus({ preventScroll: true });
  $("#dupe-progress").hidden = false;
  try {
    const report = await invoke("find_duplicates", { minMb: Number($("#dupe-min").value) });
    if (gen !== state.scanGen || req !== dupeReq) return;
    state.dupes = report;
    if (state.dupes.cancelled) {
      toast("warn", `Duplicate check stopped after ${num(state.dupes.candidates)} candidates.`);
    } else if (activeTab !== "dupes") {
      toast("ok", `Checked ${num(state.dupes.candidates)} possible duplicates in ${(state.dupes.elapsed_ms / 1000).toFixed(1)} s.`);
    }
  } catch (e) {
    if (gen === state.scanGen && req === dupeReq) toast("fail", String(e));
  } finally {
    if (req === dupeReq) {
      state.dupesRunning = false;
      find.disabled = find.hidden = false;
      if (document.activeElement === stop) find.focus({ preventScroll: true });
      stop.hidden = true;
      $("#dupe-progress").hidden = true;
      if (gen === state.scanGen) renderDupes();
    }
  }
});
$("#dupe-stop-btn").addEventListener("click", () => invoke("cancel_duplicates"));

function renderDupes() {
  const body = $("#dupe-body");
  const d = state.dupes;
  tabCount("dupes", d?.groups.length || null);
  if (!state.summary) {
    body.innerHTML = `<div class="rfs-state-box is-empty">${badge("steel", "empty", "no scan yet")}<p>Scan a drive or folder first, then press <strong>Find duplicates</strong>.</p></div>`;
    return;
  }
  if (!d) {
    body.innerHTML = `<div class="rfs-state-box is-empty">${badge("steel", "ready", "on demand")}<p>Press <strong>Find duplicates</strong> to hash candidate files from the current scan.</p></div>`;
    return;
  }
  if (d.groups.length === 0) {
    body.innerHTML = d.cancelled
      ? `<div class="rfs-state-box is-empty">${badge("warn", "!", "stopped")}<p>Duplicate check was stopped before completing.</p></div>`
      : `<div class="rfs-state-box is-empty">${badge("ok", "ok", "no duplicates")}<p>Checked ${num(d.candidates)} size-matched candidates in ${(d.elapsed_ms / 1000).toFixed(1)} s.</p></div>`;
    return;
  }
  body.innerHTML = `<div class="row between dupe-result" role="status">
    ${badge("warn", "!", `${d.groups.length} duplicate ${d.groups.length === 1 ? "group" : "groups"} · ${bytes(d.wasted_bytes)} reclaimable`)}
    <span class="mute mono">${num(d.candidates)} candidates checked in ${(d.elapsed_ms / 1000).toFixed(1)} s</span>
  </div>
  <div class="sugg-list">${d.groups.slice(0, 100).map((g) => `<div class="dupe-card">
    <div class="row between">
      <div class="row">
        <strong>${bytes(g.size)} each</strong>
        <span class="rfs-badge b-warn"><span class="k">[wasted]</span> ${bytes(g.wasted)}</span>
      </div>
      <span class="copies mute mono">${num(g.files.length)} copies</span>
    </div>
    <div class="hash mono"><b>SHA-256</b> <span>${esc(g.hash)}</span></div>
    <div class="dupe-files">${g.files.map((f) => {
      const name = f.path.split("\\").pop();
      const rm = removeBtnAttrs(f.path, name);
      return `<div class="dupe-file">
        <div>
          <div class="file-label"><strong>${esc(name)}</strong>${f.keep_recommended ? `<span class="rfs-badge b-ok dupe-keep-tag" title="${esc(f.keep_reason || "Recommended copy to keep")}"><span class="k">[keep]</span></span>` : ""}</div>
          <span class="path mono" title="${esc(f.path)}">${esc(f.path)}</span>
        </div>
        <span class="mute">${ago(f.modified)}</span>
        <div class="acts">
          <button class="rfs-btn rfs-btn-ghost rfs-btn-sm icon-btn" type="button" data-jump="${esc(f.path)}" title="View in Folders" aria-label="View ${esc(name)} in Folders">${icon("search", "rfs-icon-sm")}</button>
          <button class="rfs-btn rfs-btn-ghost rfs-btn-sm icon-btn" type="button" data-reveal="${esc(f.path)}" title="Show in Explorer" aria-label="Show ${esc(name)} in Explorer">${icon("folder", "rfs-icon-sm")}</button>
          <button class="rfs-btn rfs-btn-ghost rfs-btn-sm icon-btn" type="button" data-recycle="${esc(f.path)}" data-name="${esc(name)}" data-size="${bytes(g.size)}" title="${rm.title}" aria-label="${esc(rm.aria)}">${icon("trash", "rfs-icon-sm rfs-icon-fail")}</button>
        </div>
      </div>`;
    }).join("")}</div>
  </div>`).join("")}</div>`;
}

// ---------- apps ----------
let appsReq = 0;
async function fetchApps(cmd) {
  const req = ++appsReq;
  state.appsLoaded = true;
  $("#reload-apps-btn").disabled = true;
  $("#app-table tbody").innerHTML = '<tr><td colspan="5">Loading installed apps…</td></tr>';
  try {
    const apps = await invoke(cmd);
    if (req !== appsReq) return;
    state.apps = apps;
    tabCount("apps", apps.length);
    $("#apps-note").textContent = state.summary
      ? "Sizes marked [est] come from the installer. Disk Sift measured the rest."
      : "Sizes are installer estimates until a scan measures them.";
    renderApps();
    if (cmd === "reload_apps") toast("ok", "Reloaded " + apps.length + " installed apps.");
    const map = await invoke("app_icons").catch(() => null);
    if (!map || req !== appsReq) return;
    state.appIcons = map;
    // Don’t rebuild the table while someone is using a row action.
    const byId = new Map(apps.map(a => [a.id, a]));
    for (const holder of document.querySelectorAll("[data-app-icon]")) {
      const app = byId.get(holder.dataset.appIcon);
      if (app) holder.innerHTML = appGlyph(app);
    }
  } catch (e) {
    if (req !== appsReq) return;
    state.apps = [];
    state.appsLoaded = false;
    tabCount("apps", null);
    $("#apps-note").textContent = "";
    $("#app-table tbody").innerHTML = '<tr><td colspan="5">Couldn’t load installed apps. Try Reload.</td></tr>';
    toast("fail", String(e));
  } finally {
    if (req === appsReq) $("#reload-apps-btn").disabled = false;
  }
}
const loadApps = () => fetchApps("list_apps");
const reloadApps = () => fetchApps("reload_apps");
$("#reload-apps-btn").addEventListener("click", reloadApps);

let leftoverItems = [];
let leftoverAppName = "";
let leftoverSession = 0;
const leftoverSelected = new Set();
const pendingLeftovers = [];

function anyModalOpen() {
  return Boolean(document.querySelector("dialog[open]"));
}

function drainPendingLeftovers() {
  if (anyModalOpen() || pendingLeftovers.length === 0) return;
  const next = pendingLeftovers.shift();
  openLeftoversPrompt(next);
}

for (const dlgId of ["#choose-scan", "#unc-dlg", "#leftovers-dlg", "#confirm", "#search-dlg", "#settings-dlg", "#elevate-dlg", "#plan-dlg"]) {
  $(dlgId).addEventListener("close", () => {
    setTimeout(drainPendingLeftovers, 50);
  });
}

const canRemoveLeftover = (it) => Boolean(it.can_recycle || it.can_delete_permanent);

function syncLeftoverButtons() {
  const chosen = leftoverItems.filter((it) => canRemoveLeftover(it) && leftoverSelected.has(it.path));
  const removable = leftoverItems.filter(canRemoveLeftover);
  const btn = $("#left-recycle-btn");
  btn.hidden = removable.length === 0;
  btn.disabled = chosen.length === 0;
  const total = chosen.reduce((a, it) => a + it.bytes, 0);
  $("#left-summary").hidden = !removable.length;
  $("#left-summary").textContent = `${num(chosen.length)} selected · ${bytes(total)}`;
  const allBtn = $("#left-select-all");
  allBtn.hidden = removable.length === 0;
  const allOn = removable.length > 0 && removable.every((it) => leftoverSelected.has(it.path));
  allBtn.textContent = allOn ? "Deselect all" : "Select all";
}

function renderLeftoverRows() {
  $("#left-list").innerHTML = leftoverItems.map((it) => {
    const removable = canRemoveLeftover(it);
    const check = removable
      ? `<input type="checkbox" class="rfs-check" data-left-sel="${esc(it.path)}" ${leftoverSelected.has(it.path) ? "checked" : ""} aria-label="Select ${esc(it.path)}" aria-description="${it.can_delete_permanent ? actionLabels.delete_permanent : actionLabels.recycle}">`
      : `<span class="rfs-badge b-steel"><span class="k">[i]</span></span>`;
    const suffix = it.can_delete_permanent
      ? " · permanent deletion without a Recycle Bin"
      : removable
        ? ""
        : " · protected path";
    return `<div class="left-row">
      <div class="check-slot">${check}</div>
      <div><div class="path mono">${esc(it.path)}</div><span class="mute">${esc(it.location)}${suffix}</span></div>
      <span class="mono">${bytes(it.bytes)}</span>
      <div class="acts">
        <button class="rfs-btn rfs-btn-ghost rfs-btn-sm icon-btn" type="button" data-reveal="${esc(it.path)}" title="Show in Explorer" aria-label="Show ${esc(it.path)} in Explorer">${icon("folder", "rfs-icon-sm")}</button>
      </div>
    </div>`;
  }).join("");
  syncLeftoverButtons();
}

function openLeftoversPrompt({ name, items, postUninstall }) {
  const dlg = $("#leftovers-dlg");
  leftoverSession++;
  leftoverAppName = name;
  leftoverItems = [...(items || [])];
  leftoverSelected.clear();
  dlg.classList.toggle("is-destructive", Boolean(postUninstall && leftoverItems.some(canRemoveLeftover)));
  const badgeEl = $("#left-badge");
  if (postUninstall) {
    badgeEl.className = "rfs-badge b-warn";
    badgeEl.innerHTML = '<span class="k">[!]</span> leftover files';
    $("#left-h").textContent = `Remove associated folders for ${name}?`;
    $("#left-close-btn").textContent = "Keep files";
  } else {
    badgeEl.className = "rfs-badge b-steel";
    badgeEl.innerHTML = '<span class="k">[i]</span> app data';
    $("#left-h").textContent = `Associated folders for ${name}`;
    $("#left-close-btn").textContent = "Close";
  }
  if (!leftoverItems.length) {
    $("#left-p").textContent = `No matching AppData, ProgramData, or profile folders found for ${name}.`;
    $("#left-list").innerHTML = "";
    syncLeftoverButtons();
  } else {
    const total = leftoverItems.reduce((a, x) => a + x.bytes, 0);
    const hasPerm = leftoverItems.some((it) => it.can_delete_permanent);
    const count = `${leftoverItems.length} associated folder${leftoverItems.length > 1 ? "s" : ""} (${bytes(total)})`;
    const caution = hasPerm
      ? "Some folders have no Recycle Bin. Check the action for each folder before confirming."
      : "Review the folders before sending them to the Recycle Bin.";
    $("#left-p").textContent = postUninstall
      ? `${name} was uninstalled and left ${count}. ${caution}`
      : `${count}. Keep these folders if you still use ${name}. ${caution}`;
    renderLeftoverRows();
  }
  if (!dlg.open) openDialog(dlg);
  $("#left-close-btn").focus();
}

$("#left-select-all").addEventListener("click", () => {
  const rec = leftoverItems.filter(canRemoveLeftover);
  const allOn = rec.length > 0 && rec.every((it) => leftoverSelected.has(it.path));
  for (const it of rec) allOn ? leftoverSelected.delete(it.path) : leftoverSelected.add(it.path);
  renderLeftoverRows();
});

document.addEventListener("change", (e) => {
  const c = e.target.closest("[data-left-sel]");
  if (!c) return;
  c.checked ? leftoverSelected.add(c.dataset.leftSel) : leftoverSelected.delete(c.dataset.leftSel);
  syncLeftoverButtons();
});

$("#left-recycle-btn").addEventListener("click", async () => {
  const session = leftoverSession;
  const appName = leftoverAppName;
  const chosen = leftoverItems.filter((it) => canRemoveLeftover(it) && leftoverSelected.has(it.path));
  if (!chosen.length) return;
  const total = chosen.reduce((a, it) => a + it.bytes, 0);
  const permCount = chosen.filter((it) => it.can_delete_permanent).length;
  const ok = await confirmAction(permCount > 0 ? {
    title: `Remove ${chosen.length} folder${chosen.length > 1 ? "s" : ""} for ${appName}?`,
    copy: `${permCount} folder${permCount > 1 ? "s" : ""} will be permanently deleted without using the Recycle Bin.${permCount < chosen.length ? " Local fixed-drive folders will move to the Recycle Bin." : ""}`,
    items: chosen.map(it => [(it.can_delete_permanent ? actionLabels.delete_permanent : actionLabels.recycle) + " · " + it.path, bytes(it.bytes)]),
    confirmLabel: permCount === chosen.length ? "Delete permanently" : "Apply permanent changes",
    kind: "permanent deletion",
  } : {
    title: `Move ${chosen.length} folder${chosen.length > 1 ? "s" : ""} for ${appName} to the Recycle Bin?`,
    copy: "These folders will move to the Recycle Bin. You can restore them from there until the bin is emptied.",
    items: chosen.map(it => [(it.can_delete_permanent ? actionLabels.delete_permanent : actionLabels.recycle) + " · " + it.path, bytes(it.bytes)]),
    confirmLabel: `Move ${bytes(total)} to Recycle Bin`,
  });
  if (!ok || session !== leftoverSession) return;
  $("#left-recycle-btn").disabled = true;
  let removed = 0, recycled = 0, skipped = 0, failed = 0;
  for (const it of chosen) {
    try {
      const kind = it.can_delete_permanent ? "delete_permanent" : "recycle";
      const out = await invoke("act", { action: { kind, path: it.path }, id: null });
      if (out.ok) {
        if (it.can_delete_permanent) removed += out.freed;
        else recycled += out.freed;
        skipped += out.skipped || 0;
        if (session === leftoverSession && !(out.skipped > 0)) {
          leftoverSelected.delete(it.path);
          leftoverItems = leftoverItems.filter((x) => x.path !== it.path);
        }
      } else {
        failed++;
        toast("fail", out.message);
      }
    } catch (e) {
      failed++;
      toast("fail", String(e));
    }
  }
  toast(failed || skipped ? "warn" : "ok", cleanupTotals(removed, recycled, skipped, failed));
  if (session === leftoverSession) {
    if (!leftoverItems.length) $("#leftovers-dlg").close();
    else renderLeftoverRows();
  }
  await refreshAfterChange();
});

async function showLeftovers(appId, name) {
  const dlg = $("#leftovers-dlg");
  const session = ++leftoverSession;
  leftoverAppName = name;
  leftoverItems = [];
  leftoverSelected.clear();
  dlg.classList.remove("is-destructive");
  $("#left-h").textContent = `Associated folders for ${name}`;
  $("#left-p").textContent = "Checking AppData, ProgramData, and profile folders...";
  $("#left-list").innerHTML = `<div class="rfs-skeleton" style="block-size:2rem"></div>`;
  $("#left-summary").hidden = true;
  $("#left-select-all").hidden = true;
  $("#left-recycle-btn").hidden = true;
  if (!dlg.open) openDialog(dlg);
  try {
    const items = await invoke("app_leftovers", { appId });
    if (session !== leftoverSession || !dlg.open) return;
    openLeftoversPrompt({ name, items, postUninstall: false });
  } catch (e) {
    if (session !== leftoverSession) return;
    $("#left-p").textContent = String(e);
    $("#left-list").innerHTML = "";
  }
}

listen("uninstall-finished", async ({ payload: ev }) => {
  await fetchApps("list_apps");
  await refreshAfterChange();
  if (!ev.still_installed) {
    if (ev.leftovers && ev.leftovers.length > 0) {
      const prompt = { name: ev.app_name, items: ev.leftovers, postUninstall: true };
      if (anyModalOpen()) {
        pendingLeftovers.push(prompt);
      } else {
        openLeftoversPrompt(prompt);
      }
    } else {
      toast("ok", `Uninstalled ${ev.app_name}. No leftover folders found.`);
    }
  } else {
    toast("info", `Uninstaller for ${ev.app_name} closed. If it continues in another window, press Reload on Apps when done.`);
  }
});

function appGlyph(a) {
  const src = state.appIcons[a.id];
  if (typeof src === "string" && src.startsWith("data:image/png;base64,")) {
    return `<span class="app-ico-slot"><img class="app-ico" src="${esc(src)}" alt="" width="20" height="20"></span>`;
  }
  return `<span class="app-ico-slot">${icon("package", "rfs-icon-sm rfs-icon-steel")}</span>`;
}
function lastUsedCell(a) {
  if (!a.last_used) return '<span class="mute">no record</span>';
  if (a.last_used_source === "running") return '<span class="is-running">running now</span>';
  return `${esc(ago(a.last_used))} <span class="mute source">${esc(a.last_used_source || "")}</span>`;
}
function renderApps() {
  const q = $("#app-filter").value.trim().toLowerCase();
  const kind = $("#app-kind").value;
  const sort = $("#app-sort").value;
  let rows = state.apps.filter((a) => {
    if (kind === "desktop" && (a.store || a.is_game)) return false;
    if (kind === "store" && !a.store) return false;
    if (kind === "games" && !a.is_game) return false;
    return !q || `${a.name} ${a.publisher} ${a.source || ""}`.toLowerCase().includes(q);
  });
  if (sort === "size") rows.sort((a, b) => b.size - a.size);
  if (sort === "unused") {
    rows.sort((a, b) => (a.last_used ?? 0) - (b.last_used ?? 0) || b.size - a.size);
  }
  if (sort === "name") rows.sort((a, b) => a.name.localeCompare(b.name));
  $("#app-table tbody").innerHTML = rows.length
    ? rows.map((a) => {
        const sourceLabel = a.source === "Microsoft Store" ? "store" : a.source?.toLowerCase();
        const srcTag = a.source && a.source !== "Desktop"
          ? `<span class="rfs-badge ${a.is_game ? "b-beacon" : "b-steel"}" title="${esc(a.source)}"><span class="k">[${esc(sourceLabel)}]</span></span>`
          : "";
        return `<tr>
        <td><div class="app-name"><span data-app-icon="${esc(a.id)}">${appGlyph(a)}</span><div><span class="app-title" title="${esc(a.name)}">${esc(a.name)}</span>${srcTag}<small title="${esc(a.publisher || "")}">${esc(a.publisher || "")}</small></div></div></td>
        <td class="num">${a.size ? bytes(a.size) : "—"} ${a.size && !a.size_measured ? '<span class="mute">[est]</span>' : ""}</td>
        <td class="mute mono">${esc(a.installed || "—")}</td>
        <td>${lastUsedCell(a)}</td>
        <td><div class="acts">
          <button class="rfs-btn rfs-btn-ghost rfs-btn-sm icon-btn" type="button" data-leftovers="${esc(a.id)}" data-name="${esc(a.name)}" title="Check AppData folders" aria-label="Check app data folders for ${esc(a.name)}">${icon("archive", "rfs-icon-sm")}</button>
          ${a.install_location ? `<button class="rfs-btn rfs-btn-ghost rfs-btn-sm icon-btn" type="button" data-reveal="${esc(a.install_location)}" title="Show install folder" aria-label="Show ${esc(a.name)} install folder">${icon("folder", "rfs-icon-sm")}</button>` : ""}
          ${a.uninstall || a.quiet_uninstall ? `<button class="rfs-btn rfs-btn-fault-outline rfs-btn-sm" type="button" data-uninstall="${esc(a.id)}" data-name="${esc(a.name)}">Uninstall</button>` : ""}
        </div></td></tr>`;
      }).join("")
    : `<tr><td colspan="5" class="mute">${state.apps.length ? "No apps match these filters." : "No installed apps found."}</td></tr>`;
}
$("#app-filter").addEventListener("input", renderApps);
$("#app-kind").addEventListener("change", renderApps);
$("#app-sort").addEventListener("change", renderApps);

// ---------- file-type breakdown ----------
const CAT_COLORS = {
  videos: "var(--rfs-viz-1)",
  vm_images: "var(--rfs-viz-5)",
  models_data: "var(--rfs-viz-3)",
  games_assets: "var(--rfs-viz-2)",
  archives: "var(--rfs-viz-4)",
  media_audio: "var(--series-lilac)",
  code_docs: "var(--series-deep)",
  other: "var(--rfs-viz-6)",
};

async function loadBreakdown() {
  const gen = state.scanGen;
  const sec = $("#breakdown-section");
  if (!state.summary) { sec.hidden = true; return; }
  try {
    const rep = await invoke("category_breakdown");
    if (gen !== state.scanGen) return;
    if (!rep || !rep.categories || !rep.categories.length) { sec.hidden = true; return; }
    sec.hidden = false;
    $("#breakdown-bar").innerHTML = rep.categories
      .map(c => `<span style="flex:${Math.max(0,c.share_pct)};background:${CAT_COLORS[c.id] || CAT_COLORS.other}"></span>`)
      .join("");
    $("#breakdown-legend").innerHTML = rep.categories
      .map((c) => `<button type="button" class="cat-pill" data-open-cat="${esc(c.id)}">
        <span class="cat-dot" style="background:${CAT_COLORS[c.id] || CAT_COLORS.other}"></span>
        <span>${esc(c.label)}</span>
        <span class="mono mute">${bytes(c.bytes)} (${c.share_pct.toFixed(0)}%)</span>
      </button>`)
      .join("");
    const staleBtn = $("#stale-pill-btn");
    if (rep.stale_large_files > 0) {
      staleBtn.hidden = false;
      staleBtn.textContent = `Last changed 180+ days ago · ${num(rep.stale_large_files)} files of at least 100 MB · ${bytes(rep.stale_large_bytes)}`;
    } else {
      staleBtn.hidden = true;
    }
  } catch {
    if (gen === state.scanGen) sec.hidden = true;
  }
}

document.addEventListener("click", (e) => {
  const cat = e.target.closest("[data-open-cat]");
  if (cat) {
    openSearchDialog({ category: cat.dataset.openCat, kind: "files" });
  }
});
$("#stale-pill-btn").addEventListener("click", () => {
  openSearchDialog({ minMb: "100", minAge: "180", kind: "files" });
});

// ---------- changes / snapshot diff ----------
function signedBytes(delta) {
  const sign = delta >= 0 ? "+" : "-";
  return `${sign}${bytes(Math.abs(delta))}`;
}

let diffReq = 0;
async function loadSnapshots() {
  const req = ++diffReq;
  const gen = state.scanGen;
  const body = $("#diff-body");
  const sel = $("#diff-snap");
  const previous = sel.value;
  sel.removeAttribute("title");
  sel.replaceChildren();
  sel.disabled = $("#diff-run-btn").disabled = true;
  body.textContent = "Checking saved scans…";
  if (!state.summary) {
    sel.replaceChildren();
    body.innerHTML = `<div class="rfs-state-box is-empty">${badge("steel", "empty", "no scan yet")}<p>Scan a drive or folder first to track growth over time.</p></div>`;
    return;
  }
  try {
    const snaps = await invoke("list_snapshots", { root: state.summary.root });
    if (gen !== state.scanGen || req !== diffReq) return;
    const currentTs = state.summary.saved_at || 0;
    const earlier = snaps.filter((s) => !currentTs || s.saved_at < currentTs);
    sel.replaceChildren(
      ...earlier.map((s) => {
        const o = document.createElement("option");
        o.value = s.id;
        const date = new Date(s.saved_at * 1000);
        const dt = date.toLocaleString(undefined, { dateStyle: "medium", timeStyle: "medium" });
        o.textContent = `${dt} · ${bytes(s.allocated)}`;
        o.title = `${date.toLocaleString()} (${shortAgo(s.saved_at)} · ${bytes(s.allocated)})`;
        return o;
      }),
    );
    if (earlier.some(s => s.id === previous)) sel.value = previous;
    sel.title = sel.selectedOptions[0]?.textContent || "";
    sel.disabled = $("#diff-run-btn").disabled = earlier.length === 0;
    if (earlier.length === 0) {
      const countLabel = snaps.length === 0 ? "0 snapshots saved" : "1 snapshot saved";
      body.innerHTML = `<div class="rfs-state-box is-empty">${badge("steel", "ready", countLabel)}<p>Run another full scan of <span class="mono">${esc(state.summary.root)}</span> later to see exactly which folders grew or shrank.</p></div>`;
      return;
    }
    await runDiff();
  } catch (e) {
    if (gen !== state.scanGen || req !== diffReq) return;
    body.innerHTML = `<div class="rfs-state-box is-empty">${badge("fail", "x", "error")}<p>${esc(String(e))}</p></div>`;
  }
}

async function runDiff() {
  const fromId = $("#diff-snap").value;
  if (!fromId || !state.summary) return;
  const gen = state.scanGen;
  const req = ++diffReq;
  const minMb = Number($("#diff-min").value);
  const body = $("#diff-body");
  body.innerHTML = `<div class="rfs-skeleton" style="block-size:4rem" aria-label="Comparing snapshots"></div>`;
  try {
    const rep = await invoke("diff_snapshots", { fromId, minMb });
    if (gen !== state.scanGen || req !== diffReq) return;
    const rowHtml = (entry) => {
      const up = entry.delta_bytes >= 0;
      return `<div class="diff-row">
        <span class="diff-delta ${up ? "is-up" : "is-down"}">${signedBytes(entry.delta_bytes)}</span>
        <span class="path mono" title="${esc(entry.path)}">${esc(entry.path)}</span>
        <span class="mute mono">now ${bytes(entry.after_bytes)}</span>
        <div class="acts">
          <button class="rfs-btn rfs-btn-ghost rfs-btn-sm icon-btn" type="button" data-jump="${esc(entry.path)}" title="View in Folders" aria-label="View ${esc(entry.path)} in Folders">${icon("search", "rfs-icon-sm")}</button>
          <button class="rfs-btn rfs-btn-ghost rfs-btn-sm icon-btn" type="button" data-copy="${esc(entry.path)}" title="Copy path" aria-label="Copy path of ${esc(entry.path)}">${icon("copy", "rfs-icon-sm")}</button>
          <button class="rfs-btn rfs-btn-ghost rfs-btn-sm icon-btn" type="button" data-reveal="${esc(entry.path)}" title="Show in Explorer" aria-label="Show ${esc(entry.path)} in Explorer">${icon("folder", "rfs-icon-sm")}</button>
        </div>
      </div>`;
    };
    const netCls = rep.net_bytes > 0 ? "is-up" : rep.net_bytes < 0 ? "is-down" : "";
    body.innerHTML = `<div class="diff-summary">
      <div class="rfs-card stat">
        <span class="rfs-badge b-steel"><span class="k">[net]</span> change</span>
        <strong class="big mono ${netCls}">${signedBytes(rep.net_bytes)}</strong>
        <span class="mute">${bytes(rep.before_bytes)} → ${bytes(rep.after_bytes)}</span>
      </div>
      <div class="rfs-card stat">
        <span class="rfs-badge b-warn"><span class="k">[+]</span> grew</span>
        <strong class="big mono">${rep.grown.length}</strong>
        <span class="mute">Folders above ${minMb} MB threshold</span>
      </div>
      <div class="rfs-card stat">
        <span class="rfs-badge b-ok"><span class="k">[-]</span> freed</span>
        <strong class="big mono">${rep.shrunk.length}</strong>
        <span class="mute">Folders above ${minMb} MB threshold</span>
      </div>
    </div>
    ${rep.grown.length ? `<div class="section-head"><h2>Grew most</h2></div><div class="diff-list">${rep.grown.map(rowHtml).join("")}</div>` : ""}
    ${rep.shrunk.length ? `<div class="section-head"><h2>Freed most</h2></div><div class="diff-list">${rep.shrunk.map(rowHtml).join("")}</div>` : ""}
    ${!rep.grown.length && !rep.shrunk.length ? `<div class="rfs-state-box is-empty">${badge("ok", "ok", "no large changes")}<p>No folder changed by at least ${minMb} MB between these snapshots.</p></div>` : ""}`;
  } catch (e) {
    if (gen !== state.scanGen || req !== diffReq) return;
    toast("fail", String(e));
    body.innerHTML = `<div class="rfs-state-box is-empty">${badge("fail", "x", "error")}<p>${esc(String(e))}</p></div>`;
  }
}
$("#diff-run-btn").addEventListener("click", runDiff);
$("#diff-snap").addEventListener("change", event => {
  const select = event.currentTarget;
  select.title = select.selectedOptions[0]?.textContent || "";
  runDiff();
});
$("#diff-min").addEventListener("change", runDiff);

// ---------- drive-wide search (Ctrl+K) ----------
let searchReq = 0;
let searchTimer = null;

function openSearchDialog(preset = {}) {
  if (state.scanning) { toast("info", "Search will be available when the scan finishes."); return; }
  if (!state.summary) { $("#new-scan").click(); return; }
  const dlg = $("#search-dlg");
  $("#search-q").value = preset.query || "";
  $("#search-cat").value = preset.category || "";
  $("#search-min").value = preset.minMb || "0";
  $("#search-age").value = preset.minAge || "0";
  $("#search-kind").value = preset.kind || "all";
  if (!dlg.open) openDialog(dlg);
  $("#search-q").focus();
  $("#search-q").select();
  runSearch();
}

async function runSearch() {
  if (!state.summary) return;
  const req = ++searchReq;
  const minMb = Number($("#search-min").value) || 0;
  const minAge = Number($("#search-age").value) || 0;
  const query = {
    query: $("#search-q").value.trim(),
    category: $("#search-cat").value || null,
    min_bytes: minMb > 0 ? minMb * 1024 * 1024 : null,
    min_age_days: minAge > 0 ? minAge : null,
    kind: $("#search-kind").value || "all",
    limit: 250,
  };
  try {
    $(".search-results").scrollTop = 0;
    $("#search-meta").textContent = "Searching…";
    const rep = await invoke("search_scan", { query });
    if (req !== searchReq) return;
    $("#search-meta").textContent = `${num(rep.total_matches)} matches · ${bytes(rep.total_bytes)}`;
    $("#search-table tbody").innerHTML = rep.items.length
      ? rep.items.map((h) => {
          let folder = h.path.slice(0, h.path.lastIndexOf("\\"));
          if (folder.endsWith(":")) folder += "\\";
          const rm = removeBtnAttrs(h.path, h.name);
          return `<tr>
            <td><span class="name">${icon(h.is_dir ? "folder" : "file", "rfs-icon-sm rfs-icon-mute")}<span title="${esc(h.name)}">${esc(h.name)}</span></span></td>
            <td><div class="folder" title="${esc(folder)}">${esc(folder)}</div></td>
            <td class="num">${bytes(h.allocated)}</td>
            <td class="mute">${ago(h.modified)}</td>
            <td><div class="acts">
              <button class="rfs-btn rfs-btn-ghost rfs-btn-sm icon-btn" type="button" data-jump="${esc(h.path)}" title="View in Folders" aria-label="View ${esc(h.name)} in Folders">${icon("search", "rfs-icon-sm")}</button>
              <button class="rfs-btn rfs-btn-ghost rfs-btn-sm icon-btn" type="button" data-copy="${esc(h.path)}" title="Copy path" aria-label="Copy path of ${esc(h.name)}">${icon("copy", "rfs-icon-sm")}</button>
              <button class="rfs-btn rfs-btn-ghost rfs-btn-sm icon-btn" type="button" data-reveal="${esc(h.path)}" title="Show in Explorer" aria-label="Show ${esc(h.name)} in Explorer">${icon("folder", "rfs-icon-sm")}</button>
              <button class="rfs-btn rfs-btn-ghost rfs-btn-sm icon-btn" type="button" data-recycle="${esc(h.path)}" data-name="${esc(h.name)}" data-size="${bytes(h.allocated)}" title="${rm.title}" aria-label="${esc(rm.aria)}">${icon("trash", "rfs-icon-sm rfs-icon-fail")}</button>
            </div></td></tr>`;
        }).join("")
      : `<tr><td colspan="5" class="mute">[empty] no matching items</td></tr>`;
  } catch (e) {
    if (req !== searchReq) return;
    $("#search-meta").textContent = "Search failed";
    $("#search-table tbody").replaceChildren();
    toast("fail", String(e));
  }
}

$("#search-open-btn").addEventListener("click", () => openSearchDialog());
$("#search-close-btn").addEventListener("click", () => $("#search-dlg").close());
$("#search-q").addEventListener("input", () => {
  clearTimeout(searchTimer);
  searchTimer = setTimeout(runSearch, 140);
});
for (const sel of ["#search-cat", "#search-min", "#search-age", "#search-kind"]) {
  $(sel).addEventListener("change", runSearch);
}
document.addEventListener("click", (e) => {
  const p = e.target.closest("[data-search-preset]");
  if (!p) return;
  const k = p.dataset.searchPreset;
  if (k === "vhdx") openSearchDialog({ query: "*.vhdx", kind: "files" });
  else if (k === "iso") openSearchDialog({ query: "*.iso", kind: "files" });
  else if (k === "log") openSearchDialog({ query: "*.log", kind: "files" });
  else if (k === "stale") openSearchDialog({ minMb: "100", minAge: "180", kind: "files" });
});

// ---------- tools / Explorer menu / MCP / Policy / Cleanup Plans ----------
let shellMenuEnabled = false;
let currentPolicy = { protected_paths: [], protected_extensions: [], protect_dirty_git_repos: true, min_age_days: null };
let activePlan = null;
const planSelected = new Set();
let planExecuting = false;
let pendingBannerPlan = null;
let mcpCopyTimer = null;

async function syncShellMenuBtn() {
  const btn = $("#shell-menu-toggle");
  try {
    shellMenuEnabled = await invoke("shell_menu_status");
    btn.textContent = shellMenuEnabled ? "Remove menu entry" : "Add to Explorer menu";
  } catch {
    btn.textContent = "Unavailable";
  }
}

async function syncMcpConfig() {
  try {
    const info = await invoke("mcp_config_info");
    $("#mcp-cmd-text").textContent = info.cli_command;
    const snippet = $("#mcp-json-code");
    snippet.replaceChildren();
    for (const token of info.mcp_json.split(/("(?:\\.|[^"\\])*")/g)) {
      if (token.startsWith('"')) {
        const span = document.createElement("span");
        span.className = "rfs-tok-str";
        span.textContent = token;
        snippet.append(span);
      } else snippet.append(token);
    }
    $("#mcp-caps-badge").innerHTML = `<span class="k">[ok]</span> ${info.tool_count} tools · ${info.prompt_count} prompts · ${info.resource_count} resources`;
  } catch (e) {
    $("#mcp-json-code").textContent = String(e);
  }
}

let lastMcpCopyMsg = "";
async function copyMcpSnippet(text, label) {
  const status = $("#mcp-copy-status");
  clearTimeout(mcpCopyTimer);
  try {
    await navigator.clipboard.writeText(text);
    let msg = `[ok] Copied ${label}`;
    if (msg === lastMcpCopyMsg) msg += "\u00A0";
    lastMcpCopyMsg = msg;
    status.textContent = msg;
  } catch {
    status.textContent = "[x] Could not copy. Select the text manually.";
  }
  mcpCopyTimer = setTimeout(() => { status.textContent = ""; }, 2500);
}

function renderPolicyPaths() {
  const list = $("#policy-paths-list");
  const paths = currentPolicy.protected_paths || [];
  list.innerHTML = paths.length
    ? paths.map((p, idx) => `<span class="policy-chip mono"><span>${esc(p)}</span><button type="button" data-policy-rm="${idx}" aria-label="Remove ${esc(p)}">x</button></span>`).join("")
    : `<span class="mute">No custom protected paths yet (OS &amp; user profile guards remain active).</span>`;
}

function renderPolicyForm() {
  renderPolicyPaths();
  const errBox = $("#policy-load-error");
  if (errBox) {
    if (currentPolicy.load_error) {
      errBox.textContent = `Policy fail-closed: ${currentPolicy.load_error}. Save a valid policy below to restore normal cleanup actions.`;
      errBox.hidden = false;
    } else {
      errBox.textContent = "";
      errBox.hidden = true;
    }
  }
  $("#policy-ext-input").value = (currentPolicy.protected_extensions || []).join(", ");
  $("#policy-git-check").checked = currentPolicy.protect_dirty_git_repos !== false;
  $("#policy-age-input").value = currentPolicy.min_age_days != null ? String(currentPolicy.min_age_days) : "";
}

async function loadPolicyForm() {
  try {
    currentPolicy = await invoke("get_policy");
    renderPolicyForm();
  } catch (e) {
    toast("fail", String(e));
  }
}

async function refreshPendingBanner() {
  try {
    const plans = await invoke("list_cleanup_plans");
    const pending = plans.find((p) => p.status === "pending") || null;
    pendingBannerPlan = pending;
    const banner = $("#plan-banner");
    if (pending) {
      $("#plan-banner-title").textContent = pending.title;
      $("#plan-banner-meta").textContent = planCount(pending);
      banner.hidden = false;
    } else {
      banner.hidden = true;
    }
    renderToolsPlansList(plans);
  } catch {
    // Non-fatal if plans directory isn't initialized yet.
  }
}

function planCount(plan) {
  return `${num(plan.item_count)} item${plan.item_count === 1 ? "" : "s"}`;
}

function renderToolsPlansList(plans) {
  const el = $("#tools-plans-list");
  if (!el) return;
  if (!plans.length) {
    el.innerHTML = `<span class="mute">No staged cleanup plans yet. Ask an MCP client to audit your drive and call <code>stage_cleanup_plan</code>.</span>`;
    return;
  }
  el.innerHTML = plans.slice(0, 12).map((p) => {
    const stBadge = p.status === "pending"
      ? badge("warn", "!", "pending")
      : p.status === "completed"
        ? badge("ok", "ok", "completed")
        : p.status === "partially_completed"
          ? badge("steel", "i", "partial")
          : badge("steel", "i", "dismissed");
    const btnLabel = p.status === "pending" ? "Review" : "View receipt";
    return `<div class="tools-plan-row">
      <div class="row" style="min-inline-size:0">
        ${stBadge}
        <strong style="overflow:hidden;text-overflow:ellipsis;white-space:nowrap" title="${esc(p.title)}">${esc(p.title)}</strong>
        <span class="mono mute">${planCount(p)}</span>
      </div>
      <button class="rfs-btn rfs-btn-outline rfs-btn-sm" type="button" data-open-plan="${esc(p.id)}">${btnLabel}</button>
    </div>`;
  }).join("");
}

function planActionTag(action) {
  if (!action) return badge("steel", "i", "action");
  switch (action.kind) {
    case "clear_contents": return badge("warn", "empty", "Empty folder");
    case "recycle": return badge("warn", "recycle", "Recycle Bin");
    case "delete_permanent": return badge("fail", "!", "Permanent delete");
    case "empty_recycle_bin": return badge("warn", "bin", "Empty Recycle Bin");
    case "compress_lzx": return badge("steel", "lzx", "Compress (LZX)");
    case "uninstall": return badge("warn", "app", "Uninstall");
    default: return badge("steel", "i", action.kind);
  }
}

function planActionPath(action) {
  if (!action) return null;
  if (action.path) return action.path;
  if (action.kind === "empty_recycle_bin") return "Windows Recycle Bin (all drives)";
  if (action.kind === "uninstall") return action.app_name || action.app_id;
  return null;
}

function syncPlanSelectionUi() {
  if (!activePlan) return;
  const isPending = activePlan.status === "pending";
  const chosen = activePlan.items.filter((it) => planSelected.has(it.item_id));
  const total = chosen.reduce((a, it) => a + (it.estimated_bytes || 0), 0);
  $("#plan-sel-summary").textContent = `${chosen.length} of ${activePlan.items.length} selected · ${bytes(total)}`;
  const execBtn = $("#plan-exec-btn");
  execBtn.hidden = !isPending;
  execBtn.disabled = planExecuting || !isPending || chosen.length === 0;
  execBtn.textContent = planExecuting
    ? "Applying changes…"
    : "Review selected";
  $("#plan-dismiss-btn").hidden = !isPending;
  $("#plan-sel-bar").hidden = !isPending;
}

function renderPlanModal() {
  const p = activePlan;
  if (!p) return;
  const isPending = p.status === "pending";
  const stBadge = $("#plan-status-badge");
  if (isPending) {
    stBadge.className = "rfs-badge b-warn";
    stBadge.innerHTML = '<span class="k">[!]</span> pending approval';
    $("#plan-dlg").classList.add("is-destructive");
  } else if (p.status === "completed") {
    stBadge.className = "rfs-badge b-ok";
    stBadge.innerHTML = '<span class="k">[ok]</span> completed';
    $("#plan-dlg").classList.remove("is-destructive");
  } else {
    stBadge.className = "rfs-badge b-steel";
    stBadge.innerHTML = `<span class="k">[i]</span> ${esc(p.status.replace("_", " "))}`;
    $("#plan-dlg").classList.remove("is-destructive");
  }
  $("#plan-time-meta").textContent = `staged ${shortAgo(p.created_at) || "just now"}`;
  $("#plan-h").textContent = p.title;
  $("#plan-p").textContent = p.summary || "Review each item carefully. Nothing runs until you tick items and confirm.";

  const recBox = $("#plan-receipt-box");
  if (p.receipt) {
    const r = p.receipt;
    const skipped = (r.results || []).reduce((a, it) => a + (it.skipped_files || 0), 0);
    const parts = [
      receiptTotals(p),
      `${r.approved_count} approved`,
      `${r.declined_count} declined`,
      skipped > 0 ? `${num(skipped)} skipped in use` : null,
      r.failed_count > 0 ? `${r.failed_count} failed` : null,
    ].filter(Boolean);
    recBox.textContent = `${parts.join(" · ")}.`;
    recBox.hidden = false;
  } else {
    recBox.hidden = true;
  }

  const receiptById = new Map((p.receipt?.results || []).map((r) => [r.item_id, r]));
  const safeCount = p.items.filter((it) => it.risk === "safe").length;
  $("#plan-sel-safe").textContent = `Select lower risk (${safeCount})`;
  $("#plan-sel-safe").disabled = safeCount === 0;

  $("#plan-items-list").innerHTML = p.items.map((it, index) => {
    const target = planActionPath(it.action);
    const riskBadge = it.risk === "safe"
      ? badge("ok", "ok", "Lower risk")
      : badge("warn", "!", "review");
    const rec = receiptById.get(it.item_id);
    const recLine = rec
      ? `<p class="plan-item-reason mono">[${esc(rec.status)}] ${esc(rec.message)}${rec.freed_bytes ? ` (${bytes(rec.freed_bytes)})` : ""}</p>`
      : "";
    const warns = (it.warnings || [])
      .map((w) => `<p class="plan-item-warn">[!] ${esc(w)}</p>`)
      .join("");
    const canReveal = Boolean(it.action?.path);
    return `<div class="plan-item">
      <div>${isPending ? `<input type="checkbox" class="rfs-check" data-plan-item="${esc(it.item_id)}" aria-label="Select ${esc(it.title)}" aria-describedby="plan-detail-${index}" ${planSelected.has(it.item_id) ? "checked" : ""}>` : ""}</div>
      <div class="plan-item-main" id="plan-detail-${index}">
        <div class="row" style="flex-wrap:wrap">
          ${riskBadge}
          ${planActionTag(it.action)}
          <strong>${esc(it.title)}</strong>
        </div>
        ${target ? `<div class="plan-item-path mono">${esc(target)}</div>` : ""}
        <p class="plan-item-reason">${esc(it.reason)}</p>
        ${warns}
        ${recLine}
      </div>
      <div class="plan-item-side">
        <strong class="mono">${bytes(it.estimated_bytes)}</strong>
        ${canReveal ? `<button class="rfs-btn rfs-btn-ghost rfs-btn-sm icon-btn" type="button" data-reveal="${esc(it.action.path)}" title="Show in Explorer" aria-label="Show ${esc(it.title)} in Explorer">${icon("folder", "rfs-icon-sm")}</button>` : ""}
      </div>
    </div>`;
  }).join("");

  const rej = p.rejected_items || [];
  const rejBox = $("#plan-rejected-details");
  if (rej.length) {
    $("#plan-rejected-summary").textContent = `${rej.length} proposed item${rej.length === 1 ? "" : "s"} excluded by Disk Sift or your policy`;
    $("#plan-rejected-list").innerHTML = rej
      .map((r) => `<li>${esc(r.target)} — ${esc(r.reason)}</li>`)
      .join("");
    rejBox.hidden = false;
  } else {
    rejBox.hidden = true;
  }

  syncPlanSelectionUi();
}

let planRequest = 0;
async function openCleanupPlanModal(planId) {
  const dlg = $("#plan-dlg");
  if ($("#confirm").open || dlg.open || planExecuting) return;
  const request = ++planRequest;
  activePlan = null;
  planSelected.clear();
  if ($("#settings-dlg").open) $("#settings-dlg").close();
  dlg.classList.remove("is-destructive");
  $("#plan-status-badge").className = "rfs-badge b-steel";
  $("#plan-status-badge").innerHTML = '<span class="k">[i]</span> checking';
  $("#plan-time-meta").textContent = "";
  $("#plan-h").textContent = "Checking cleanup plan";
  $("#plan-p").textContent = "Disk Sift is checking current sizes and your exclusions. You can close this review without changing any files.";
  $("#plan-check").hidden = false;
  $("#plan-items-list").replaceChildren();
  for (const id of ["plan-receipt-box", "plan-rejected-details", "plan-sel-bar", "plan-dismiss-btn", "plan-exec-btn"]) {
    $("#" + id).hidden = true;
  }
  $("#plan-cancel-btn").textContent = "Close";
  dlg.returnValue = "";
  openDialog(dlg);
  try {
    const plan = await invoke("get_cleanup_plan", { planId });
    if (!dlg.open || planRequest !== request) return;
    activePlan = plan;
    $("#plan-check").hidden = true;
    $("#plan-cancel-btn").textContent = plan.status === "pending" ? "Cancel" : "Close";
    renderPlanModal();
    $("#plan-cancel-btn").focus({ preventScroll: true });
  } catch (e) {
    if (!dlg.open || planRequest !== request) return;
    dlg.close();
    toast("fail", String(e));
  }
}

$("#settings-btn").addEventListener("click", async () => {
  const dlg = $("#settings-dlg");
  dlg.returnValue = "";
  if (!dlg.open) openDialog(dlg);
  await Promise.all([syncShellMenuBtn(), syncMcpConfig(), loadPolicyForm(), refreshPendingBanner()]);
});
$("#settings-close-x").addEventListener("click", () => $("#settings-dlg").close());
$("#shell-menu-toggle").addEventListener("click", async () => {
  const btn = $("#shell-menu-toggle");
  btn.disabled = true;
  try {
    shellMenuEnabled = await invoke("set_shell_menu", { enable: !shellMenuEnabled });
    toast("ok", shellMenuEnabled
      ? 'Added "Scan with disk-sift" to the Explorer right-click menu.'
      : "Removed Explorer right-click menu entry.");
    await syncShellMenuBtn();
  } catch (e) {
    toast("fail", String(e));
  } finally {
    btn.disabled = false;
  }
});
$("#copy-mcp-btn").addEventListener("click", () => copyMcpSnippet($("#mcp-cmd-text").textContent, "MCP command"));
$("#copy-mcp-json-btn").addEventListener("click", () => copyMcpSnippet($("#mcp-json-code").textContent, "MCP JSON config"));
$("#plans-refresh-btn").addEventListener("click", () => refreshPendingBanner());

$("#policy-add-path-btn").addEventListener("click", () => {
  const inp = $("#policy-path-input");
  const val = inp.value.trim();
  if (!val) return;
  currentPolicy.protected_paths = [...(currentPolicy.protected_paths || []), val];
  inp.value = "";
  renderPolicyPaths();
});
$("#policy-browse-btn").addEventListener("click", async () => {
  try {
    const picked = await invoke("pick_policy_folder");
    if (picked) {
      currentPolicy.protected_paths = [...(currentPolicy.protected_paths || []), picked];
      renderPolicyPaths();
    }
  } catch (e) {
    toast("fail", String(e));
  }
});
$("#policy-preset-secrets").addEventListener("click", () => {
  const defaults = ["kdbx", "key", "pem", "env", "pfx", "p12"];
  const cur = $("#policy-ext-input").value
    .split(/[,\s]+/)
    .map((s) => s.trim().replace(/^\./, "").toLowerCase())
    .filter(Boolean);
  const merged = Array.from(new Set([...cur, ...defaults]));
  currentPolicy.protected_extensions = merged;
  $("#policy-ext-input").value = merged.join(", ");
});
$("#policy-save-btn").addEventListener("click", async () => {
  const status = $("#policy-save-status");
  const pathInp = $("#policy-path-input");
  const pendingPath = pathInp.value.trim();
  const paths = [...(currentPolicy.protected_paths || [])];
  if (pendingPath) paths.push(pendingPath);
  const exts = $("#policy-ext-input").value
    .split(/[,\s]+/)
    .map((s) => s.trim().replace(/^\./, "").toLowerCase())
    .filter(Boolean);
  const rawAge = $("#policy-age-input").value.trim();
  const minAge = rawAge === "" ? null : Number.parseInt(rawAge, 10);
  const payload = {
    protected_paths: paths,
    protected_extensions: exts,
    protect_dirty_git_repos: $("#policy-git-check").checked,
    min_age_days: Number.isFinite(minAge) && minAge > 0 ? minAge : null,
  };
  try {
    currentPolicy = await invoke("save_policy", { policy: payload });
    pathInp.value = "";
    renderPolicyForm();
    status.textContent = "Policy saved.";
    toast("ok", "Saved the cleanup exclusions.");
    await refreshAfterChange();
  } catch (e) {
    status.textContent = String(e);
    toast("fail", String(e));
  }
});

document.addEventListener("click", (e) => {
  const rm = e.target.closest("[data-policy-rm]");
  if (rm) {
    const idx = Number(rm.dataset.policyRm);
    currentPolicy.protected_paths = (currentPolicy.protected_paths || []).filter((_, i) => i !== idx);
    renderPolicyPaths();
    return;
  }
  const openBtn = e.target.closest("[data-open-plan]");
  if (openBtn) {
    openCleanupPlanModal(openBtn.dataset.openPlan);
  }
});

$("#plan-banner-review").addEventListener("click", () => {
  if (pendingBannerPlan) openCleanupPlanModal(pendingBannerPlan.id);
});
$("#plan-banner-dismiss").addEventListener("click", async () => {
  if (!pendingBannerPlan) return;
  try {
    await invoke("dismiss_cleanup_plan", { planId: pendingBannerPlan.id });
    toast("info", "Staged cleanup plan dismissed.");
    await refreshPendingBanner();
  } catch (e) {
    toast("fail", String(e));
  }
});

$("#plan-cancel-btn").addEventListener("click", () => {
  if (planExecuting) return;
  const dlg = $("#plan-dlg");
  dlg.returnValue = "";
  dlg.close();
});
$("#plan-dlg").addEventListener("cancel", (e) => {
  if (planExecuting) e.preventDefault();
});
$("#plan-dismiss-btn").addEventListener("click", async () => {
  if (!activePlan || planExecuting) return;
  try {
    activePlan = await invoke("dismiss_cleanup_plan", { planId: activePlan.id });
    toast("info", "Cleanup plan dismissed.");
    $("#plan-dlg").close();
    await refreshPendingBanner();
  } catch (e) {
    toast("fail", String(e));
  }
});
$("#plan-sel-safe").addEventListener("click", () => {
  if (!activePlan) return;
  planSelected.clear();
  for (const it of activePlan.items) {
    if (it.risk === "safe") planSelected.add(it.item_id);
  }
  renderPlanModal();
});
$("#plan-sel-all").addEventListener("click", () => {
  if (!activePlan) return;
  for (const it of activePlan.items) planSelected.add(it.item_id);
  renderPlanModal();
});
$("#plan-sel-none").addEventListener("click", () => {
  planSelected.clear();
  renderPlanModal();
});
document.addEventListener("change", (e) => {
  const cb = e.target.closest("[data-plan-item]");
  if (!cb) return;
  if (cb.checked) planSelected.add(cb.dataset.planItem);
  else planSelected.delete(cb.dataset.planItem);
  syncPlanSelectionUi();
});
$("#plan-exec-btn").addEventListener("click", async () => {
  if (!activePlan || planExecuting || !planSelected.size || activePlan.status !== "pending") return;
  const plan = activePlan;
  const { items, notice } = reviewOrder(plan.items.filter(item => planSelected.has(item.item_id)));
  if (!items.length) return;
  const permanent = items.some(it => irreversible(it.action.kind));
  const ok = await confirmAction({
    title: "Apply " + items.length + (items.length === 1 ? " change?" : " changes?"),
    copy: notice || (permanent
      ? "Check each action and location. Permanent changes bypass the Recycle Bin."
      : "Disk Sift will apply only the changes listed below."),
    items: items.map((it) => [
      reviewLabel(it.action.kind, planActionPath(it.action) || it.title || it.item_id),
      bytes(it.estimated_bytes || 0),
    ]),
    confirmLabel: permanent ? "Apply permanent changes" : "Apply changes",
    kind: permanent ? "permanent deletion" : "Review changes",
  });
  if (!ok || activePlan !== plan || planExecuting || !$("#plan-dlg").open) return;
  planExecuting = true;
  syncPlanSelectionUi();
  try {
    const updated = await invoke("execute_cleanup_plan", {
      planId: plan.id,
      approvedItemIds: items.map(item => item.item_id),
    });
    activePlan = updated;
    planExecuting = false;
    renderPlanModal();
    const rec = updated.receipt;
    if (rec) {
      const skipped = (rec.results || []).reduce((a, it) => a + (it.skipped_files || 0), 0);
      toast(
        rec.failed_count > 0 || skipped > 0 ? "warn" : "ok",
        `${receiptTotals(updated)} (${rec.approved_count} approved${skipped > 0 ? `, ${num(skipped)} items in use skipped` : ""}, ${rec.failed_count} failed).`,
      );
    }
    await refreshAfterChange();
    await refreshPendingBanner();
  } catch (e) {
    planExecuting = false;
    syncPlanSelectionUi();
    toast("fail", String(e));
  }
});

function hasBlockingModal() {
  return ["#choose-scan", "#unc-dlg", "#confirm", "#leftovers-dlg", "#settings-dlg", "#elevate-dlg", "#plan-dlg"].some((sel) => $(sel).open);
}

// ---------- keyboard shortcuts ----------
document.addEventListener("keydown", (e) => {
  if (e.key === "Escape") {
    hideMapMenu();
    if (e.target.matches('input[type="search"]') && e.target.value) {
      e.preventDefault();
      e.target.value = "";
      e.target.dispatchEvent(new Event("input"));
      return;
    }
  }
  if (hasBlockingModal()) return;
  if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") {
    e.preventDefault();
    if (!$("#search-dlg").open) openSearchDialog();
    else { $("#search-q").focus(); $("#search-q").select(); }
    return;
  }
  if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "f") {
    if ($("#search-dlg").open) {
      e.preventDefault();
      $("#search-q").focus();
      $("#search-q").select();
      return;
    }
    const map = { folders: "#folder-filter", files: "#file-filter", apps: "#app-filter" };
    const input = map[activeTab] && $(map[activeTab]);
    if (input && input.getClientRects().length) { e.preventDefault(); input.focus(); input.select(); }
    return;
  }
  if ($("#search-dlg").open) return;
  if (e.key === "F5") {
    e.preventDefault();
    if (!state.scanning) {
      if (state.summary) startScan(state.summary.root);
      else $("#new-scan").click();
    }
    return;
  }
  if ((e.key === "Backspace" || (e.altKey && e.key === "ArrowLeft")) && activeTab === "folders") {
    if (e.target.closest("input, select, textarea")) return;
    const c = state.folder?.crumbs;
    if (c && c.length > 1) { e.preventDefault(); loadFolder(c[c.length - 2][0]); }
  }
});

// ---------- admin mode ----------
async function askElevate() {
  const dlg = $("#elevate-dlg");
  if (dlg.open) return;
  dlg.returnValue = "";
  dlg.addEventListener("close", async () => {
    if (dlg.returnValue !== "confirm") return;
    try { await invoke("restart_elevated"); } catch (e) { toast("warn", String(e)); }
  }, { once: true });
  openDialog(dlg);
}
$("#elevate-btn").addEventListener("click", askElevate);

// ---------- start ----------
(async function init() {
  appearance($("#theme-btn"), syncTheme);
  updateWorkspace();
  await cacheListener;
  const st = await invoke("status");
  state.elevated = st.elevated;
  if (st.elevated) {
    $("#mode-badge").className = "admin";
    $("#mode-badge").innerHTML = icon("shield-check") + " Administrator";
    $("#elevate-btn").hidden = true;
  }
  await loadDrives();
  renderSuggestions();
  renderDupes();
  const initialScan = await invoke("take_initial_scan").catch(() => null);
  const initialPlan = await invoke("take_initial_plan").catch(() => null);
  if (st.active_scan && !currentScan) {
    const [id, root] = st.active_scan;
    await startScan(root, id);
  } else if (initialScan) {
    await startScan(initialScan);
  } else if (st.summary && !state.summary && !state.scanning) {
    await applySummary(st.summary);
  }
  await refreshPendingBanner();
  if (initialPlan) {
    await openCleanupPlanModal(initialPlan);
  }
  listen("plan-staged", async (ev) => {
    await refreshPendingBanner();
    if (typeof ev.payload === "string" && ev.payload) {
      await openCleanupPlanModal(ev.payload);
    }
  });
})().catch(error => {
  toast("fail", "Could not finish loading Disk Sift. " + error);
  loadDrives();
});
