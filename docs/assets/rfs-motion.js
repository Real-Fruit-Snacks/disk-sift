/* RFS Cyclorama Dawn Drop-In Motion Controller (v3.3.2, zero dependencies).
   Progressive enhancement for:
   - [data-rfs-radio-jump]  : 60fps compositor ballistic arc for Reticle Jump & Aperture Hop radios
   - [data-rfs-segmented]   : Sliding segmented cue bar indicator sync
   - [data-rfs-fader]       : Native <input type="range"> --control-value / --attr-min / --attr-max sync
   - [data-rfs-arm]         : Two-stage destructive confirmation latch (keyboard + pointer safe)
   - [data-rfs-led-ladder]  : 20-cell hardware Patch-Bay LED progress bar controller
   - [data-rfs-icon-click]  : Opt-in click micro-animations on Cyclorama Precision Silkscreen icons
   - native progress       : Follow the browser's position and completion state */
(() => {
  "use strict";

  const reducedMotion = (el) => {
    const scope = el && el.closest ? el.closest("[data-rfs-reduced-motion]") : null;
    if (scope && scope.dataset.rfsReducedMotion === "on") return true;
    return window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  };

  const speedScale = (el) => {
    const scope = el && el.closest ? el.closest("[data-rfs-motion-speed]") : null;
    const raw = scope ? parseFloat(scope.dataset.rfsMotionSpeed) : 1;
    return Number.isFinite(raw) && raw > 0 ? raw : 1;
  };

  // ---- 1. Jumping Radios (Reticle Jump & Aperture Hop) ----
  const initRadioJump = (group) => {
    if (group.dataset.rfsJumpBound) return;
    group.dataset.rfsJumpBound = "1";
    const style = group.dataset.rfsRadioJump || "reticle";
    let flyer = group.querySelector(".rfs-radio-flyer");
    if (!flyer) {
      flyer = document.createElement("span");
      flyer.className = `rfs-radio-flyer ${style === "aperture" ? "is-aperture" : "is-reticle"}`;
      flyer.setAttribute("aria-hidden", "true");
      group.prepend(flyer);
    }
    const radios = Array.from(group.querySelectorAll('input[type="radio"]'));
    if (!radios.length) return;
    let activeRadio = radios.find((r) => r.checked) || radios[0];
    let currentAnim = null;

    const getPos = (radio) => {
      const gRect = group.getBoundingClientRect();
      const rRect = radio.getBoundingClientRect();
      return {
        x: rRect.left - gRect.left + (rRect.width - flyer.offsetWidth) / 2,
        y: rRect.top - gRect.top + (rRect.height - flyer.offsetHeight) / 2,
      };
    };

    const seat = (radio) => {
      if (!radio || group.offsetParent === null) return;
      const p = getPos(radio);
      flyer.style.transform = `translate3d(${p.x}px, ${p.y}px, 0)`;
    };

    group._rfsSeat = () => seat(activeRadio);
    requestAnimationFrame(() => seat(activeRadio));

    if ("ResizeObserver" in window) {
      const ro = new ResizeObserver(() => seat(activeRadio));
      ro.observe(group);
    }

    group.addEventListener("change", (e) => {
      const nextRadio = e.target;
      if (!radios.includes(nextRadio)) return;
      const from = getPos(activeRadio);
      const to = getPos(nextRadio);
      activeRadio = nextRadio;

      if (currentAnim) currentAnim.cancel();
      if (reducedMotion(group) || !flyer.animate) {
        seat(nextRadio);
        return;
      }

      const dx = to.x - from.x;
      const dy = to.y - from.y;
      const dist = Math.hypot(dx, dy);
      const mul = speedScale(group);
      const duration = Math.round((style === "aperture" ? 350 : 320) * mul);
      const lift = Math.min(20, Math.max(9, dist * (style === "aperture" ? 0.14 : 0.19)));

      const frames =
        style === "aperture"
          ? [
              { transform: `translate3d(${from.x}px, ${from.y}px, 0) scale(1)` },
              { transform: `translate3d(${from.x + dx * 0.36}px, ${from.y + dy * 0.36 - lift}px, 0) scale(0.62)`, offset: 0.38 },
              { transform: `translate3d(${to.x}px, ${to.y}px, 0) scale(1.18)`, offset: 0.78 },
              { transform: `translate3d(${to.x}px, ${to.y}px, 0) scale(1)` },
            ]
          : [
              { transform: `translate3d(${from.x}px, ${from.y}px, 0) scale(1, 1)` },
              { transform: `translate3d(${from.x + dx * 0.22}px, ${from.y + dy * 0.22 - lift * 0.65}px, 0) scale(1.32, 0.78)`, offset: 0.22 },
              { transform: `translate3d(${from.x + dx * 0.52}px, ${from.y + dy * 0.52 - lift}px, 0) scale(1.42, 0.72)`, offset: 0.5 },
              { transform: `translate3d(${to.x}px, ${to.y + 1.5}px, 0) scale(0.84, 1.16)`, offset: 0.82 },
              { transform: `translate3d(${to.x}px, ${to.y}px, 0) scale(1, 1)` },
            ];

      flyer.style.transform = `translate3d(${to.x}px, ${to.y}px, 0)`;
      currentAnim = flyer.animate(frames, {
        duration,
        easing: "cubic-bezier(0.22, 1, 0.36, 1)",
      });
    });
  };

  // ---- 2. Segmented Cue Bar ----
  const initSegmented = (bar) => {
    if (bar.dataset.rfsSegBound) return;
    bar.dataset.rfsSegBound = "1";
    const btns = Array.from(bar.querySelectorAll('[role="radio"], button'));
    bar.style.setProperty("--rfs-seg-count", String(Math.max(1, btns.length)));
    const sync = (activeBtn) => {
      const idx = Math.max(0, btns.indexOf(activeBtn));
      bar.style.setProperty("--rfs-seg-idx", String(idx));
      btns.forEach((b) => {
        const on = b === activeBtn;
        b.setAttribute("aria-checked", String(on));
        b.tabIndex = on ? 0 : -1;
      });
    };
    const initial = btns.find((b) => b.getAttribute("aria-checked") === "true") || btns[0];
    if (initial) sync(initial);
    const choose = (btn) => {
      if (btn.disabled || btn.getAttribute("aria-checked") === "true") return;
      sync(btn);
      btn.dispatchEvent(new Event("change", { bubbles: true }));
    };
    btns.forEach((btn) => {
      btn.addEventListener("click", () => choose(btn));
      btn.addEventListener("keydown", (e) => {
        const enabled = btns.filter(b => !b.disabled);
        const index = enabled.indexOf(btn);
        if (index < 0) return;
        const after = enabled[(index + 1) % enabled.length];
        const before = enabled[(index + enabled.length - 1) % enabled.length];
        const next = { ArrowRight: after, ArrowDown: after, ArrowLeft: before, ArrowUp: before,
          Home: enabled[0], End: enabled[enabled.length - 1] }[e.key];
        if (!next) return;
        e.preventDefault();
        choose(next);
        next.focus();
      });
    });
  };

  // ---- 3. Console Fader Range Input Sync ----
  const initFader = (input) => {
    // Timeline players update both the fill and accessible units on every frame.
    if (input.dataset.rfsFader === "manual" || input.dataset.rfsFaderBound) return;
    input.dataset.rfsFaderBound = "1";
    const outId = input.dataset.rfsFaderOut;
    const outEl = outId ? document.getElementById(outId) : null;
    const unit = input.dataset.rfsFaderUnit ?? "%";
    const sync = () => {
      input.style.setProperty("--attr-min", input.min || "0");
      input.style.setProperty("--attr-max", input.max || "100");
      input.style.setProperty("--control-value", input.value);
      input.setAttribute("aria-valuetext", `${input.value}${unit}`);
      if (outEl) outEl.textContent = `${input.value}${unit}`;
    };
    sync();
    input.addEventListener("input", sync);
  };

  // Keep the target large enough for every label at the current width and
  // type size. Empty measuring spans carry no text into copy or live regions.
  const reserveLabel = (target, ...alternatives) => {
    const slot = document.createElement("span");
    slot.className = "rfs-label-slot";
    const labels = new Set([target.textContent, ...alternatives]);
    const current = document.createElement("span");
    current.textContent = target.textContent;
    slot.append(current);
    for (const value of labels) {
      const measure = document.createElement("span");
      measure.setAttribute("aria-hidden", "true");
      measure.dataset.measure = value;
      slot.append(measure);
    }
    target.replaceChildren(slot);
    return current;
  };

  // ---- 4. Two-Stage Armed Destructive Latch ----
  const initArmedLatch = (btn) => {
    if (btn.dataset.rfsArmBound) return;
    btn.dataset.rfsArmBound = "1";
    const idleLabel = btn.dataset.armIdle || btn.textContent.trim();
    const armedLabel = btn.dataset.armConfirm || "[!] Confirm Action";
    const doneLabel = btn.dataset.armDone || "[ok] Completed";
    const label = reserveLabel(btn, armedLabel, doneLabel);
    const timeoutMs = Number(btn.dataset.armTimeout || 3000);
    let timer = 0;

    btn.dataset.armed = "idle";
    btn.addEventListener("click", () => {
      const state = btn.dataset.armed;
      if (state === "done") return;
      clearTimeout(timer);
      if (state === "idle") {
        btn.dataset.armed = "armed";
        label.textContent = armedLabel;
        timer = setTimeout(() => {
          btn.dataset.armed = "idle";
          label.textContent = idleLabel;
        }, timeoutMs);
      } else if (state === "armed") {
        btn.dataset.armed = "done";
        label.textContent = doneLabel;
        btn.dispatchEvent(new CustomEvent("rfs:armed-confirm", { bubbles: true }));
        timer = setTimeout(() => {
          btn.dataset.armed = "idle";
          label.textContent = idleLabel;
        }, 1600);
      }
    });
  };

  // ---- 5. 20-Cell Hardware Patch-Bay LED Ladder ----
  const setLadder = (el, value) => {
    if (!el) return;
    const cells = Array.from(el.querySelectorAll(".rfs-led-cell"));
    if (!cells.length) return;
    const total = cells.length;
    if (value === null || value === undefined || Number.isNaN(Number(value))) {
      el.dataset.indet = "true";
      el.dataset.done = "false";
      el.removeAttribute("aria-valuenow");
      el.setAttribute("aria-valuetext", "Loading");
      cells.forEach((c) => c.classList.remove("is-lit", "is-head"));
      return;
    }
    const pct = Math.max(0, Math.min(100, Number(value)));
    const lit = Math.floor(pct * total / 100);
    const done = pct >= 100;
    el.dataset.indet = "false";
    el.dataset.done = String(done);
    el.setAttribute("aria-valuenow", String(pct));
    el.setAttribute("aria-valuetext", `${pct}%`);
    cells.forEach((c, idx) => {
      c.classList.toggle("is-lit", idx < lit);
      c.classList.toggle("is-head", !done && lit > 0 && idx === lit - 1);
    });
  };

  const initLedLadder = (el) => {
    if (el.dataset.rfsLadderBound) return;
    el.dataset.rfsLadderBound = "1";
    const count = Math.max(8, Math.min(40, Number(el.dataset.rfsLedCount || 20)));
    el.style.setProperty("--rfs-led-count", String(count));
    if (!el.children.length) {
      for (let i = 0; i < count; i++) {
        const cell = document.createElement("span");
        cell.className = "rfs-led-cell";
        cell.style.setProperty("--i", String(i));
        cell.style.setProperty("--n", String(count - 1));
        const pct = Math.round((i / Math.max(1, count - 1)) * 100);
        cell.style.setProperty(
          "--cell-c",
          `color-mix(in oklab, var(--rfs-steel-ink) ${100 - pct}%, var(--rfs-beacon) ${pct}%)`
        );
        el.appendChild(cell);
      }
    }
    const initVal = el.dataset.rfsLedValue;
    setLadder(el, initVal === "indeterminate" ? null : Number(initVal ?? 68));
  };

  // ---- 6. Native progress. position honors fractional values, max and its default of 1. ----
  const syncProgress = (el) => {
    const position = el.position;
    el.toggleAttribute("data-rfs-complete", position === 1);
    if (!el.classList.contains("rfs-progress-ring")) return;
    if (position < 0) el.style.removeProperty("--rfs-ring-val");
    else el.style.setProperty("--rfs-ring-val", String(position * 100));
  };

  const initProgress = (el) => {
    if (el.dataset.rfsProgressBound) return;
    el.dataset.rfsProgressBound = "1";
    syncProgress(el);
    if ("MutationObserver" in window) {
      const mo = new MutationObserver(() => syncProgress(el));
      mo.observe(el, { attributes: true, attributeFilter: ["value", "max"] });
    }
  };

  // ---- 7. Precision Silkscreen icons ----
  // Times are in milliseconds. All transforms and pivots use the SVG's 24-unit
  // coordinate system, including when the icon is rendered at 16 or 32 px.
  const x = n => "translateX(" + n + "px)";
  const y = n => "translateY(" + n + "px)";
  const turn = n => "rotate(" + n + "deg)";
  const scale = n => "scale(" + n + ")";
  const sx = n => "scaleX(" + n + ")";
  const sy = n => "scaleY(" + n + ")";
  const slide = (dx, dy) => "translate(" + dx + "px," + dy + "px)";
  const track = (part, duration, delay, frames, pivot) => ({ part, duration, delay, frames, pivot });
  const move = (part, duration, frames, delay = 0, pivot) =>
    track(part, duration, delay, frames.map(transform => ({ transform })), pivot);
  const fade = (part, duration, values, delay = 0) =>
    track(part, duration, delay, values.map(opacity => ({ opacity })));
  const draw = (part, duration, delay = 0) => track(part, duration, delay, node => {
    const length = Math.ceil(node.getTotalLength()) + 4;
    return [
      { strokeDasharray: String(length), strokeDashoffset: String(length + 2) },
      { strokeDasharray: String(length), strokeDashoffset: String(length + 2), offset: .08 },
      { strokeDasharray: String(length), strokeDashoffset: "0" },
    ];
  });
  const cue = (label, ...tracks) => ({
    label, tracks, duration: Math.max(...tracks.map(t => t.delay + t.duration)),
  });
  const arrow = direction => cue(direction > 0 ? "Right arrow" : "Left arrow",
    move("tail", 270, [x(0), x(2 * direction), x(0)]),
    move("shaft", 360, [x(0), x(-direction), x(2 * direction), x(0)], 30),
    move("head", 360, [x(0), x(-direction), x(2 * direction), x(0)], 30));
  const brackets = distance => [
    move("bl", 380, [x(0), x(-distance), x(0)]),
    move("br", 380, [x(0), x(distance), x(0)]),
  ];
  const pulse = (part, delay) => fade(part, 300, [1, .15, 1], delay);
  const motions = {
    // UI and navigation
    "part-arrow-r": arrow(1),
    "part-arrow-l": arrow(-1),
    "part-launch": cue("Diagonal launch",
      move("tail", 260, ["none", slide(1.6, -1.6), "none"]),
      move("launch", 410, ["none", slide(-1, 1), slide(2, -2), "none"], 35)),
    "part-chev-d": cue("Open down", move("chev", 330, [y(0), y(-.8), y(2), y(0)])),
    "part-chev-r": cue("Step forward", move("chev", 330, [x(0), x(-.8), x(2), x(0)])),
    "part-menu": cue("Rails slide in",
      move("m1", 330, [sx(1), sx(.55), sx(1)], 0, [3.5, 6]),
      move("m2", 330, [sx(1), sx(.55), sx(1)], 55, [3.5, 12]),
      move("switch", 330, [x(0), x(-5), x(0)], 55),
      move("m3", 330, [sx(1), sx(.55), sx(1)], 110, [3.5, 18])),
    "part-close": cue("Cross closes",
      move("x1", 340, [turn(0), turn(-45), turn(0)]),
      move("x2", 340, [turn(0), turn(45), turn(0)])),
    "part-scan": cue("Lens sweep",
      move("glass", 510, ["none", slide(-1.1, 1), slide(1.4, -.9), "none"]),
      move("glint", 510, ["none", slide(-1.1, 1), slide(3, -.9), "none"]), pulse("glint", 165)),
    "part-funnel": cue("Filter down",
      move("gate", 420, ["none", "translateY(2px) scaleX(.62)", "translateY(7px) scaleX(.1)", "none", "none"], 0, [12, 8.5]),
      fade("gate", 460, [1, 1, 0, 0, 1]), move("funnel", 230, [sy(1), sy(.93), sy(1)], 230)),
    // Actions
    "part-plus": cue("Cross assembles",
      move("bar", 340, [sx(1), sx(.55), sx(1)]), move("stem", 380, [sy(1), sy(.08), sy(1)], 40)),
    "part-compress": cue("Bar contracts", move("bar", 340, [sx(1), sx(.4), sx(1)])),
    "part-write": cue("Pencil stroke",
      move("pen", 540, ["none", slide(-1, -1), slide(1.6, -2), "none"]), draw("line", 320, 100)),
    "part-lid": cue("Lid lifts",
      move("lid", 520, [turn(0), turn(15), turn(15), turn(0)], 0, [19.5, 6.5]),
      move("bin", 185, [sy(1), sy(.92), sy(1)], 430, [12, 20.5])),
    "part-copy": cue("Sheets to check",
      move("front", 300, ["none", slide(-3, -3)]), move("back", 300, ["none", slide(2, 2)]),
      fade("front", 1270, [1, 0, 0, 0, 0, 0, 1]), fade("back", 1270, [1, 0, 0, 0, 0, 0, 1]),
      draw("chk", 380, 200), fade("chk", 1010, [0, 1, 1, 1, 1, 1, 0], 160)),
    "part-draw-ok": cue("Check draws in", draw("stroke", 420)),
    "part-spin": cue("Half turn", move("spin", 530, [turn(0), turn(-180)])),
    "part-plunge": cue("Arrow lands",
      move("arrow", 435, [y(0), y(-1), y(3), y(0)]),
      move("tray", 245, [y(0), y(1.3), y(0)], 240)),
    "part-upload": cue("Arrow lifts",
      move("tray", 260, [y(0), y(1), y(0)]), move("arrow", 415, [y(0), y(2), y(-2), y(0)], 40)),
    "part-share": cue("Signal splits",
      move("n1", 310, [scale(1), scale(1.26), scale(1)], 0, [5.75, 12]),
      draw("ray-top", 240, 75), draw("ray-bottom", 240, 145),
      move("n2", 275, [scale(1), scale(1.3), scale(1)], 215, [18.25, 5.75]),
      move("n3", 275, [scale(1), scale(1.3), scale(1)], 285, [18.25, 18.25])),

    // Files and code
    "part-page": cue("Page folds",
      move("fold", 405, [scale(1), scale(.18), scale(1)], 0, [16.25, 6.25]), draw("line", 300, 175)),
    "part-brackets": cue("Code unfolds", ...brackets(.85), draw("fold", 310, 130)),
    "part-folder": cue("Folder opens",
      move("folder", 520, [sy(1), sy(.58), sy(.58), sy(1)], 0, [12, 19.5]),
      move("tab", 450, [y(0), y(-1.4), y(0)], 40)),
    "part-box-lid": cue("Archive lifts",
      move("cap", 490, [y(0), y(-2.25), y(-2.25), y(0)]),
      move("pull", 350, [y(0), y(-2), y(0)], 90)),
    "part-prompt": cue("Prompt and cursor", draw("prompt", 245), fade("cur", 485, [0, 1, 0, 1], 120)),
    "part-code": cue("Brackets separate", ...brackets(1.4), draw("slash", 330, 90)),
    "part-branch": cue("Branch connects",
      draw("bpath", 380), move("bnode", 300, [scale(.45), scale(1.2), scale(1)], 290, [18, 6])),
    "part-diff": cue("Lines change", draw("del", 240), draw("add", 320, 135)),
    "part-crate": cue("Seal the box",
      draw("tape", 345), move("crate", 280, [y(0), y(1), y(0)], 275)),
    "part-book": cue("Bookmark drops",
      move("pg-l", 475, [sx(1), sx(.77), sx(1)]),
      move("pg-r", 475, [sx(1), sx(.77), sx(1)]), draw("bookmark", 300, 250)),

    // Security and system
    "part-armor": cue("Shield braces",
      move("armor", 385, [sy(1), sy(.84), sy(1)], 0, [12, 20.75]), draw("rib", 300, 150)),
    "part-verify": cue("Shield verifies", draw("shield", 435), draw("mark", 300, 270)),
    "part-unlatch": cue("Shackle seats",
      move("shackle", 575, [sy(1), sy(1.05), sy(.9), sy(1)], 0, [8, 10.5]),
      move("body", 420, [y(0), y(-2.5), y(0)], 75)),
    "part-key-turn": cue("Key turns", move("key", 495, [turn(0), turn(33), turn(33), turn(0)])),
    "part-seal": cue("Seal presses",
      move("seal", 450, [scale(1), scale(1.18), scale(.86), scale(1)], 0, [16, 14]),
      move("paper", 260, [y(0), y(1), y(0)], 250)),
    "part-blink": cue("Eye blinks",
      move("eye", 395, [sy(1), sy(.08), sy(1)]), move("pupil", 330, [sy(1), sy(.05), sy(1)], 25)),
    "part-slash": cue("Sight closes", draw("redact", 375), pulse("eye", 35)),
    "part-cpu": cue("Chip connects",
      move("pins-v", 360, [sy(1), sy(.73), sy(1)]), move("pins-h", 360, [sx(1), sx(.73), sx(1)], 65),
      move("die", 320, [scale(1), scale(1.4), scale(1)], 155)),

    // Network, media and tools
    "part-globe": cue("Meridian rotates", move("meridian", 625, [sx(1), sx(-1)])),
    "part-arcs": cue("Signal rises", pulse("source", 0), pulse("w1", 80), pulse("w2", 160), pulse("w3", 240)),
    "part-rack": cue("Drive activity",
      pulse("led1", 0), draw("bus1", 280, 100), pulse("led2", 155), draw("bus2", 280, 255)),
    "part-link": cue("Links engage",
      move("l1", 425, ["none", slide(1.25, -1.25), "none"]),
      move("l2", 425, ["none", slide(-1.25, 1.25), "none"]), draw("join", 240, 220)),
    "part-shutter": cue("Focus locks",
      move("frame-a", 410, [scale(1), scale(.8), scale(1)]),
      move("frame-b", 410, [scale(1), scale(.8), scale(1)]), move("dot", 320, [scale(1), scale(.22), scale(1)], 75)),
    "part-photo": cue("Sunrise",
      move("sun", 535, [y(3), y(0)]), fade("sun", 340, [0, 1], 80), draw("hills", 410)),
    "part-rec": cue("Camera rolls",
      move("cone", 430, [sx(1), sx(.28), sx(1)], 0, [15.5, 12]), pulse("rec", 120)),
    "part-play": cue("Play forward", move("tri", 405, [x(0), x(-1), x(2), x(0)])),
    "part-pause": cue("Bars close", move("pl", 350, [x(0), x(1.5), x(0)]), move("pr", 350, [x(0), x(-1.5), x(0)])),
    "part-waves": cue("Sound travels",
      move("speaker", 320, [sx(1), sx(.83), sx(1)], 0, [3, 12]), pulse("v1", 90), pulse("v2", 195)),

    // Status, theme and time
    "part-draw-x": cue("Cross draws in", draw("xs1", 275), draw("xs2", 275, 145)),
    "part-warn": cue("Attention",
      move("bang", 445, [y(0), y(-1.65), y(.5), y(0)]), pulse("tri-w", 50)),
    "part-info": cue("Dot drops",
      move("idot", 390, [y(0), y(-2.5), y(.75), y(0)]), draw("stem", 245, 170)),
    "part-sun": cue("Rays turn", move("rays", 580, [turn(0), turn(45)]), move("core", 515, [scale(1), scale(.78), scale(1)])),
    "part-moon": cue("Crescent tilts", move("moon", 510, [turn(0), turn(-26), turn(0)])),
    "part-clock": cue("Minute advances", move("minute", 650, [turn(0), turn(360)]), move("hour", 650, [turn(0), turn(30), turn(0)])),
    "part-cal": cue("Date changes",
      move("day", 440, [sy(1), sy(.08), sy(1)], 0, [14.75, 15]), pulse("rings", 0)),
    "part-chime": cue("Bell rings",
      move("bell", 650, [turn(0), turn(14), turn(-11), turn(6), turn(-2), turn(0)], 0, [12, 4]),
      move("clapper", 590, [x(0), x(-2.5), x(2), x(-1), x(0)], 65)),
    "part-pin": cue("Pin seats",
      move("pin", 490, [y(0), y(-1.8), y(2), y(0)]),
      move("needle", 240, [sy(1), sy(.64), sy(1)], 240, [12, 21])),
  };

  const checkedRing = cue("Ring and check", draw("ring", 400), draw("stroke", 280, 220));
  const activeIcons = new WeakMap();
  const copyTimers = new WeakMap();
  const positions = [[0, 0, 0], [7, -8, 5], [-3, 3, -4]];

  // Stateful controls keep their last position. Commit the destination first
  // so it also works with reduced motion and after an interrupted transition.
  function controlCue(host, verb) {
    if (verb === "part-shackle") {
      const open = host.dataset.rfsToggled === "true";
      const from = open ? -22 : 0;
      const to = open ? 0 : -22;
      const action = cue("Shackle toggle",
        move("shackle", 415, [turn(from), turn(to)], open ? 0 : 65, [8, 10.5]),
        move("slot", 235, [turn(0), turn(90), turn(0)], open ? 245 : 0, [12, 15.5]));
      action.commit = () => { host.dataset.rfsToggled = String(!open); };
      return action;
    }
    if (verb === "part-faders") {
      const index = Number(host.dataset.rfsCue) || 0;
      const from = positions[index] || positions[0];
      const next = (index + 1) % positions.length;
      const action = cue("Fader positions", ...positions[next].map((offset, i) =>
        move("f" + (i + 1), 365, [y(from[i]), y(offset)], i * 60)));
      action.commit = () => {
        host.dataset.rfsCue = String(next);
        positions[next].forEach((v, i) => host.style.setProperty("--rfs-f" + (i + 1), v + "px"));
      };
      return action;
    }
    if (verb === "part-ratchet" || verb === "ratchet-60") {
      const deg = Number(host.dataset.rfsDeg) || 0;
      const action = cue("One tooth forward", move("gear", 435, [turn(deg), turn(deg + 60)]),
        move("hub", 300, [scale(1), scale(.78), scale(1)], 130));
      action.commit = () => {
        host.dataset.rfsDeg = String(deg + 60);
        host.style.setProperty("--rfs-gear-deg", (deg + 60) + "deg");
      };
      return action;
    }
  }


  function iconCue(host) {
    const verb = host.dataset.rfsMotion || host.dataset.rfsIconClick;
    if (verb === "part-draw-ok" && host.querySelector(".rfs-p-ring")) return checkedRing;
    return motions[verb] || controlCue(host, verb);
  }

  function getIconMotion(host) {
    const action = iconCue(host);
    if (!action) return null;
    const duration = reducedMotion(host) ? 0 : Math.round(action.duration * speedScale(host));
    return { label: action.label, duration };
  }

  // Cancel only our own tracks. Replaying never clears the host's other effects.
  function stopIconMotion(host, reset = false) {
    if (copyTimers.has(host)) {
      clearTimeout(copyTimers.get(host));
      copyTimers.delete(host);
      delete host.dataset.rfsToggled;
      delete host.dataset.rfsStill;
    }
    if (reset) {
      delete host.dataset.rfsToggled;
      delete host.dataset.rfsCue;
      delete host.dataset.rfsDeg;
      for (const key of ["f1", "f2", "f3", "gear-deg"]) host.style.removeProperty("--rfs-" + key);
    }
    const playback = activeIcons.get(host);
    if (!playback) return;
    activeIcons.delete(host);
    for (const clip of playback) clip.cancel();
    host.removeAttribute("data-rfs-playing");
  }

  function triggerIconMotion(host) {
    if (!host) return;
    stopIconMotion(host);
    const action = iconCue(host);
    if (!action) return;
    action.commit?.();
    const rate = speedScale(host);
    const still = reducedMotion(host) || !host.animate;
    if (action === motions["part-copy"]) {
      host.dataset.rfsToggled = "true";
      if (still) host.dataset.rfsStill = "";
      copyTimers.set(host, setTimeout(() => {
        host.dataset.rfsToggled = "false";
        delete host.dataset.rfsStill;
        copyTimers.delete(host);
      }, still ? 1150 : action.duration * rate));
    }
    if (still) return;
    const playback = [];
    for (const { part, duration, delay, frames, pivot } of action.tracks) {
      for (const node of host.querySelectorAll(".rfs-p-" + part)) {
        const sequence = typeof frames === "function" ? frames(node) : frames;
        const keys = sequence.map(frame => ({
          ...frame,
          ...(pivot && { transformOrigin: pivot[0] + "px " + pivot[1] + "px" }),
          easing: "cubic-bezier(.32, 0, .18, 1)",
        }));
        playback.push(node.animate(keys, { duration: duration * rate, delay: delay * rate, fill: "backwards" }));
      }
    }
    if (!playback.length) return;
    activeIcons.set(host, playback);
    host.setAttribute("data-rfs-playing", "");
    Promise.allSettled(playback.map(clip => clip.finished)).then(() => {
      if (activeIcons.get(host) !== playback) return;
      activeIcons.delete(host);
      host.removeAttribute("data-rfs-playing");
    });
  }

  const initIconClick = (el) => {
    if (el.dataset.rfsIconBound) return;
    el.dataset.rfsIconBound = "1";
    el.addEventListener("click", () => triggerIconMotion(el));
  };

  // ---- 8. Selection groups, filter chips and copy feedback ----
  const boundControls = new WeakSet();
  function initChecks(group) {
    const all = group.querySelector("[data-rfs-all]");
    if (!all || boundControls.has(group)) return;
    boundControls.add(group);
    const children = Array.from(group.querySelectorAll('input[type="checkbox"]:not([data-rfs-all])'));
    const sync = () => {
      const total = children.filter(input => input.checked).length;
      all.checked = total > 0 && total === children.length;
      all.indeterminate = total > 0 && total < children.length;
    };
    group.addEventListener("change", event => {
      if (event.target === all) {
        for (const input of children) if (!input.disabled) input.checked = all.checked;
      }
      sync();
    });
    all.form?.addEventListener("reset", () => queueMicrotask(sync));
    sync();
  }

  function initPress(button) {
    if (boundControls.has(button)) return;
    boundControls.add(button);
    button.addEventListener("click", () => {
      button.setAttribute("aria-pressed", String(button.getAttribute("aria-pressed") !== "true"));
      button.dispatchEvent(new Event("change", { bubbles: true }));
    });
  }

  function initCopyText(button) {
    if (boundControls.has(button)) return;
    boundControls.add(button);
    const host = button.querySelector("[data-rfs-copy-label]");
    const label = host && reserveLabel(host, "[ok] Copied", "[x] Copy failed");
    const idle = label?.textContent;
    let timer;
    button.addEventListener("click", async () => {
      let copied = false;
      try {
        await navigator.clipboard.writeText(button.dataset.rfsCopyText);
        copied = true;
      } catch {
        // Clipboard access can be unavailable on file previews.
      }
      clearTimeout(timer);
      button.toggleAttribute("data-copied", copied);
      if (label) label.textContent = copied ? "[ok] Copied" : "[x] Copy failed";
      button.dispatchEvent(new CustomEvent("rfs:copy", { bubbles: true, detail: { copied } }));
      timer = setTimeout(() => {
        button.removeAttribute("data-copied");
        if (label) label.textContent = idle;
      }, 1800);
    });
  }

  // ---- 9. Public Init & Native Switch Fallback ----
  const initMotion = (root = document) => {
    if (!("switch" in HTMLInputElement.prototype)) {
      root.querySelectorAll('input[type="checkbox"][switch]').forEach((el) => {
        if (!el.hasAttribute("role")) el.setAttribute("role", "switch");
        el.setAttribute("data-switch-fallback", "");
      });
    }
    root.querySelectorAll("[data-rfs-radio-jump]").forEach(initRadioJump);
    root.querySelectorAll("[data-rfs-check-group]").forEach(initChecks);
    root.querySelectorAll("[data-rfs-chip]").forEach(initPress);
    root.querySelectorAll("[data-rfs-copy-text]").forEach(initCopyText);
    root.querySelectorAll("[data-rfs-segmented]").forEach(initSegmented);
    root.querySelectorAll("input[type='range'].rfs-fader, [data-rfs-fader]").forEach(initFader);
    root.querySelectorAll("[data-rfs-arm]").forEach(initArmedLatch);
    root.querySelectorAll("[data-rfs-led-ladder]").forEach(initLedLadder);
    root.querySelectorAll("progress:is(.rfs-progress, .rfs-progress-dmx, .rfs-progress-ring)").forEach(initProgress);
    root.querySelectorAll("[data-rfs-icon-click]").forEach(initIconClick);
  };

  window.RFS = Object.assign(window.RFS || {}, {
    initMotion,
    reserveLabel,
    setLadder,
    syncRing: syncProgress,
    getIconMotion,
    triggerIconMotion,
    stopIconMotion,
  });

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", () => initMotion(document));
  } else {
    initMotion(document);
  }
})();
