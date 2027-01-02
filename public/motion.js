// motion.js — PhishDesk's interaction layer.
//
// Ten interactions, all built on transform and opacity only, all with a static
// path when the device asks for reduced motion, and none of them between a
// click and its result:
//
//   1. skeleton handoff      skeletonVerdictHtml + freezeSkeleton + crossfadeIn
//   2. tab pill glide        installPill
//   3. liquid heart          liquidButton
//   4. shared element        openSheet (morph from the tapped card)
//   5. velocity tilt         tilt
//   6. haptic detents        rollNumber({ detents })
//   7. number roll           rollNumber
//   8. stack recede          openSheet (background scales to .92 and dims)
//   9. hold to confirm       holdToConfirm
//  10. button to progress    startButtonProgress + finishButtonProgress

const mq = window.matchMedia("(prefers-reduced-motion: reduce)");
export const reduced = () => mq.matches;
export const nextFrame = () => new Promise((r) => requestAnimationFrame(() => requestAnimationFrame(r)));
export const haptic = (ms = 8) => {
  try {
    if (navigator.vibrate) navigator.vibrate(ms);
  } catch {}
};
const clamp = (n, a, b) => Math.min(b, Math.max(a, n));

// Called by paint() after every render: keeps the shared bits in sync.
export function afterPaint() {
  installPill();
}

/* ---------- 2. tab pill glide ---------- */
let lastPill = null;
export function installPill() {
  const nav = document.querySelector(".nav");
  if (!nav) {
    lastPill = null;
    return;
  }
  let pill = nav.querySelector(".nav-pill");
  if (!pill) {
    pill = document.createElement("span");
    pill.className = "nav-pill";
    pill.setAttribute("aria-hidden", "true");
    nav.appendChild(pill);
  }
  const active = nav.querySelector("button.active");
  if (!active) {
    pill.style.opacity = "0";
    return;
  }
  const x = active.offsetLeft + 8;
  const w = Math.max(14, active.offsetWidth - 16);
  if (lastPill && !reduced()) {
    // Start where the pill was on the previous screen, then glide.
    pill.style.transition = "none";
    pill.style.transform = `translateX(${lastPill.x}px)`;
    pill.style.width = `${lastPill.w}px`;
    void pill.offsetWidth;
    pill.style.transition = "";
  }
  pill.style.opacity = "1";
  pill.style.transform = `translateX(${x}px)`;
  pill.style.width = `${w}px`;
  lastPill = { x, w };
  if (nav.scrollWidth > nav.clientWidth + 2) {
    const target = active.offsetLeft - (nav.clientWidth - active.offsetWidth) / 2;
    nav.scrollTo({ left: Math.max(0, target), behavior: reduced() ? "auto" : "smooth" });
  }
}

/* ---------- 7. number roll (and 6. haptic detents) ---------- */
// Only the digits that changed roll. Digits that stay the same are static, so
// the eye is not asked to re-read a number it already knows.
export function rollNumber(el, from, to, { duration = 420, detents = null } = {}) {
  if (!el) return;
  const toStr = String(to ?? 0);
  const fromNum = Number(from ?? 0);
  const fromStr = String(fromNum).padStart(toStr.length, "0");
  el.textContent = "";
  el.classList.add("num-roll");
  // The digits are a stack of 0-9 per column, so the accessible value is the
  // number itself, not every glyph the column contains.
  const sr = document.createElement("span");
  sr.className = "sr-only";
  sr.textContent = toStr;
  if (reduced() || !Number.isFinite(Number(to))) {
    el.textContent = toStr;
    return;
  }
  const rolling = [];
  for (let i = 0; i < toStr.length; i++) {
    const ch = toStr[i];
    if (!/\d/.test(ch)) {
      const s = document.createElement("span");
      s.className = "num-static";
      s.textContent = ch;
      el.appendChild(s);
      continue;
    }
    const cell = document.createElement("span");
    cell.className = "dig";
    cell.setAttribute("aria-hidden", "true");
    const col = document.createElement("span");
    col.className = "dig-col";
    for (let d = 0; d <= 9; d++) {
      const line = document.createElement("span");
      line.textContent = String(d);
      col.appendChild(line);
    }
    cell.appendChild(col);
    el.appendChild(cell);
    const start = Number(fromStr[i]) || 0;
    const end = Number(ch);
    col.style.transition = "none";
    col.style.transform = `translateY(${-start}em)`;
    if (start !== end) rolling.push({ col, end });
  }
  void el.offsetWidth; // commit the start position before rolling
  for (const r of rolling) {
    r.col.style.transition = "";
    r.col.style.transform = `translateY(${-r.end}em)`;
  }
  el.appendChild(sr);
  if (detents && detents.length && rolling.length && Number(to) !== fromNum) {
    const lo = Math.min(fromNum, Number(to));
    const hi = Math.max(fromNum, Number(to));
    for (const band of detents) {
      if (band > lo && band <= hi) {
        const t = Math.round(duration * Math.abs((band - fromNum) / (Number(to) - fromNum)));
        setTimeout(() => haptic(8), clamp(t, 0, duration));
      }
    }
  }
}

/* ---------- 5. velocity tilt ---------- */
// The card leans with the speed of the pointer, not its position, then springs
// back when the pointer leaves. Touch works the same way through pointer events.
export function tilt(el, { max = 5 } = {}) {
  if (!el || reduced()) return () => {};
  let raf = 0;
  let lastT = 0;
  let lastX = 0;
  let lastY = 0;
  let engaged = false;
  const apply = () => {
    raf = 0;
  };
  const onMove = (e) => {
    const now = performance.now();
    if (!engaged) {
      engaged = true;
      lastT = now;
      lastX = e.clientX;
      lastY = e.clientY;
      return;
    }
    const dt = Math.max(8, now - lastT);
    const vx = (e.clientX - lastX) / dt;
    const vy = (e.clientY - lastY) / dt;
    lastT = now;
    lastX = e.clientX;
    lastY = e.clientY;
    if (raf) return;
    raf = requestAnimationFrame(() => {
      raf = 0;
      el.style.transition = "transform .09s linear";
      el.style.transform = `perspective(900px) rotateX(${clamp(-vy * 120, -max, max).toFixed(2)}deg) rotateY(${clamp(vx * 120, -max, max).toFixed(2)}deg)`;
    });
  };
  const reset = () => {
    if (raf) cancelAnimationFrame(raf);
    raf = 0;
    engaged = false;
    el.style.transition = "transform .62s cubic-bezier(.22,1.2,.36,1)";
    el.style.transform = "perspective(900px) rotateX(0deg) rotateY(0deg)";
  };
  el.addEventListener("pointermove", onMove);
  el.addEventListener("pointerleave", reset);
  el.addEventListener("pointerup", reset);
  el.addEventListener("pointercancel", reset);
  return reset;
}

/* ---------- 3. liquid heart ---------- */
// One soft bounce as the fill rises from the bottom. The fill is a pseudo
// element; the button's own state is carried by aria-pressed.
export function liquidButton(btn, onToggle) {
  if (!btn) return;
  const paint = (on) => {
    btn.setAttribute("aria-pressed", on ? "true" : "false");
    btn.classList.toggle("filled", on);
  };
  paint(btn.getAttribute("aria-pressed") === "true");
  btn.addEventListener("click", () => {
    const next = btn.getAttribute("aria-pressed") !== "true";
    btn.classList.remove("pour");
    void btn.offsetWidth;
    paint(next);
    if (next && !reduced()) btn.classList.add("pour");
    haptic(12);
    onToggle?.(next);
  });
}

/* ---------- 9. hold to confirm ---------- */
// A destructive control only fires after a full one-second hold; releasing
// early cancels. Keyboard holds work the same way.
export function holdToConfirm(btn, onConfirm, { ms = 1000 } = {}) {
  if (!btn) return;
  let timer = null;
  let raf = 0;
  let start = 0;
  let fill = btn.querySelector(".hold-fill");
  if (!fill) {
    fill = document.createElement("span");
    fill.className = "hold-fill";
    fill.setAttribute("aria-hidden", "true");
    btn.appendChild(fill);
  }
  const stop = (fire) => {
    if (timer === null && !fire) return;
    clearTimeout(timer);
    timer = null;
    if (raf) cancelAnimationFrame(raf);
    raf = 0;
    btn.classList.remove("holding");
    fill.style.transform = "scaleX(0)";
    btn.setAttribute("aria-describedby", "");
    if (fire) {
      haptic(16);
      onConfirm?.();
    }
  };
  const begin = (e) => {
    if (timer !== null) return;
    if (e && e.type === "pointerdown") e.preventDefault();
    start = performance.now();
    btn.classList.add("holding");
    const tick = () => {
      const p = clamp((performance.now() - start) / ms, 0, 1);
      fill.style.transform = `scaleX(${p})`;
      if (p < 1) raf = requestAnimationFrame(tick);
    };
    tick();
    timer = setTimeout(() => stop(true), ms);
  };
  btn.addEventListener("pointerdown", begin);
  btn.addEventListener("pointerup", () => stop(false));
  btn.addEventListener("pointerleave", () => stop(false));
  btn.addEventListener("pointercancel", () => stop(false));
  btn.addEventListener("keydown", (e) => {
    if ((e.key === " " || e.key === "Enter") && !e.repeat) {
      e.preventDefault();
      begin(e);
    }
  });
  btn.addEventListener("keyup", (e) => {
    if (e.key === " " || e.key === "Enter") stop(false);
  });
  btn.addEventListener("blur", () => stop(false));
}

/* ---------- 10. button to progress ---------- */
export function startButtonProgress(btn) {
  if (!btn) return;
  btn.classList.add("busy");
  btn.classList.remove("done");
  btn.setAttribute("aria-busy", "true");
  const label = btn.querySelector("span");
  if (label) {
    if (!label.dataset.label) label.dataset.label = label.textContent;
    label.textContent = "Checking";
  }
  const icon = btn.querySelector(":scope > svg");
  if (icon) icon.classList.add("btn-icon-out");
  if (!btn.querySelector(".btn-arc")) {
    const arc = document.createElement("span");
    arc.className = "btn-arc";
    arc.setAttribute("aria-hidden", "true");
    btn.appendChild(arc);
  }
}

export function finishButtonProgress(btn) {
  if (!btn) return;
  btn.classList.remove("busy");
  btn.classList.add("done");
  btn.removeAttribute("aria-busy");
  const label = btn.querySelector("span");
  if (label && label.dataset.label) label.textContent = "Checked";
  const arc = btn.querySelector(".btn-arc");
  if (arc) arc.remove();
  if (!btn.querySelector(".btn-check")) {
    btn.insertAdjacentHTML("beforeend", `<svg class="btn-check" viewBox="0 0 24 24" aria-hidden="true"><path d="M4.5 12.6l4.7 4.7L19.6 6.9"/></svg>`);
  }
}

export function resetButtonProgress(btn) {
  if (!btn) return;
  btn.classList.remove("busy", "done");
  btn.removeAttribute("aria-busy");
  const label = btn.querySelector("span");
  if (label && label.dataset.label) label.textContent = label.dataset.label;
  btn.querySelector(".btn-arc")?.remove();
  btn.querySelector(".btn-check")?.remove();
  btn.querySelector(".btn-icon-out")?.classList.remove("btn-icon-out");
}

/* ---------- 1. skeleton handoff ---------- */
// The skeleton is the verdict screen's own shape: hero block, scale, then the
// finding rows. It never has to measure the real content, so it cannot shift it.
export function skeletonVerdictHtml() {
  const bar = (w, h = 12) => `<span class="sk-bar" style="width:${w};height:${h}px"></span>`;
  const finding = `
    <div class="sk-find">
      <span class="sk-dot"></span>
      <div class="sk-lines">${bar("62%")}${bar("92%", 10)}${bar("48%", 10)}</div>
    </div>`;
  return `
    <div class="hero-card sk">
      <div class="sk-hero">
        ${bar("72%", 66)}
        ${bar("58%", 20)}
        ${bar("94%", 14)}
        <div class="sk-scale">${bar("100%", 5)}</div>
        <div class="sk-scale-labels">${bar("14%", 9)}${bar("16%", 9)}${bar("14%", 9)}</div>
      </div>
    </div>
    <div class="card sk">
      <div class="sk-sec">${bar("26%", 14)}</div>
      ${finding}${finding}${finding}
    </div>
    <div class="card sk">
      <div class="sk-sec">${bar("22%", 14)}</div>
      ${bar("88%", 11)}${bar("74%", 11)}${bar("81%", 11)}
    </div>`;
}

// Lift the skeleton out of the flow so the real screen can paint underneath it,
// then fade the skeleton out over the top: a crossfade, not a cut.
export function freezeSkeleton() {
  const shell = document.querySelector(".shell");
  if (!shell) return null;
  const overlay = document.createElement("div");
  overlay.className = "handoff";
  const clone = shell.cloneNode(true);
  clone.querySelectorAll(".nav-pill").forEach((n) => n.remove());
  overlay.appendChild(clone);
  document.body.appendChild(overlay);
  return overlay;
}

export function crossfadeIn(overlay, ms = 200) {
  const shell = document.querySelector(".shell");
  if (shell && !reduced()) {
    shell.classList.add("fade-in");
    setTimeout(() => shell.classList.remove("fade-in"), ms + 60);
  }
  if (!overlay) return;
  if (reduced()) {
    overlay.remove();
    return;
  }
  overlay.style.transition = `opacity ${ms}ms ease`;
  requestAnimationFrame(() => {
    overlay.style.opacity = "0";
    setTimeout(() => overlay.remove(), ms + 60);
  });
}

/* ---------- 4 + 8. shared element sheet over a receding stack ---------- */
let openState = null;

export function openSheet({ fromEl = null, titleHtml = "Detail", html = "", onMount = null } = {}) {
  closeSheet(true);
  const shell = document.querySelector(".shell");
  const scrim = document.createElement("div");
  scrim.className = "sheet-scrim";
  const sheet = document.createElement("div");
  sheet.className = "sheet";
  sheet.setAttribute("role", "dialog");
  sheet.setAttribute("aria-modal", "true");
  sheet.setAttribute("aria-label", String(titleHtml).replace(/<[^>]+>/g, ""));
  sheet.innerHTML = `<div class="sheet-head"><span class="sheet-title">${titleHtml}</span><button class="sheet-x" type="button">Close</button></div><div class="sheet-body">${html}</div>`;
  document.body.append(scrim, sheet);
  document.body.classList.add("sheet-open");
  if (shell) shell.classList.add("recede");

  let ghost = null;
  if (fromEl && !reduced()) {
    const r = fromEl.getBoundingClientRect();
    ghost = fromEl.cloneNode(true);
    ghost.classList.add("morph-ghost");
    Object.assign(ghost.style, {
      position: "fixed",
      left: `${r.left}px`,
      top: `${r.top}px`,
      width: `${r.width}px`,
      height: `${r.height}px`,
      margin: "0",
      zIndex: "82",
    });
    document.body.appendChild(ghost);
  }

  requestAnimationFrame(() => {
    scrim.classList.add("on");
    sheet.classList.add("in");
    if (ghost && fromEl) {
      const from = fromEl.getBoundingClientRect();
      const to = sheet.getBoundingClientRect();
      ghost.style.transformOrigin = "top left";
      ghost.style.transition = "transform .3s cubic-bezier(.2,.8,.2,1), opacity .24s ease";
      ghost.style.transform = `translate(${to.left - from.left}px, ${to.top - from.top}px) scale(${to.width / Math.max(1, from.width)}, ${to.height / Math.max(1, from.height)})`;
      ghost.style.opacity = "0";
      setTimeout(() => ghost?.remove(), 340);
    }
  });

  const onKey = (e) => {
    if (e.key === "Escape") {
      e.preventDefault();
      closeSheet();
    }
  };
  const close = () => closeSheet();
  scrim.addEventListener("click", close);
  sheet.querySelector(".sheet-x")?.addEventListener("click", close);
  document.addEventListener("keydown", onKey);

  openState = { sheet, scrim, onKey, opener: fromEl };
  onMount?.(sheet);
  sheet.querySelector(".sheet-x")?.focus({ preventScroll: true });
  return close;
}

export function closeSheet(instant = false) {
  if (!openState) return;
  const { sheet, scrim, onKey, opener } = openState;
  openState = null;
  document.removeEventListener("keydown", onKey);
  document.body.classList.remove("sheet-open");
  document.querySelector(".shell")?.classList.remove("recede");
  const done = () => {
    sheet.remove();
    scrim.remove();
    if (opener && document.contains(opener)) opener.focus({ preventScroll: true });
  };
  if (instant || reduced()) {
    done();
    return;
  }
  sheet.classList.remove("in");
  scrim.classList.remove("on");
  setTimeout(done, 280);
}

export const sheetOpen = () => !!openState;
