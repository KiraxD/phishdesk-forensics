// content/gmail.js
// Watches Gmail for the message that is open in the reading pane and keeps one
// PhishDesk banner above its body.
//
// What it reads, and nothing else: the sender line, the subject, the message
// body (text and HTML), and the anchors inside the body. It never touches the
// mailbox list, other threads, contacts, attachments or credentials.

(() => {
  const STATE = { key: null, handle: null, anchor: null };

  function visible(el) {
    if (!el) return false;
    const r = el.getBoundingClientRect();
    return r.width > 40 && r.height > 20;
  }

  /** The open message's body element, or null. */
  function findBody() {
    // Gmail's message body. A conversation can hold several; the open one is
    // the last visible body in the reading pane.
    const bodies = Array.from(document.querySelectorAll("div.a3s"));
    for (let i = bodies.length - 1; i >= 0; i--) {
      if (visible(bodies[i])) return bodies[i];
    }
    return null;
  }

  function senderOf(body) {
    const scope = body.closest("div.adn.ads") || body.closest("div.nH.if") || body.parentElement;
    if (!scope) return { from: "", display: "" };
    const node =
      scope.querySelector("span.gD[email]") ||
      scope.querySelector("[email][data-hovercard-id]") ||
      scope.querySelector("[email]");
    if (!node) return { from: "", display: "" };
    const email = node.getAttribute("email") || node.getAttribute("data-hovercard-id") || "";
    const display = node.getAttribute("name") || node.textContent || "";
    return {
      from: email ? (display ? `"${display.trim()}" <${email.trim()}>` : email.trim()) : "",
      display: display.trim(),
    };
  }

  function subjectOf() {
    const h = document.querySelector("h2.hP") || document.querySelector("h2[data-thread-perm-id]");
    return h ? h.textContent.trim() : "";
  }

  function payloadFor(body) {
    const sender = senderOf(body);
    return {
      from: sender.from,
      subject: subjectOf(),
      text: body.innerText || "",
      html: body.innerHTML || "",
      source: "gmail",
    };
  }

  function keyOf(p) {
    return [p.from, p.subject, (p.text || "").slice(0, 160)].join("\u0000");
  }

  function analyze(payload) {
    return new Promise((resolve) => {
      try {
        chrome.runtime.sendMessage({ type: "phishdesk:analyze", payload }, (res) => {
          if (chrome.runtime.lastError) resolve({ ok: false, error: chrome.runtime.lastError.message });
          else resolve(res || { ok: false, error: "No answer from the extension background" });
        });
      } catch (e) {
        resolve({ ok: false, error: e.message });
      }
    });
  }

  async function scan() {
    const body = findBody();
    if (!body) return;

    const payload = payloadFor(body);
    // A message with neither sender nor subject nor text is not worth a request.
    if (!payload.from && !payload.subject && !(payload.text || "").trim()) return;

    const key = keyOf(payload);
    if (key === STATE.key) return;
    STATE.key = key;

    // One banner at a time, directly above the message it is about.
    if (!STATE.handle || STATE.handle.root.nextElementSibling !== body) {
      STATE.handle?.remove();
      STATE.handle = window.PhishDeskBanner.mount(body, {
        onDismiss() {
          STATE.handle = null;
          // Keep the key so a dismissed banner does not come straight back.
        },
      });
    }
    STATE.handle.loading("Checking this message with PhishDesk…");

    const result = await analyze(payload);
    if (key !== STATE.key) return; // the user moved on while we waited
    if (result && result.ok) STATE.handle.update(result);
    else STATE.handle.error(result?.error);
  }

  let timer = null;
  function schedule() {
    clearTimeout(timer);
    timer = setTimeout(scan, 700);
  }

  const observer = new MutationObserver((records) => {
    for (const rec of records) {
      const target = rec.target;
      if (target instanceof Element && target.closest("[data-phishdesk]")) continue;
      schedule();
      return;
    }
  });

  function boot() {
    observer.observe(document.body, { childList: true, subtree: true });
    // Gmail routes inside one document, so a hash/pushState change also means a
    // new message may be open.
    window.addEventListener("hashchange", schedule);
    schedule();
  }

  if (document.body) boot();
  else window.addEventListener("DOMContentLoaded", boot, { once: true });
})();
