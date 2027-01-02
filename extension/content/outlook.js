// content/outlook.js
// Same job as gmail.js for Outlook on the web. Outlook's DOM is less stable
// than Gmail's, so every lookup has fallbacks and the script does nothing at
// all when it cannot confidently find a message.
//
// What it reads: the sender line, the subject, the message body (text and HTML)
// and the anchors inside the body. Nothing else.

(() => {
  const STATE = { key: null, handle: null };

  function visible(el) {
    if (!el) return false;
    const r = el.getBoundingClientRect();
    return r.width > 40 && r.height > 20;
  }

  function findBody() {
    const selectors = [
      '[data-testid="MessageBody"]',
      'div[role="main"] .allowTextSelection',
      'div[role="main"] [id^="UniqueMessageBody"]',
      'div[role="main"] [class*="messageBody"]',
    ];
    for (const sel of selectors) {
      const nodes = Array.from(document.querySelectorAll(sel));
      for (let i = nodes.length - 1; i >= 0; i--) {
        if (visible(nodes[i])) return nodes[i];
      }
    }
    return null;
  }

  function senderOf(body) {
    const pane = body.closest('div[role="main"]') || document;
    const candidates = [
      '[data-testid="MessageHeader"] [title*="@"]',
      '[data-testid="message-header"] [title*="@"]',
      'a[href^="mailto:"]',
      'span[title*="@"]',
    ];
    for (const sel of candidates) {
      const node = pane.querySelector(sel);
      if (!node) continue;
      const email = (node.getAttribute("title") || node.textContent || "").trim();
      if (!email.includes("@")) continue;
      // Prefer a nearby display name when Outlook renders one.
      const headerScope = node.closest('[data-testid="MessageHeader"]') || node.parentElement;
      const nameNode = headerScope ? headerScope.querySelector('[class*="displayName"], [data-testid*="displayName"]') : null;
      const display = nameNode ? nameNode.textContent.trim() : "";
      return { from: display ? `"${display}" <${email}>` : email, display };
    }
    return { from: "", display: "" };
  }

  function subjectOf() {
    const candidates = [
      '[data-testid="MessageHeader"] [role="heading"]',
      'div[role="main"] h1',
      'div[role="main"] h2',
      '[data-testid="subject"]',
    ];
    for (const sel of candidates) {
      const node = document.querySelector(sel);
      if (node && node.textContent.trim()) return node.textContent.trim();
    }
    return "";
  }

  function payloadFor(body) {
    const sender = senderOf(body);
    return {
      from: sender.from,
      subject: subjectOf(),
      text: body.innerText || "",
      html: body.innerHTML || "",
      source: "outlook",
    };
  }

  const keyOf = (p) => [p.from, p.subject, (p.text || "").slice(0, 160)].join("\u0000");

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
        },
      });
    }
    STATE.handle.loading("Checking this message with PhishDesk…");

    const result = await analyze(payload);
    if (key !== STATE.key) return;
    if (result && result.ok) STATE.handle.update(result);
    else STATE.handle.error(result?.error);
  }

  let timer = null;
  const schedule = () => {
    clearTimeout(timer);
    timer = setTimeout(scan, 700);
  };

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
    window.addEventListener("hashchange", schedule);
    window.addEventListener("popstate", schedule);
    schedule();
  }

  if (document.body) boot();
  else window.addEventListener("DOMContentLoaded", boot, { once: true });
})();
