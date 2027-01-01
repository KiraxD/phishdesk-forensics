// content/banner.js
// The banner itself, shared by both mail clients. Everything is built with DOM
// calls and textContent, never innerHTML, because the strings come from an
// email someone else wrote.

(() => {
  if (window.PhishDeskBanner) return;

  const VERDICT_TEXT = {
    phishing: "Likely phishing",
    suspicious: "Suspicious",
    clean: "Looks safe",
  };

  function el(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text != null) node.textContent = text;
    return node;
  }

  function authLine(auth) {
    if (!auth) return "";
    if (!auth.known) return "SPF, DKIM and DMARC not visible in this view";
    const mark = (v) => {
      const s = String(v || "none");
      return s === "pass" ? "pass" : s === "none" ? "not present" : s;
    };
    return `SPF ${mark(auth.spf)} · DKIM ${mark(auth.dkim)} · DMARC ${mark(auth.dmarc)}`;
  }

  /**
   * Mount a banner before an element.
   * @param {Element} anchor element the banner should precede
   * @param {{onDismiss?:Function}} [opts]
   * @returns {{root:Element, loading:Function, error:Function, update:Function, remove:Function}}
   */
  function mount(anchor, opts = {}) {
    const root = el("div", "pd-banner pd-loading");
    root.setAttribute("data-phishdesk", "1");
    root.setAttribute("role", "status");
    root.appendChild(el("div", "pd-verdict", "Checking this message with PhishDesk…"));

    if (anchor && anchor.parentElement) anchor.parentElement.insertBefore(root, anchor);

    const clear = () => {
      while (root.firstChild) root.removeChild(root.firstChild);
    };

    function header(verdictText, auth, reportUrl) {
      const top = el("div", "pd-top");
      top.appendChild(el("span", "pd-verdict", verdictText));
      const a = authLine(auth);
      if (a) top.appendChild(el("span", "pd-auth", a));
      if (reportUrl) {
        const link = el("a", "pd-report", "Full report");
        link.href = reportUrl;
        link.target = "_blank";
        link.rel = "noopener noreferrer";
        top.appendChild(link);
      }
      const dismiss = el("button", "pd-dismiss", "×");
      dismiss.type = "button";
      dismiss.title = "Hide this banner";
      dismiss.addEventListener("click", () => {
        root.remove();
        if (opts.onDismiss) opts.onDismiss();
      });
      top.appendChild(dismiss);
      return top;
    }

    function footer(reportUrl) {
      const foot = el("div", "pd-foot");
      foot.appendChild(
        document.createTextNode(
          "Checked in this tab. Only the sender, subject and message body were sent to PhishDesk"
        )
      );
      if (reportUrl) {
        foot.appendChild(document.createTextNode(" — "));
        const a = el("a", "", "open the full report");
        a.href = reportUrl;
        a.target = "_blank";
        a.rel = "noopener noreferrer";
        foot.appendChild(a);
      }
      foot.appendChild(document.createTextNode("."));
      return foot;
    }

    return {
      root,
      loading(message) {
        clear();
        root.className = "pd-banner pd-loading";
        root.appendChild(el("div", "pd-verdict", message || "Checking this message with PhishDesk…"));
      },
      error(message) {
        clear();
        root.className = "pd-banner pd-error";
        root.appendChild(el("div", "pd-verdict", "PhishDesk could not check this message"));
        root.appendChild(el("div", "pd-foot", message || "The PhishDesk endpoint did not answer."));
      },
      update(data) {
        const verdict = data.verdict || "suspicious";
        const pct = data.confidence != null ? ` · ${data.confidence}%` : "";
        clear();
        root.className = `pd-banner pd-${verdict}`;
        root.appendChild(
          header(`${VERDICT_TEXT[verdict] || "Suspicious"}${pct}`, data.auth, data.reportUrl)
        );

        const reasons = (data.reasons || []).slice(0, 3);
        if (reasons.length) {
          const list = el("ul", "pd-reasons");
          for (const r of reasons) list.appendChild(el("li", "", r.title));
          root.appendChild(list);
        } else if (verdict === "clean") {
          const list = el("ul", "pd-reasons");
          list.appendChild(el("li", "", "No forgery, lookalike or malware indicators were found."));
          root.appendChild(list);
        }
        root.appendChild(footer(data.reportUrl));
      },
      remove() {
        root.remove();
      },
    };
  }

  window.PhishDeskBanner = { mount };
})();
