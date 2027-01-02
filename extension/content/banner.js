// content/banner.js
// The banner itself, shared by both mail clients. Everything is built with DOM
// calls and textContent, never innerHTML, because the strings come from an
// email someone else wrote.

(() => {
  if (window.PhishDeskBanner) return;

  const VERDICT_TEXT = {
    phishing: "Likely scam",
    suspicious: "Suspicious",
    clean: "Nothing suspicious found",
  };

  function el(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text != null) node.textContent = text;
    return node;
  }

  // The PhishDesk mark, built with DOM calls like everything else here.
  function logo() {
    const NS = "http://www.w3.org/2000/svg";
    const svg = document.createElementNS(NS, "svg");
    svg.setAttribute("viewBox", "4 4 50 56");
    svg.setAttribute("class", "pd-logo");
    svg.setAttribute("role", "img");
    svg.setAttribute("aria-label", "PhishDesk");
    const line = document.createElementNS(NS, "path");
    line.setAttribute("d", "M28 47V10.5H37.5A11.9 11.9 0 0 1 37.5 34.3H28M28 46.5V47A8 8 0 0 1 12 47");
    line.setAttribute("fill", "none");
    line.setAttribute("stroke", "currentColor");
    line.setAttribute("stroke-width", "8");
    line.setAttribute("stroke-linejoin", "round");
    const barb = document.createElementNS(NS, "path");
    barb.setAttribute("d", "M8 47.4V34.5L21.5 44.4L16 44.8V47.4Z");
    barb.setAttribute("fill", "currentColor");
    svg.append(line, barb);
    return svg;
  }

  function authLine(auth) {
    if (!auth) return "";
    if (!auth.known) return "SPF, DKIM and DMARC not visible in this view";
    const mark = (v) => {
      const s = String(v || "none");
      return s === "pass" ? "pass" : s === "none" ? "not present" : s;
    };
    return `SPF ${mark(auth.spf)}, DKIM ${mark(auth.dkim)}, DMARC ${mark(auth.dmarc)}`;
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
      top.appendChild(logo());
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
          "Checked inside this browser. Nothing was uploaded"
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
        root.appendChild(el("div", "pd-foot", message || "Reload the page and open the message again."));
      },
      update(data) {
        const verdict = data.verdict || "suspicious";
        const pct = data.confidence != null ? `, ${data.confidence}% sure` : "";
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
