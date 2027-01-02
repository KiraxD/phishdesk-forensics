// lib/attachments.js
// Pull attachment filenames out of a raw MIME message and flag dangerous ones.
// Pragmatic scan (no full MIME tree build): we look for filename=/name= across
// Content-Disposition and Content-Type lines, plus any Content-Type we can map.

import { decodeEncodedWords } from "./parser.js";

const EXECUTABLE_EXT = new Set([
  "exe", "scr", "com", "pif", "bat", "cmd", "msi", "msp", "vbs", "vbe", "js",
  "jse", "wsf", "wsh", "ps1", "jar", "hta", "cpl", "dll", "lnk", "reg", "app",
  "apk", "deb", "dmg", "iso", "img", "gadget", "msc", "sh", "run",
]);

// Extensions that are "document-like" and commonly spoofed as the first half of
// a double extension, e.g. invoice.pdf.exe
const DOCUMENT_EXT = new Set([
  "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "txt", "csv", "rtf",
  "jpg", "jpeg", "png", "gif", "zip", "rar", "7z", "html", "htm", "xml", "json",
]);

// A web page in an attachment opens a fake login from the reader's own disk, where
// no link checker looks. A .mobileconfig hands over control of an iPhone.
const PAGE_EXT = new Set(["html", "htm", "shtml", "xhtml", "mht", "svg"]);
const PROFILE_EXT = new Set(["mobileconfig"]);

const MACRO_EXT = new Set(["docm", "xlsm", "pptm", "dotm", "xlsb"]);

// Declared content type -> the extensions it can legitimately carry.
const TYPE_FAMILY = {
  "application/pdf": ["pdf"],
  "image/jpeg": ["jpg", "jpeg"],
  "image/png": ["png"],
  "text/plain": ["txt", "csv", "log"],
  "text/html": ["html", "htm"],
  "text/csv": ["csv"],
  "application/zip": ["zip"],
  "application/msword": ["doc"],
  "application/vnd.openxmlformats-officedocument.wordprocessingml.document": ["docx"],
  "application/vnd.ms-excel": ["xls"],
  "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet": ["xlsx"],
  "application/vnd.ms-powerpoint": ["ppt"],
  "application/vnd.openxmlformats-officedocument.presentationml.presentation": ["pptx"],
};

function typeMatchesExtension(contentType, ext) {
  const family = TYPE_FAMILY[(contentType || "").toLowerCase()];
  if (!family) return true; // unknown type: say nothing rather than guess
  if (!ext) return true;
  return family.includes(ext.toLowerCase());
}

function classifyFilename(name) {
  const flags = [];
  const clean = name.trim().replace(/^["']|["']$/g, "");
  const parts = clean.toLowerCase().split(".");
  const ext = parts.length > 1 ? parts[parts.length - 1] : "";

  if (EXECUTABLE_EXT.has(ext)) flags.push("executable");
  if (MACRO_EXT.has(ext)) flags.push("macro-enabled");
  if (PAGE_EXT.has(ext)) flags.push("web-page");
  if (PROFILE_EXT.has(ext)) flags.push("device-profile");

  // double extension: second-to-last is a document ext and last is executable,
  // or there are >=2 "extension-looking" trailing parts with a risky final one.
  if (parts.length >= 3) {
    const prev = parts[parts.length - 2];
    if (DOCUMENT_EXT.has(prev) && (EXECUTABLE_EXT.has(ext) || MACRO_EXT.has(ext))) {
      flags.push("double-extension");
    }
  }
  // RLO / unicode spoofing of extension
  if (/\u202e|\u202b|\u200f/.test(clean)) flags.push("rtl-override");

  return { name: clean, ext, flags };
}

/**
 * Scan a raw email for attachment declarations.
 * Returns array of { name, ext, flags, contentType, line, rawLine }.
 */
export function extractAttachments(parsed) {
  const raw = parsed.raw;
  const lines = parsed.rawLines;
  const found = [];
  const seen = new Set();

  // Unfold MIME part headers by scanning line by line but joining folded lines.
  // We look at every line for Content-Disposition / Content-Type with name/filename.
  let i = 0;
  while (i < lines.length) {
    let text = lines[i];
    const startLine = i + 1;
    // join folded continuation
    let j = i + 1;
    while (j < lines.length && /^[ \t]/.test(lines[j])) {
      text += " " + lines[j].replace(/^[ \t]+/, "");
      j++;
    }

    const low = text.toLowerCase();
    if (low.startsWith("content-disposition:") || low.startsWith("content-type:")) {
      const fnMatch =
        text.match(/filename\*?=\s*("([^"]*)"|'[^']*'|[^\s;]+)/i) ||
        text.match(/\bname\s*=\s*("([^"]*)"|'[^']*'|[^\s;]+)/i);
      const isAttachment =
        low.startsWith("content-disposition:") && /attachment|inline\s*;.*filename/i.test(text);
      if (fnMatch) {
        let fn = (fnMatch[2] ?? fnMatch[1] ?? "").replace(/^["']|["']$/g, "");
        fn = decodeEncodedWords(fn).replace(/^.*''/, ""); // strip RFC2231 charset'lang'
        try { fn = decodeURIComponent(fn); } catch {}
        const ctMatch = text.match(/content-type:\s*([^\s;]+)/i);
        const key = fn.toLowerCase();
        if (fn && !seen.has(key)) {
          seen.add(key);
          const c = classifyFilename(fn);
          const declared = ctMatch ? ctMatch[1].toLowerCase() : "";
          if (declared && !typeMatchesExtension(declared, c.ext)) c.flags.push("type-mismatch");
          found.push({
            ...c,
            contentType: ctMatch ? ctMatch[1].toLowerCase() : "",
            isAttachment: isAttachment || !!fnMatch,
            line: startLine,
            rawLine: lines[startLine - 1],
          });
        }
      }
    }
    i = j > i ? j : i + 1;
  }

  return found;
}

export { EXECUTABLE_EXT, DOCUMENT_EXT, MACRO_EXT };
