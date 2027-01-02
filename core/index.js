// Barrel for hosts that need the whole engine from one entry point: the Android
// app bundles this file, the browser imports the modules it needs directly.
export { analyze } from "./analyzer.js";
export { parseEmail } from "./parser.js";
export { extractLinks, registrableDomain, classifyHost } from "./links.js";
export { extractAttachments } from "./attachments.js";
export { buildAuthSummary } from "./auth.js";
export { detectScams } from "./scams.js";
export { defang, defangHost, refang } from "./defang.js";
export { detectHomoglyph, punycodeToUnicode } from "./homoglyph.js";
export { buildIOCs, iocsToCsv } from "./ioc.js";
export { readQr } from "./qr.js";
export { buildComplaint, checkUtr, factsFromReport } from "./complaint.js";
export { extractImages, htmlToText } from "./mime.js";
export { buildSummary, narrate } from "./summary.js";
export { SAMPLES, getSample } from "./samples.js";
export { analyzeTransport, receivedTime } from "./transport.js";
export { analyzeContent } from "./content.js";
export { matchKnownBad, KNOWN_BAD, mergeLists } from "./knownbad.js";
export { evaluateHistory, updateRecord, newRecord, senderKey, findPrior } from "./history.js";
export { BRANDS, FREE_MAIL, isFreeMail, freeMailProvider, isBrandDomain, brandForHost, brandsInText } from "./brands.js";
export { classifyIp, isRiskyTld, tldOf, hostShape, RISKY_TLDS } from "./netrep.js";
