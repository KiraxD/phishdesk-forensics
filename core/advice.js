// core/advice.js
// Take out the sentences that warn the reader, before the rules look for asks.
//
// "Never share your OTP" and "share your OTP" contain the same words, and the
// first one is printed at the bottom of almost every genuine bank message. A
// rule that cannot tell them apart punishes the senders who do the right thing.

const SECRET = "(?:otp|one[- ]time (?:code|password|pin)|password|passcode|pin|cvv|card (?:number|details)|bank details|verification code|security code|credentials)";

// The negation has to govern the verb: "do not share", "we never ask you to".
const WARN = new RegExp(
  "\\b(?:never|do not|don['\u2019]?t|will not|won['\u2019]?t|not to|does not|doesn['\u2019]?t)\\b[^.!?,;]{0,30}\\b(?:share|disclose|reveal|ask|asks|request|requests|give|send|provide|enter)\\b[^.!?]{0,90}\\b" + SECRET + "\\b",
  "i"
);
const WARN_BACK = new RegExp(
  "\\b" + SECRET + "\\b[^.!?,;]{0,40}\\b(?:never|do not|don['\u2019]?t|should not|must not)\\b[^.!?,;]{0,20}\\b(?:share|disclose|reveal|be shared)\\b|" +
  "\\b" + SECRET + "\\b[^.!?]{0,40}\\b(?:kisi|kisiko)\\b[^.!?]{0,30}\\b(?:na|mat|nahi|nahin)\\b|" +
  "(?:ओटीपी|पिन|पासवर्ड|otp)[^.!?।]{0,60}(?:साझा|शेयर|बताएं|बताएँ|बताये)[^.!?।]{0,10}(?:न|ना|नहीं|मत)",
  "i"
);
// "If you do not share the OTP your account closes" is a threat, not advice.
const CONDITIONAL = /\b(?:if|unless|until|otherwise|failure|agar|warna)\b|अगर|वरना/i;

// A courier's own hand-over code: the message gives the code and says to read it
// to the person at the door. Nobody is being asked to send a secret anywhere.
const HANDOVER = /\b(?:share|give|tell|show)\b[^.!?]{0,25}\b(?:otp|code|pin)\b[^.!?]{0,12}\b\d{3,8}\b[^.!?]{0,40}\b(?:agent|driver|partner|executive|captain|courier|rider|delivery)\b|\b(?:otp|code|pin)\b[^.!?]{0,12}\b\d{3,8}\b[^.!?]{0,60}\b(?:agent|driver|partner|executive|captain|rider|delivery)\b/i;

/** The same text without its safety advice. */
export function withoutAdvice(text) {
  return String(text || "")
    .split(/(?<=[.!?।])\s+|\n{2,}/)
    .filter((s) => {
      if (HANDOVER.test(s) && !/\b(?:call|reply|whatsapp|http)/i.test(s)) return false;
      if (CONDITIONAL.test(s)) return true;
      return !(WARN.test(s) || WARN_BACK.test(s));
    })
    .join(" \n\n");
}
