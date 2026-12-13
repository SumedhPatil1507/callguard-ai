/**
 * @file Deterministic, dependency-free scam-hook detector. This module performs
 * no DOM access, storage access, or network requests.
 * @module CallGuardDetector
 */
(function (root, factory) {
  "use strict";

  const detector = factory();
  if (typeof module === "object" && module && module.exports) module.exports = detector;
  if (root) root.CallGuardDetector = detector;
})(typeof globalThis !== "undefined" ? globalThis : this, function () {
  "use strict";

  /**
   * @typedef {Object} DetectorMatch
   * @property {string} category Stable category key for the detected tactic.
   * @property {string} tactic Human-readable tactic name.
   * @property {string} label Short signal label displayed in the results.
   * @property {string} matchedText Normalized phrase that triggered this signal.
   * @property {number} confidence Match confidence from 0 to 1.
   * @property {number} contribution Points contributed before score capping.
   * @property {string} reason Why this tactic can be risky.
   * @property {string} recommendedAction A calm, specific verification step.
   */
  /**
   * @typedef {Object} DetectorResult
   * @property {number} score Integer risk score from 0 to 100.
   * @property {string} tier One of EMPTY, Likely Safe, Caution, High Risk, or Scam Likely.
   * @property {string} label Human-readable verdict.
   * @property {string} summary Plain-English summary of the result.
   * @property {DetectorMatch[]} matches Detected tactics in stable rule order.
   * @property {string[]} actions Numbered safety actions.
   * @property {{inputLength:number, processedLength:number, wasTruncated:boolean, rulesVersion:string}} meta Input and rules metadata.
   */

  const MAX_INPUT_LENGTH = 8000;
  const RULES_VERSION = "stage-04.1";
  const CHANNELS = Object.freeze(["auto", "call", "whatsapp", "sms", "email"]);
  const TIERS = Object.freeze([
    { min: 71, name: "Scam Likely" },
    { min: 41, name: "High Risk" },
    { min: 21, name: "Caution" },
    { min: 0, name: "Likely Safe" }
  ]);

  // One contribution per category keeps repetition and overlapping phrasing
  // from inflating a score. Exact phrase matches take precedence over variants.
  const RULES = Object.freeze([
    Object.freeze({
      id: "authority-impersonation",
      category: "authority",
      weight: 30,
      label: "Authority or institution impersonation",
      tactic: "Authority or familiar-person impersonation",
      whyItMatters: "Scammers may borrow the names of officials or financial institutions to make demands feel compulsory.",
      recommendedAction: "End the conversation and contact the named organization or person using a trusted number you find independently.",
      exact: ["digital arrest", "डिजिटल अरेस्ट", "bank manager", "kyc department", "cyber cell", "cyber police", "central bureau of investigation", "customs", "magistrate", "police", "cbi", "rbi", "cbi notice", "सीबीआई नोटिस", "police notice", "पुलिस नोटिस", "थाना", "your son was arrested", "your daughter was arrested", "your grandson was arrested", "your son is in an accident", "your daughter is in an accident", "ceo needs the transfer now"],
      variants: ["cyber crime unit", "cybercrime unit", "reserve bank of india", "bank kyc team", "kyc verification team", "officer from the police", "calling from the bank", "pol ice", "team claiming to be from the bank", "delivery agent asks for payment", "courier company requests a fee", "package held by customs", "parcel held at customs", "parcel is held by customs", "package is held by customs", "thana se bol raha hoon", "thana se bol raha hu", "parcel ruka hai", "kyc update", "i am your son", "this is your daughter", "lost access to my phone", "my phone was stolen", "ceo requests a confidential transfer", "ceo needs a confidential transfer", "chief executive requests urgent payment", "executive office wire request"],
      fuzzyWords: ["digital", "arrest", "manager", "magistrate", "investigation", "cybercrime", "cybercell", "police", "executive", "customs", "courier"]
    }),
    Object.freeze({
      id: "urgency-deadline",
      category: "urgency",
      weight: 25,
      label: "Urgency or deadline pressure",
      tactic: "Coercive urgency or threat",
      whyItMatters: "Artificial deadlines and threats are used to stop people from checking a request calmly.",
      recommendedAction: "Pause and verify the deadline through a contact method you find independently.",
      exact: ["immediately", "urgent", "within 2 hours", "within 10 minutes", "within 24 hours", "last chance", "act now", "account blocked", "account suspended", "account band", "account band ho jayega", "खाता बंद", "arrest warrant", "final warning", "urgent action required", "pay now", "turant", "तुरंत", "अभी करो"],
      variants: ["right away", "without delay", "within the next hour", "within a few hours", "within two hours", "within twenty four hours", "within 2 hrs", "within 24 hrs", "expires today", "limited time", "you will be arrested", "account will be blocked", "account will be suspended", "before the police arrive", "the account will be closed today", "transfer the funds now", "needs the transfer now", "abhi karo", "aaj hi payment karo", "police ghar aa jayegi"],
      fuzzyWords: ["immediately", "urgent", "suspended", "blocked", "warrant", "chance", "warning", "expires", "deadline"]
    }),
    Object.freeze({
      id: "payment-credential-remote-access",
      category: "payment_or_access",
      weight: 25,
      label: "Payment or verification-code pressure",
      tactic: "Credential or payment request",
      whyItMatters: "A request to reveal a code, move money, or give device access can enable theft or account takeover.",
      recommendedAction: "Do not share codes or payment details. Verify any payment request with your bank using its official app or a saved number.",
      exact: ["one time password", "one time code", "otp", "cvv", "upi", "gift card", "transfer money", "send money", "bank transfer", "wire transfer", "verification fee", "security deposit", "release fee", "pin", "password"],
      variants: ["share your code", "tell me the code", "read out the code", "otp batao", "otp share karo", "ओटीपी बताओ", "यूपीआई पिन बताओ", "upi pin batao", "paise bhejo", "पैसे भेजो", "paisa bhejo", "request approve karo", "upi request accept karo", "receive karne ke liye pin dalo", "enter your card details", "move funds to a safe account", "make a test payment", "pay a release fee", "send the verification fee"],
      fuzzyWords: ["password", "transfer", "payment", "giftcard"]
    }),
    Object.freeze({
      id: "remote-access-link-pressure",
      category: "remote_access_or_link",
      weight: 21,
      label: "Remote-access or suspicious-link pressure",
      tactic: "Remote access, app installation, or link pressure",
      whyItMatters: "Unexpected links and remote-control apps can expose accounts, passwords, and device contents.",
      recommendedAction: "Do not open the link or install the app. Go to the organization’s official app or website yourself.",
      exact: ["anydesk", "teamviewer", "quicksupport", "remote access", "screen share", "share your screen", "click this link", "tap this link", "open this link", "verify through this link", "scan this qr code", "install this app", "download this app", "shortened link"],
      variants: ["install a remote support app", "share your screen", "screen share karo", "स्क्रीन शेयर करो", "screen share karna", "apk install karo", "एपीके इंस्टॉल करो", "install the apk", "link kholo", "लिंक खोलो", "click the link to verify", "open the secure link", "install any desk", "install team viewer", "use this link to verify your account"],
      fuzzyWords: ["anydesk", "teamviewer", "quicksupport", "remote"]
    }),
    Object.freeze({
      id: "secrecy-isolation",
      category: "secrecy",
      weight: 20,
      label: "Secrecy or isolation demand",
      tactic: "Secrecy or isolation demand",
      whyItMatters: "Scammers often isolate people from trusted family, bank staff, or other sources of advice.",
      recommendedAction: "End the call if you can, then speak with someone you trust before acting.",
      exact: ["don't tell anyone", "do not tell anyone", "keep this confidential", "stay on the line", "do not disconnect", "don't disconnect", "do not call the bank", "don't call the bank", "do not call your family", "don't call your family"],
      variants: ["keep this between us", "do not speak to anyone", "do not discuss this", "remain on the call", "stay on video call", "stay on the video call", "don't hang up", "do not hang up", "do not contact your bank", "do not tell your family", "don't tell family", "ghar walon ko mat batana", "घरवालों को मत बताना", "family ko mat batao", "call mat kaatna", "कॉल मत काटना", "video call par raho", "वीडियो कॉल पर रहो", "kisi ko mat batana", "do not call the saved number", "don't call the saved number", "do not call the number saved in your contacts", "don't call the number saved in your contacts", "do not tell finance", "keep the transfer confidential"],
      fuzzyWords: ["confidential", "disconnect", "anyone", "between", "family"]
    })
  ]);

  const HINDI_RULES = Object.freeze([
    Object.freeze({
      id: "hindi-authority",
      category: "authority",
      weight: 30,
      label: "Authority or institution impersonation",
      tactic: "Authority or familiar-person impersonation",
      whyItMatters: "Scammers may borrow the names of officials or financial institutions to make demands feel compulsory.",
      recommendedAction: "End the conversation and contact the named organization or person using a trusted number you find independently.",
      exact: ["सीबीआई नोटिस", "पुलिस नोटिस", "थाना", "डिजिटल अरेस्ट"],
      variants: [],
      fuzzyWords: []
    }),
    Object.freeze({
      id: "hindi-urgency",
      category: "urgency",
      weight: 25,
      label: "Urgency or deadline pressure",
      tactic: "Coercive urgency or threat",
      whyItMatters: "Artificial deadlines and threats are used to stop people from checking a request calmly.",
      recommendedAction: "Pause and verify the deadline through a contact method you find independently.",
      exact: ["खाता बंद", "खाता बंद हो जाएगा", "तुरंत", "अभी करो"],
      variants: [],
      fuzzyWords: []
    }),
    Object.freeze({
      id: "hindi-payment-credential",
      category: "payment_or_access",
      weight: 25,
      label: "Payment or verification-code pressure",
      tactic: "Credential or payment request",
      whyItMatters: "A request to reveal a code, move money, or give device access can enable theft or account takeover.",
      recommendedAction: "Do not share codes or payment details. Verify any payment request with your bank using its official app or a saved number.",
      exact: [],
      variants: ["ओटीपी बताओ", "ओटीपी साझा करो", "यूपीआई पिन बताओ", "पैसे भेजो"],
      fuzzyWords: []
    })
  ]);
  const RULE_SET = Object.freeze(RULES.concat(HINDI_RULES));

  const CHANNEL_RULES = Object.freeze([
    Object.freeze({
      id: "qr-payment-or-web-link",
      channels: ["call", "whatsapp", "sms", "email"],
      category: "qr_link",
      weight: 24,
      label: "Payment or web link in a QR code",
      tactic: "QR link verification",
      reason: "A QR code contains a payment address or web link that should be checked before opening or approving anything.",
      recommendedAction: "Do not approve a payment or enter information from the QR result. Verify the destination independently first.",
      detect: function (raw) {
        const payload = /QR code payload:\s*([^\r\n]+)/i.exec(raw);
        if (!payload) return "";
        const value = payload[1].trim();
        return /(?:upi:\/\/pay\b|https?:\/\/|www\.)/i.test(value) ? value.slice(0, 160) : "";
      }
    }),
    Object.freeze({
      id: "call-forwarding-code",
      channels: ["call"],
      category: "call_forwarding",
      weight: 32,
      label: "Call-forwarding code request",
      tactic: "Call forwarding or account takeover",
      reason: "A code such as *401# can redirect calls and expose account recovery or verification calls.",
      recommendedAction: "Do not dial the code. Contact your mobile operator through its official app or support number.",
      detect: function (raw, normalized) {
        if (/(?:never|don't|do not|avoid) (?:dial|type|enter|use)\b/.test(normalized)) return "";
        const code = /\*\s*401(?:\s*\*\s*\d+)?\s*#/i.exec(raw);
        if (code) return code[0].replace(/\s+/g, "");
        return /\b(?:dial|type|enter) (?:star )?401 (?:hash|number sign)\b/.test(normalized) ? "star 401 hash" : "";
      }
    }),
    Object.freeze({
      id: "sms-shortened-link",
      channels: ["sms"],
      category: "sms_short_link",
      weight: 23,
      label: "Shortened link with account pressure",
      tactic: "SMS link pressure",
      reason: "Short links hide their destination and can imitate bank, parcel, or account-verification pages.",
      recommendedAction: "Do not open the link. Visit the official app or type the known website address yourself.",
      detect: function (raw, normalized) {
        const link = /https?:\/\/(?:bit\.ly|tinyurl\.com|t\.co|goo\.gl|cutt\.ly|is\.gd|rb\.gy|ow\.ly)\/[a-z0-9_-]+/i.exec(raw);
        if (!link || !/(?:verify|account|kyc|otp|pay|payment|suspend|blocked|click|tap|open)/i.test(normalized)) return "";
        return link[0];
      }
    }),
    Object.freeze({
      id: "whatsapp-sender-lure",
      channels: ["whatsapp"],
      category: "unknown_sender_lure",
      weight: 22,
      label: "Unknown-sender or forwarded-message lure",
      tactic: "Unknown sender or forwarded lure",
      reason: "Fraud messages often use an unfamiliar number or forwarded alert to create false trust and urgency.",
      recommendedAction: "Confirm who sent it through a saved contact before replying, paying, or opening anything.",
      detect: function (_raw, normalized) {
        const senderLure = /\b(?:unknown number|unknown sender|unsaved number|new number|forwarded many times|forwarded as received|forwarded message)\b/.test(normalized);
        const riskyRequest = /\b(?:upi|otp|code|pin|kyc|pay|payment|transfer|paise bhejo|paisa bhejo|urgent|immediately|link|apk|account band)\b/.test(normalized);
        return senderLure && riskyRequest ? "unknown or forwarded sender" : "";
      }
    }),
    Object.freeze({
      id: "whatsapp-upi-collect-trap",
      channels: ["whatsapp"],
      category: "upi_collect_trap",
      weight: 29,
      label: "UPI collect or PIN trap",
      tactic: "Payment-request or UPI PIN trap",
      reason: "Approving a collect request or entering a UPI PIN authorizes money to leave your account; it is not needed to receive money.",
      recommendedAction: "Decline unexpected collect requests. Never enter or tell anyone your UPI PIN to receive money.",
      detect: function (_raw, normalized) {
        const mentionsUpi = /\bupi\b|यूपीआई/.test(normalized);
        const collectTrap = /\b(?:collect request|upi collect|payment request|request accept karo|request approve karo)\b/.test(normalized)
          && /\b(?:accept|approve|pay|enter|pin|batao|karo|dalo|daalo|receive|get money|paise bhejo)\b/.test(normalized);
        const pinTrap = /\b(?:pin|upi pin)\b.{0,40}\b(?:receive|get money|batao|share|tell|enter|dalo|daalo)\b/.test(normalized)
          || /\b(?:receive|get money)\b.{0,40}\b(?:upi pin|pin)\b/.test(normalized);
        return mentionsUpi && (collectTrap || pinTrap) ? "UPI collect request or PIN instruction" : "";
      }
    }),
    Object.freeze({
      id: "whatsapp-apk-request",
      channels: ["whatsapp"],
      category: "unsafe_app_install",
      weight: 27,
      label: "Unexpected APK or screen-sharing request",
      tactic: "Unsafe app installation or screen sharing",
      reason: "An unexpected APK or screen-sharing request can expose messages, credentials, and control of the device.",
      recommendedAction: "Do not install the APK or share your screen. Use only apps from your device's official app store.",
      detect: function (raw, normalized) {
        const apk = /\.apk(?:\b|$)/i.exec(raw);
        const install = /\b(?:install|open|download|tap|click|send|forward|खोलो|इंस्टॉल)\b/.test(normalized);
        const screenShare = /\b(?:screen share|share your screen|screen share karo|screen share karna)\b/.test(normalized);
        if (apk && install) return apk[0];
        return screenShare && /\b(?:verify|kyc|account|bank|support|batao|karo)\b/.test(normalized) ? "screen sharing request" : "";
      }
    }),
    Object.freeze({
      id: "email-invoice-spoof",
      channels: ["email"],
      category: "invoice_domain_spoof",
      weight: 30,
      label: "Invoice or sender-domain pressure",
      tactic: "Spoofed invoice or sender-domain pressure",
      reason: "A lookalike sender domain or changed payment instructions paired with invoice urgency can divert a legitimate payment.",
      recommendedAction: "Do not reply or use bank details in the email. Confirm the invoice with a known contact using a separate channel.",
      detect: function (_raw, normalized) {
        const invoice = /\b(?:invoice|bill|purchase order)\b/.test(normalized);
        const domainOrPaymentChange = /\b(?:lookalike domain|look alike domain|misspelled domain|different sender domain|reply to domain|reply-to domain|domain mismatch|bank details changed|updated bank details|payment details changed|new bank account|updated wire instructions)\b/.test(normalized);
        const pressure = /\b(?:urgent|immediately|pay now|overdue|due today|within \d+ hours|account suspended|aaj hi|abhi)\b/.test(normalized);
        return invoice && domainOrPaymentChange && pressure
          ? "urgent invoice with changed or suspicious sender/payment details"
          : "";
      }
    }),
    Object.freeze({
      id: "call-video-control",
      channels: ["call"],
      category: "call_control",
      weight: 22,
      label: "Pressure to stay on a call or video",
      tactic: "Call isolation or control",
      reason: "Pressure to stay on a call or video can prevent you from checking the story with someone you trust.",
      recommendedAction: "End the call and contact a trusted person or organization using a number you find independently.",
      detect: function (_raw, normalized) {
        return /\b(?:stay on (?:the )?video call|keep (?:the )?video call (?:open|on)|don't hang up|do not hang up|don't end the call|do not end the call|video call par raho|call mat kaatna)\b/.test(normalized)
          ? "stay on video call or do not hang up" : "";
      }
    }),
    Object.freeze({
      id: "sextortion-threat",
      channels: ["call", "whatsapp"],
      category: "sexual_coercion",
      weight: 35,
      label: "Threat to expose private images or video",
      tactic: "Blackmail or sextortion threat",
      reason: "Threats to publish private images or video to demand money or more images are coercive blackmail.",
      recommendedAction: "Do not pay or send more images. Save the messages if safe, block/report the sender, and seek help from someone you trust.",
      detect: function (_raw, normalized) {
        const media = /\b(?:photos?|pictures?|images?|video|recording)\b/.test(normalized);
        const exposure = /\b(?:leak|publish|post|share|send|show|expose|viral)\b/.test(normalized);
        const demand = /\b(?:pay|payment|money|crypto|bitcoin|upi|send more|more photos|more pictures|otherwise|or i will|or else|unless)\b/.test(normalized);
        const explicitBlackmail = /\b(?:blackmail|sextortion)\b/.test(normalized) && (media || demand);
        const threat = media && exposure && demand;
        return explicitBlackmail || threat ? "threat to expose private images or video for a demand" : "";
      }
    })
  ]);

  const CONFUSABLES = Object.freeze({
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "х": "x", "у": "y", "і": "i", "ј": "j", "к": "k", "м": "m", "т": "t", "в": "b", "н": "h",
    "α": "a", "β": "b", "ε": "e", "ι": "i", "κ": "k", "μ": "m", "ν": "v", "ο": "o", "ρ": "p", "τ": "t", "υ": "y", "χ": "x"
  });
  const CONFUSABLE_PATTERN = new RegExp("[" + Object.keys(CONFUSABLES).join("") + "]", "g");
  const LEET = Object.freeze({ "0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t" });
  const COMPACT_PHRASES = Object.create(null);
  const FUZZY_VARIANTS = Object.create(null);
  const PHRASE_PATTERNS = Object.create(null);
  const LETTERS = "abcdefghijklmnopqrstuvwxyz";

  function compilePhrasePattern(phrases) {
    if (!phrases.length) return new RegExp("(?!)", "gu");
    const alternatives = phrases.slice().sort(function (left, right) { return right.length - left.length; }).map(function (phrase) {
      return phrase.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    });
    return new RegExp("(^|[^\\p{L}\\p{M}\\p{N}_])(" + alternatives.join("|") + ")(?=$|[^\\p{L}\\p{M}\\p{N}_])", "gu");
  }

  RULE_SET.forEach(function (rule) {
    const variants = Object.create(null);
    rule.exact.concat(rule.variants).forEach(function (phrase) {
      const compact = phrase.replace(/[^a-z0-9]/g, "");
      if (compact.length >= 3) COMPACT_PHRASES[compact] = phrase;
    });
    rule.fuzzyWords.forEach(function (word) {
      for (let index = 0; index < word.length; index += 1) {
        const deleted = word.slice(0, index) + word.slice(index + 1);
        if (deleted.length >= 5) variants[deleted] = true;

        for (let letterIndex = 0; letterIndex < LETTERS.length; letterIndex += 1) {
          const letter = LETTERS.charAt(letterIndex);
          const substituted = word.slice(0, index) + letter + word.slice(index + 1);
          if (substituted !== word && substituted.length >= 5) variants[substituted] = true;
          const inserted = word.slice(0, index) + letter + word.slice(index);
          if (inserted.length >= 5) variants[inserted] = true;
        }

        if (index + 1 < word.length) {
          const transposed = word.slice(0, index) + word.charAt(index + 1) + word.charAt(index) + word.slice(index + 2);
          if (transposed !== word && transposed.length >= 5) variants[transposed] = true;
        }
      }
      for (let letterIndex = 0; letterIndex < LETTERS.length; letterIndex += 1) {
        variants[word + LETTERS.charAt(letterIndex)] = true;
      }
    });
    FUZZY_VARIANTS[rule.id] = variants;
    PHRASE_PATTERNS[rule.id] = {
      exact: compilePhrasePattern(rule.exact),
      variants: compilePhrasePattern(rule.variants)
    };
  });

  /** @param {string} input Already bounded text. @returns {string} Normalized matching text. */
  function normalizeText(input) {
    const bounded = input.slice(0, MAX_INPUT_LENGTH);
    let text;
    if (/[^\x00-\x7F]/.test(bounded)) {
      text = bounded
        .normalize("NFKC")
        .toLowerCase()
        .replace(/[\u2018\u2019\u02BC]/g, "'")
        .replace(/[\u200B-\u200D\u2060\uFEFF\u00AD\uFE0E\uFE0F]/g, "")
        .replace(CONFUSABLE_PATTERN, function (character) { return CONFUSABLES[character] || character; });
    } else {
      text = bounded.toLowerCase();
    }

    // Turn obfuscated letter-by-letter words back into known hook phrases only.
    text = text.replace(/(^|[^a-z0-9])([a-z](?:[.-][a-z]){1,20})(?=$|[^a-z0-9])/g, function (_whole, prefix, letters) {
      const compact = letters.replace(/[.-]/g, "");
      return prefix + (COMPACT_PHRASES[compact] || compact);
    });
    text = text.replace(/\b[a-z](?:[\s.-]+[a-z]){2,}\b/g, function (letters) {
      const compact = letters.replace(/[\s.-]/g, "");
      return COMPACT_PHRASES[compact] || letters;
    });

    // Leetspeak substitutions apply only inside mixed letter/digit tokens, so
    // numeric deadlines such as "within 24 hours" retain their meaning.
    text = text.replace(/[\p{L}\p{N}]+/gu, function (token) {
      if (!/[a-z]/i.test(token) || !/\d/.test(token)) return token;
      return token.replace(/[013457]/g, function (digit) { return LEET[digit]; });
    });

    return text
      .replace(/[\u{1F000}-\u{1FAFF}\u{2600}-\u{27BF}]/gu, " ")
      .replace(/[.!?;:\n\r]+/g, " | ")
      .replace(/[^\p{L}\p{M}\p{N}'_|]+/gu, " ")
      .replace(/\s+/g, " ")
      .trim()
      .replace(/\b[a-z](?:\s+[a-z]){2,}\b/g, function (letters) {
        const compact = letters.replace(/\s/g, "");
        return COMPACT_PHRASES[compact] || letters;
      })
      .replace(/\s+/g, " ")
      .trim();
  }

  function getClause(text, position) {
    const left = text.lastIndexOf("|", position);
    const right = text.indexOf("|", position);
    const start = left === -1 ? 0 : left + 1;
    const end = right === -1 ? text.length : right;
    return { text: text.slice(start, end).trim(), start: start };
  }

  function isEducationalClause(clause) {
    return /\b(?:this|that|it) (?:is|looks like|sounds like) (?:a )?(?:scam|fraud|warning)\b/.test(clause)
      || /\b(?:example|sample) (?:of|message for) (?:a )?(?:scam|fraud)\b/.test(clause)
      || /\b(?:how to spot|how to recognize|beware of|scam alert|fraud alert|warning about|scam warning)\b/.test(clause)
      || /\bscammers? (?:(?:may|might|often|sometimes) )?(?:say|ask|claim|request|tell|use)\b/.test(clause)
      || /\b(?:reporting|describing|discussing) (?:a )?(?:scam|fraud)\b/.test(clause)
      || /\b(?:what is|how does|is this) (?:a )?(?:digital arrest|otp|upi|bank kyc|scam|fraud)\b/.test(clause);
  }

  function isProtectiveContext(text, position, rule) {
    const clauseInfo = getClause(text, position);
    const clause = clauseInfo.text;
    const localPosition = position - clauseInfo.start;
    const before = clause.slice(0, localPosition);

    if (isEducationalClause(clause)) return true;
    if (clauseInfo.start > 0) {
      const previousEnd = clauseInfo.start - 1;
      const previousStart = text.lastIndexOf("|", previousEnd - 1) + 1;
      if (isEducationalClause(text.slice(previousStart, previousEnd).trim())) return true;
    }

    if (rule.category === "payment_or_access") {
      if (/\b(?:never|don't|dont|do not|shouldn't|should not) (?:ever )?(?:share|give|reveal|send|provide|enter|install|transfer|pay|click)(?: [\p{L}\p{N}'_-]+){0,5}(?: |$)/u.test(before)) return true;
      if (/\b(?:will|would|should|does) (?:never|not) (?:ask|request|need|require)(?: [\p{L}\p{N}'_-]+){0,5}(?: |$)/u.test(before)) return true;
      if (/\b(?:banks?|police|officials?|government|real support teams?) (?:do not|don't|dont|never|won't) (?:ask|request|need|require)(?: [\p{L}\p{N}'_-]+){0,6}\b/.test(clause)) return true;
    }
    if (rule.category === "authority" && (/\b(?:will|would|does|do) (?:never|not) (?:ask|call|contact|arrest|demand)(?: [\p{L}\p{N}'_-]+){0,5}(?: |$)/u.test(clause) || /\b(?:won't|wouldn't|doesn't|don't) (?:ask|call|contact|arrest|demand)(?: [\p{L}\p{N}'_-]+){0,5}(?: |$)/u.test(clause))) return true;
    if (rule.category === "authority" && /\b(?:lost access to my phone|my phone was stolen)\b/.test(clause) && !/\b(?:accident|arrest|transfer|send money|upi|otp|urgent|stay on the line|do not call|don't call)\b/.test(text)) return true;
    if (rule.category === "remote_access_or_link") {
      if (/\b(?:never|don't|dont|do not|shouldn't|should not) (?:ever )?(?:click|open|tap|scan|install|download|share)(?: [\p{L}\p{N}'_-]+){0,6}(?: |$)/u.test(before)) return true;
      if (/\b(?:track|tracking|view|check)\b[^|]{0,50}\b(?:delivery|order|parcel)\b/.test(clause) && !/\b(?:urgent|immediately|otp|payment|pay|transfer|blocked|suspended|arrest)\b/.test(clause)) return true;
    }
    if (rule.category === "urgency") {
      if (/\bnot urgent\b/.test(clause) || /\bno need to (?:act|respond|worry|rush)\b/.test(clause) || /\b(?:account|card|service) (?:is )?not (?:blocked|suspended|locked)\b/.test(clause) || /\b(?:no|not a|isn't a|is not a) (?:current )?(?:arrest warrant|deadline|urgency)\b/.test(clause)) return true;
      if (/\b(?:delivery|appointment|pickup|reservation|meeting)\b/.test(clause) && !/\b(?:arrest|warrant|suspend(?:ed|ion)?|blocked|otp|payment|pay|transfer|account|immediately|act now|final warning)\b/.test(clause)) return true;
    }
    return false;
  }

  function findPhraseMatch(text, pattern, confidence, rule) {
    pattern.lastIndex = 0;
    let match;
    while ((match = pattern.exec(text)) !== null) {
      const position = match.index + match[1].length;
      const phrase = match[2];
      if (!isProtectiveContext(text, position, rule)) {
        return { phrase: phrase, position: position, confidence: confidence };
      }
      pattern.lastIndex = position + 1;
    }
    return null;
  }

  function findFuzzyMatch(text, rule) {
    const tokenPattern = /[\p{L}\p{N}'_]+/gu;
    const variants = FUZZY_VARIANTS[rule.id];
    let tokenMatch;
    while ((tokenMatch = tokenPattern.exec(text)) !== null) {
      const token = tokenMatch[0];
      if (token.length < 5 || !variants[token] || token === "policy") continue;
      if (isProtectiveContext(text, tokenMatch.index, rule)) continue;
      return { phrase: token, position: tokenMatch.index, confidence: 0.6 };
    }
    return null;
  }

  function normalizeChannel(channel) {
    return typeof channel === "string" && CHANNELS.indexOf(channel.toLowerCase()) !== -1
      ? channel.toLowerCase()
      : "auto";
  }

  function findChannelMatch(rule, rawText, normalized, channel) {
    if (channel !== "auto" && rule.channels.indexOf(channel) === -1) return null;
    if (/^(?:scam warning|fraud alert|never|don't|dont|do not|avoid|beware)\b/.test(normalized)) return null;
    const phrase = rule.detect(rawText, normalized);
    if (!phrase) return null;
    return { phrase: phrase, confidence: 1 };
  }

  function actionsFor(tier) {
    if (tier === "Scam Likely") {
      return [
        "1. Hang up now if you are on a call. Stop replying, clicking links, or following instructions from the caller.",
        "2. Never share an OTP, PIN, CVV, or password. Do not install AnyDesk or TeamViewer or share your screen for an unexpected caller.",
        "3. Call your bank or relative using a trusted saved number, or contact the organization through its official app or website.",
        "4. If you already sent money or shared a code or device access, contact your bank immediately and ask someone you trust to stay with you."
      ];
    }
    if (tier === "High Risk") {
      return [
        "1. Pause and end the call if you are being rushed or told to keep it secret.",
        "2. Never share an OTP, PIN, CVV, or password, and do not install a remote-access app at a caller's request.",
        "3. Call your bank or relative using a trusted saved number before sending money or sharing information.",
        "4. Ask someone you trust to review the request with you."
      ];
    }
    if (tier === "Caution") {
      return [
        "1. Take a moment before replying or tapping anything.",
        "2. Check the request through a contact method you find independently, especially before sharing information or money.",
        "3. Ask a trusted person if anything feels unusual."
      ];
    }
    return [
      "1. No strong hooks from this starter check were found; that does not prove the message is genuine.",
      "2. Verify unexpected requests independently before sharing personal details, codes, or money."
    ];
  }

  function neutralResult(wasTruncated, inputLength, channel) {
    const summary = "Paste a message to check for common scam warning signs. Leave out passwords, payment details, and other private information.";
    const actions = [
      "1. Paste the message here, leaving out personal details.",
      "2. If someone is pressuring you right now, pause and contact the organization using a number you find independently."
    ];
    return {
      score: 0,
      tier: "EMPTY",
      label: "Add a message to check",
      summary: summary,
      matches: [],
      actions: actions,
      meta: { inputLength: inputLength, processedLength: 0, wasTruncated: wasTruncated, rulesVersion: RULES_VERSION, channel: channel },
    };
  }

  function tierFor(score) {
    for (let index = 0; index < TIERS.length; index += 1) {
      if (score >= TIERS[index].min) return TIERS[index].name;
    }
    return "Likely Safe";
  }

  /**
   * Analyze untrusted text with fixed weighted rules. Non-string values are
   * treated as empty input; strings longer than 8,000 UTF-16 code units are
   * bounded before normalization.
   *
   * @param {unknown} input Message text or a speech transcript.
   * @param {string} [channel="auto"] One of auto, call, whatsapp, sms, or email.
   * @returns {DetectorResult} Deterministic verdict, tactic explanations,
   *   numbered next steps, and truncation metadata.
   */
  function analyze(input, requestedChannel) {
    const channel = normalizeChannel(requestedChannel);
    if (typeof input !== "string") return neutralResult(false, 0, channel);

    const wasTruncated = input.length > MAX_INPUT_LENGTH;
    const boundedInput = input.slice(0, MAX_INPUT_LENGTH);
    if (!boundedInput.trim()) return neutralResult(wasTruncated, input.length, channel);

    const normalized = normalizeText(boundedInput);
    const matches = [];
    let score = 0;

    for (let ruleIndex = 0; ruleIndex < RULE_SET.length; ruleIndex += 1) {
      const rule = RULE_SET[ruleIndex];
      let selected = findPhraseMatch(normalized, PHRASE_PATTERNS[rule.id].exact, 1.0, rule);
      if (!selected) selected = findPhraseMatch(normalized, PHRASE_PATTERNS[rule.id].variants, 0.6, rule);
      if (!selected) selected = findFuzzyMatch(normalized, rule);

      if (selected) {
        const contribution = Math.round(rule.weight * selected.confidence);
        score += contribution;
        matches.push({
          category: rule.category,
          tactic: rule.tactic,
          label: rule.label,
          matchedText: selected.phrase,
          confidence: selected.confidence,
          contribution: contribution,
          reason: rule.whyItMatters,
          whyItMatters: rule.whyItMatters,
          recommendedAction: rule.recommendedAction
        });
      }
    }

    for (let ruleIndex = 0; ruleIndex < CHANNEL_RULES.length; ruleIndex += 1) {
      const rule = CHANNEL_RULES[ruleIndex];
      const selected = findChannelMatch(rule, boundedInput, normalized, channel);
      if (!selected) continue;
      const contribution = rule.weight;
      score += contribution;
      matches.push({
        category: rule.category,
        tactic: rule.tactic,
        label: rule.label,
        matchedText: selected.phrase,
        confidence: selected.confidence,
        contribution: contribution,
        reason: rule.reason,
        whyItMatters: rule.reason,
        recommendedAction: rule.recommendedAction
      });
    }

    score = Math.max(0, Math.min(100, score));
    const tier = tierFor(score);
    const summary = matches.length
      ? "Possible pressure signs: " + matches.map(function (match) { return match.label; }).join("; ") + ". Verify independently before acting."
      : "No strong hooks from this starter check were found. Scams can still look ordinary, so verify unexpected requests independently.";
    const actions = actionsFor(tier);

    return {
      score: score,
      tier: tier,
      label: tier,
      summary: summary,
      matches: matches,
      actions: actions,
      meta: {
        inputLength: input.length,
        processedLength: boundedInput.length,
        wasTruncated: wasTruncated,
        rulesVersion: RULES_VERSION,
        channel: channel
      }
    };
  }

  // Warm the bounded normalization and token paths once so the first pasted
  // message avoids a cold-start latency spike on slower mobile devices.
  analyze("Routine message received. No action is needed at this time.");

  return Object.freeze({ analyze: analyze, maxInputLength: MAX_INPUT_LENGTH, channels: CHANNELS });
});
