/**
 * @file Deterministic, dependency-free scam-hook detector. This module performs
 * no DOM access, storage access, or network requests.
 * @module CallGuardDetector
 */
(function (root, factory) {
  "use strict";

  const linkInspector = typeof module === "object" && module && module.exports
    ? require("./link-inspector.js")
    : root && root.CallGuardLinkInspector;
  const detector = factory(linkInspector);
  if (typeof module === "object" && module && module.exports) module.exports = detector;
  if (root) root.CallGuardDetector = detector;
})(typeof globalThis !== "undefined" ? globalThis : this, function (linkInspector) {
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
   * @property {string} tier One of EMPTY, No known signs found, Caution, High Risk, or Scam Likely.
   * @property {string} label Human-readable verdict.
   * @property {string} summary Plain-English summary of the result.
   * @property {DetectorMatch[]} matches Detected tactics in stable rule order.
   * @property {string[]} actions Numbered safety actions.
   * @property {{inputLength:number, processedLength:number, wasTruncated:boolean, rulesVersion:string}} meta Input and rules metadata.
   */

  const MAX_INPUT_LENGTH = 8000;
  const RULES_VERSION = "stage-05.3";
  const CHANNELS = Object.freeze(["auto", "call", "whatsapp", "sms", "email"]);
  const TIERS = Object.freeze([
    { min: 71, name: "Scam Likely" },
    { min: 41, name: "High Risk" },
    { min: 21, name: "Caution" },
    { min: 0, name: "No known signs found" }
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
  const seenRulePhrases = new Set();
  RULES.forEach(function (rule) {
    rule.exact.concat(rule.variants).forEach(function (phrase) { seenRulePhrases.add(phrase.toLowerCase().replace(/\s+/g, " ").trim()); });
  });
  const DEDUPED_HINDI_RULES = HINDI_RULES.map(function (rule) {
    const uniquePhrases = function (phrases) {
      return phrases.filter(function (phrase) {
        const key = phrase.toLowerCase().replace(/\s+/g, " ").trim();
        if (seenRulePhrases.has(key)) return false;
        seenRulePhrases.add(key);
        return true;
      });
    };
    return Object.freeze(Object.assign({}, rule, { exact: uniquePhrases(rule.exact), variants: uniquePhrases(rule.variants) }));
  });
  const RULE_SET = Object.freeze(RULES.concat(DEDUPED_HINDI_RULES));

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
        if (/(?:never|don't|do not|avoid) (?:dial|type|enter|use)\b/.test(normalized)
          && !hasUnnegatedAction(normalized, /\b(?:dial|type|enter|use)\b/gu)
          && !PRESSURE_PATTERN.test(normalized) && !THREAT_PATTERN.test(normalized)) return "";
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
        const activeRequest = hasUnnegatedAction(normalized, /\b(?:accept|approve|pay|enter|share|tell|send)\b/gu);
        return mentionsUpi && activeRequest && (collectTrap || pinTrap) ? "UPI collect request or PIN instruction" : "";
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
        return /\b(?:stay on (?:the )?(?:video call|line|call)|remain connected|keep (?:the )?video call (?:open|on)|don't hang up|do not hang up|don't end (?:the )?(?:call|video)|do not end (?:the )?(?:call|video)|stay in the room|video call par raho|call mat kaatna)\b/.test(normalized)
          ? "stay on video call or do not hang up" : "";
      }
    }),
    Object.freeze({
      id: "sextortion-threat",
      channels: ["call", "whatsapp", "sms"],
      category: "sexual_coercion",
      weight: 35,
      label: "Threat to expose private images or video",
      tactic: "Blackmail or sextortion threat",
      reason: "Threats to publish private images or video to demand money or more images are coercive blackmail.",
      recommendedAction: "Do not pay or send more images. Save the messages if safe, block/report the sender, and seek help from someone you trust.",
      detect: function (_raw, normalized) {
        const media = /\b(?:photos?|pictures?|images?|video|recording|private clip)\b/.test(normalized);
        const exposure = /\b(?:leak|publish|posting|post|show|expose|viral|send to (?:your )?(?:contacts|workplace|family))\b/.test(normalized)
          || /\b(?:share|send)\b.{0,30}\b(?:photos?|pictures?|images?|video|recording|it|them)\b/.test(normalized);
        const demand = /\b(?:pay|payment|money|dollars?|crypto|bitcoin|upi|gift codes?|gift cards?|voucher|send more|more photos|more pictures|otherwise|or i will|or else|unless|before midnight|stop (?:the )?publication)\b/.test(normalized);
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
  const FUZZY_CANDIDATES = Object.create(null);
  const PHRASE_PATTERNS = Object.create(null);
  const FUZZY_SAFE_WORDS = new Set(["polite", "change", "custom", "remove"]);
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
    Object.keys(variants).forEach(function (variant) { FUZZY_CANDIDATES[variant] = true; });
    const hints = Object.create(null);
    rule.exact.concat(rule.variants).forEach(function (phrase) {
      const phraseTokens = phrase.toLowerCase().match(/[\p{L}\p{M}\p{N}]+/gu);
      if (phraseTokens && phraseTokens.length) hints[phraseTokens[phraseTokens.length - 1]] = true;
    });
    PHRASE_PATTERNS[rule.id] = {
      exact: compilePhrasePattern(rule.exact),
      variants: compilePhrasePattern(rule.variants),
      hints: hints,
      hintTokens: Object.keys(hints)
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
    if (/[a-z]/i.test(text)) {
      text = text.replace(/[\p{L}\p{N}]+/gu, function (token) {
        if (!/[a-z]/i.test(token) || !/\d/.test(token)) return token;
        return token.replace(/[013457]/g, function (digit) { return LEET[digit]; });
      });
    }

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
    const rawStart = left === -1 ? 0 : left + 1;
    const end = right === -1 ? text.length : right;
    const rawClause = text.slice(rawStart, end);
    const leadingWhitespace = rawClause.length - rawClause.trimStart().length;
    return { text: rawClause.trim(), start: rawStart + leadingWhitespace };
  }

  function isEducationalClause(clause) {
    const educational = /\b(?:this|that|it) (?:is|looks like|sounds like) (?:a )?(?:scam|fraud|warning)\b/.test(clause)
      || /\b(?:example|sample) (?:of|message for) (?:a )?(?:scam|fraud)\b/.test(clause)
      || /\b(?:how to spot|how to recognize|warning about)\b/.test(clause)
      || /\bscammers? (?:(?:may|might|often|sometimes) )?(?:say|ask|claim|request|tell|use)\b/.test(clause)
      || /\b(?:reporting|describing|discussing) (?:a )?(?:scam|fraud|sextortion|blackmail)\b/.test(clause)
      || /\b(?:what is|how does|is this) (?:a )?(?:digital arrest|otp|upi|bank kyc|scam|fraud|sextortion|blackmail)\b/.test(clause);
    // Educational context is a passive explanation only. Any active demand or
    // pressure in the same clause remains eligible for scoring.
    return educational && !ACTION_DEMAND_PATTERN.test(clause) && !PRESSURE_PATTERN.test(clause) && !THREAT_PATTERN.test(clause);
  }

  function hasUnnegatedAction(text, actionPattern) {
    const scanner = new RegExp(actionPattern.source, actionPattern.flags.indexOf("g") === -1 ? actionPattern.flags + "g" : actionPattern.flags);
    let match;
    while ((match = scanner.exec(text)) !== null) {
      const before = text.slice(Math.max(0, match.index - 90), match.index);
      const directlyNegated = /\b(?:never|don't|dont|do not|shouldn't|should not|must not|avoid)\s+(?:ever\s+)?$/u.test(before);
      const lastNegation = Math.max.apply(null, [
        before.lastIndexOf("never"), before.lastIndexOf("don't"), before.lastIndexOf("dont"), before.lastIndexOf("do not"),
        before.lastIndexOf("shouldn't"), before.lastIndexOf("should not"), before.lastIndexOf("must not"), before.lastIndexOf("avoid")
      ]);
      const lastPolarityShift = Math.max(before.lastIndexOf(" but "), before.lastIndexOf(" instead "), before.lastIndexOf(" however "), before.lastIndexOf(" yet "));
      const coordinatedNegation = lastNegation > lastPolarityShift
        && /\b(?:never|don't|dont|do not|shouldn't|should not|must not|avoid)\s+(?:share|send|give|read|tell|reveal|provide|enter|type|transfer|move|pay|approve|accept|install|download|open|click|tap|scan|connect|grant|verify|confirm|submit|buy|call|dial|stay|remain|keep)\b[^.!?]{0,55}\b(?:or|and)\s*$/u.test(before);
      const insideNegatedRequest = /\b(?:never|don't|dont|do not|shouldn't|should not|must not)\s+ask\b.{0,45}\bto\s+$/u.test(before)
        || /\b(?:police|banks?|officials?|government|real support teams?)\b.{0,60}\b(?:will never|would never|do not|don't|dont|won't|wouldn't)\b.{0,55}\b(?:ask|request|tell|call)\b.{0,35}\bto\s+$/u.test(before);
      if (!directlyNegated && !coordinatedNegation && !insideNegatedRequest) return true;
      scanner.lastIndex = match.index + 1;
    }
    return false;
  }

  function isDefensiveOnlyClause(clause) {
    if (!DEFENSIVE_PATTERN.test(clause) || PRESSURE_PATTERN.test(clause) || THREAT_PATTERN.test(clause)) return false;
    const actionPattern = /\b(?:share|send|give|read|tell|reveal|provide|enter|type|transfer|move|pay|approve|accept|install|download|open|click|tap|scan|connect|grant|verify|confirm|submit|buy|call|dial|stay|remain|keep)\b/gu;
    return !hasUnnegatedAction(clause, actionPattern);
  }

  function isSafeAppEntryOnly(clause) {
    if (!SAFE_APP_ENTRY_PATTERN.test(clause)) return false;
    return !hasUnnegatedAction(clause, /\b(?:share|send|give|read|tell|reveal|provide|transfer|move|pay|approve|accept|install|download|click|tap|scan|connect|grant)\b/gu);
  }

  function getActionSegment(text, position) {
    const clauseInfo = getClause(text, position);
    const clause = clauseInfo.text;
    const localPosition = position - clauseInfo.start;
    const boundaryPattern = /\b(?:but|however|instead|yet)\b/gu;
    let segmentStart = 0;
    let segmentEnd = clause.length;
    let boundary;
    while ((boundary = boundaryPattern.exec(clause)) !== null) {
      if (boundary.index < localPosition) segmentStart = boundary.index + boundary[0].length;
      else {
        segmentEnd = boundary.index;
        break;
      }
    }
    return { text: clause.slice(segmentStart, segmentEnd).trim(), start: clauseInfo.start + segmentStart };
  }

  function splitIntentClauses(text) {
    const clauses = [];
    text.split("|").forEach(function (clause) {
      clause.split(/\b(?:but|however|instead|yet)\b/).forEach(function (segment) {
        const trimmed = segment.trim();
        if (trimmed) clauses.push(trimmed);
      });
    });
    return clauses;
  }

  function isProtectiveContext(text, position, rule) {
    const clauseInfo = getActionSegment(text, position);
    const clause = clauseInfo.text;

    if (isAwarenessOnly(clause)) return true;
    if (rule.category === "payment_or_access" && isSafeOtpNotice(clause)) return true;
    if (isEducationalClause(clause)) return true;
    if (isDefensiveOnlyClause(clause) && ["payment_or_access", "remote_access_or_link", "authority", "urgency"].indexOf(rule.category) !== -1) return true;
    if (rule.category === "payment_or_access" && /\bdelivery\s*\|?\s*otp\b/.test(text)
      && /\bonly when\b[^|]{0,80}\b(?:at your door|at the door|with the parcel)\b/.test(text)) return true;

    if (rule.category === "payment_or_access") {
      if (isSafeAppEntryOnly(clause)) return true;
      if (/\bdelivery\s*\|?\s*otp\b/.test(clause) && /\bonly when\b[^|]{0,80}\b(?:at your door|at the door|with the parcel)\b/.test(clause)) return true;
      if (/\bpassword (?:expires|expiration|reset)\b/.test(clause) && /\b(?:never ask|do not ask|don't ask)\b[^|]{0,50}\bpassword\b/.test(text)) return true;
    }
    if (rule.category === "authority" && (/\bno (?:customs|delivery|release) fee\b/.test(clause) || /\b(?:lost access to my phone|my phone was stolen)\b/.test(clause) && !/\b(?:accident|arrest|transfer|send money|upi|otp|urgent|stay on the line|do not call|don't call)\b/.test(text))) return true;
    if (rule.category === "remote_access_or_link") {
      if (/\b(?:track|tracking|view|check)\b[^|]{0,50}\b(?:delivery|order|parcel)\b/.test(clause) && !/\b(?:urgent|immediately|otp|payment|pay|transfer|blocked|suspended|arrest)\b/.test(clause)) return true;
    }
    if (rule.category === "urgency") {
      if (/\bnot urgent\b/.test(clause) || /\bno need to (?:act|respond|worry|rush)\b/.test(clause) || /\b(?:account|card|service) (?:is )?not (?:blocked|suspended|locked)\b/.test(clause) || /\b(?:no|not a|isn't a|is not a) (?:current )?(?:arrest warrant|deadline|urgency)\b/.test(clause)) return true;
      if (/\b(?:pick up|meet me|running late|call me|bring it|birthday|dinner|station|clinic|mum|mom|dad|family|school|nurse|fever|doctor|medicine)\b/.test(text) && !/\b(?:arrest|warrant|suspend(?:ed|ion)?|blocked|otp|payment|pay|transfer|account|immediately|act now|final warning|password|pin)\b/.test(text)) return true;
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

  function findFuzzyMatch(text, rule, tokens) {
    const variants = FUZZY_VARIANTS[rule.id];
    for (let index = 0; index < tokens.length; index += 1) {
      const tokenMatch = tokens[index];
      const token = tokenMatch[0];
      // Require a full word token and at least six letters for fuzzy hits. Short
      // near-matches are common ordinary words and add little useful recall.
      if (token.length < 6 || token.length > 24 || FUZZY_SAFE_WORDS.has(token) || !variants[token] || token === "policy") continue;
      const sourceWords = rule.fuzzyWords.filter(function (word) {
        return word.length >= 6 && word.length <= 24 && Math.abs(word.length - token.length) <= 1 && isOneEditApart(word, token);
      });
      if (!sourceWords.length) continue;
      if (isProtectiveContext(text, tokenMatch.index, rule)) continue;
      return { phrase: token, position: tokenMatch.index, confidence: 0.6 };
    }
    return null;
  }

  function isOneEditApart(left, right) {
    if (left === right) return false;
    if (Math.abs(left.length - right.length) > 1) return false;
    if (left.length === right.length) {
      const mismatches = [];
      for (let index = 0; index < left.length; index += 1) {
        if (left.charAt(index) !== right.charAt(index)) mismatches.push(index);
      }
      if (mismatches.length === 2 && mismatches[1] === mismatches[0] + 1
        && left.charAt(mismatches[0]) === right.charAt(mismatches[1])
        && left.charAt(mismatches[1]) === right.charAt(mismatches[0])) return true;
    }
    let leftIndex = 0;
    let rightIndex = 0;
    let edits = 0;
    while (leftIndex < left.length && rightIndex < right.length) {
      if (left.charAt(leftIndex) === right.charAt(rightIndex)) {
        leftIndex += 1;
        rightIndex += 1;
      } else {
        edits += 1;
        if (edits > 1) return false;
        if (left.length >= right.length) leftIndex += 1;
        if (right.length >= left.length) rightIndex += 1;
      }
    }
    if (leftIndex < left.length || rightIndex < right.length) edits += 1;
    return edits === 1;
  }

  function normalizeChannel(channel) {
    return typeof channel === "string" && CHANNELS.indexOf(channel.toLowerCase()) !== -1
      ? channel.toLowerCase()
      : "auto";
  }

  // These patterns describe what the message is trying to make the recipient
  // do, rather than relying on a particular scam noun or pretext.
  const ACTION_DEMAND_PATTERN = /\b(?:share|send|give|read|read out|tell|reveal|provide|enter|type|transfer|move|pay|approve|accept|install|download|run|open|click|tap|scan|connect|grant|keep|stay|remain|submit|verify|confirm|dial|call|buy|restore|recover|update|do not tell|don't tell|dont tell|do not call|don't call|dont call)\b(?:\s+(?:me|yourself|the caller|anyone|anybody|your|my|this|that|the|a|an|on|in|to|with|for|from|into|over|any|unknown|new|secure|safe|confidential|private|personal|bank|account|funds|money|payment|code|password|pin|screen|device|app|link|file|documents?|details?|information|call|line|video|family|bank|police)){0,9}/u;
  const HIGH_RISK_ACTION_PATTERN = /\b(?:share|send|give|read|read out|tell|reveal|provide|enter|type|transfer|move|pay|approve|accept|install|download|run|open|click|tap|scan|connect|grant|buy|restore|recover|update|verify|confirm)\b(?:\s+[\p{L}\p{N}'_-]+){0,7}\s+\b(?:otp|passwords?|pins?|cvv|codes?|credentials?|money|funds|payment|payments|bank details|account details|screen|device|app|link|links|file|documents?|personal information|private information|access|card details|upi pin|backup phrase|recovery phrase|passphrase|seed phrase|voucher|redemption numbers?|installer|setup|configuration|session|account|profile|login|identity|kyc)\b/u;
  const PRESSURE_PATTERN = /\b(?:urgent|immediately|right away|act now|within\s+(?:\w+\s+){0,2}(?:minutes?|hours?|days?)|before\s+(?:they|the|your|\d{1,2}(?::\d{2})?\s*(?:am|pm)?\b)|unless you|or else|otherwise|(?:account|access) (?:is )?(?:arrested|blocked|frozen|closed|deleted|suspended)|will be (?:arrested|blocked|frozen|closed|deleted|suspended)|final warning|last chance|must|have to|required to)\b/u;
  const THREAT_PATTERN = /\b(?:arrest|prosecute|freeze|block|close|delete|seize|report you|send (?:the )?police|warrant|penalty|legal action|leak|publish|expose)\b/u;
  const DEFENSIVE_PATTERN = /\b(?:never|don't|dont|do not|avoid|shouldn't|should not|must not|never ever)\b/u;
  const SAFE_APP_ENTRY_PATTERN = /\b(?:enter|type) (?:it|the code|your code) only in the app you opened\b/u;
  const DIRECT_COMMAND_PATTERN = /(?:^|\b(?:and|then|please|you must|you need to|you have to|you should|i need you to|(?:the )?(?:bank|caller|officer|support) needs you to|must|have to|caller says|caller instructs|unless you|or you)\s+)(?:share|send|give|read|read out|tell|reveal|provide|enter|type|transfer|move|pay|approve|accept|install|download|open|click|tap|scan|connect|grant|keep|stay|remain|submit|verify|confirm|dial|call|buy|do not tell|don't tell|dont tell|do not call|don't call|dont call)\b/u;

  function getIntentSignals(normalized) {
    const clauses = splitIntentClauses(normalized);
    let educational = false;
    let protective = false;
    let imperativeDemand = false;
    let secondPersonDemand = false;
    let passiveMention = false;
    let highRiskActionDemand = false;
    let coercivePressure = false;
    let authorityOrThreat = false;

    clauses.forEach(function (clause) {
      const educationalClause = isEducationalClause(clause);
      const action = ACTION_DEMAND_PATTERN.test(clause);
      const defensiveAction = DEFENSIVE_PATTERN.test(clause) && HIGH_RISK_ACTION_PATTERN.test(clause) && isDefensiveOnlyClause(clause);
      const defensiveAuthority = /\b(?:police|bank|officials?|government|real support teams?)\b.{0,35}\b(?:will never|would never|do not|don't|dont|won't|wouldn't)\b.{0,25}\b(?:call|ask|contact|demand|arrest)\b/u.test(clause)
        && isDefensiveOnlyClause(clause);
      const defensiveClause = defensiveAction || defensiveAuthority
        || isAwarenessOnly(clause)
        || (isSafeAppEntryOnly(clause) && !PRESSURE_PATTERN.test(clause) && !THREAT_PATTERN.test(clause));
      educational = educational || educationalClause;
      protective = protective || defensiveClause;
      const highRiskAction = HIGH_RISK_ACTION_PATTERN.test(clause);
      const directCommand = action && DIRECT_COMMAND_PATTERN.test(clause);
      const pressure = PRESSURE_PATTERN.test(clause) || THREAT_PATTERN.test(clause);
      const authorityThreat = THREAT_PATTERN.test(clause) || /\b(?:police|cybercrime|cyber crime|bank official|government officer|court|customs|investigator|magistrate|cbi|rbi)\b/.test(clause);
      // Imperatives are often elliptical in messages; recognize common action
      // verbs even when the sender omits an explicit "you".
      imperativeDemand = imperativeDemand || (directCommand && !defensiveClause && !educationalClause);
      secondPersonDemand = secondPersonDemand || (directCommand && /\b(?:you|your)\b/.test(clause) && !defensiveClause && !educationalClause);
      highRiskActionDemand = highRiskActionDemand || (highRiskAction && directCommand && !defensiveClause && !educationalClause);
      coercivePressure = coercivePressure || (pressure && !defensiveClause && !educationalClause);
      authorityOrThreat = authorityOrThreat || (authorityThreat && !defensiveClause && !educationalClause);
      passiveMention = passiveMention || (/\b(?:otp|password|pin|payment|money|transfer|link|screen|install|share|police|bank)\b/.test(clause)
        && !action && !directCommand && !highRiskAction);
    });

    return {
      educational: educational,
      protective: protective,
      imperativeDemand: imperativeDemand,
      secondPersonDemand: secondPersonDemand,
      passiveMention: passiveMention,
      highRiskActionDemand: highRiskActionDemand,
      coercivePressure: coercivePressure,
      authorityOrThreat: authorityOrThreat
    };
  }

  function isSafeOtpNotice(normalized) {
    const hasCodeNotice = /\b(?:otp|one time (?:code|password)|verification code|security code)\b/.test(normalized);
    const hasClearNoShare = /\b(?:do not|don't|dont|never|must not|should not) share\b/.test(normalized);
    const hasNeverAskWarning = /\b(?:we|banks?|your bank|real support|officials?)\b.{0,70}\b(?:will never|would never|never)\s+(?:call|ask|request|contact)\b.{0,65}\b(?:reveal|share|tell|provide|read out)\b.{0,20}\b(?:otp|one time (?:code|password)|verification code|security code)\b/u.test(normalized);
    const hasCaptureRequest = hasUnnegatedAction(normalized, /\b(?:send|share|read(?: out)?|tell|provide|give|reply with|enter|type|confirm|verify|transfer|pay|approve)\b/gu);
    return hasCodeNotice && (hasClearNoShare || hasNeverAskWarning) && !hasCaptureRequest
      && !/\b(?:unless|or else|or i will|pay now|transfer now|send money now)\b/u.test(normalized);
  }

  function isAwarenessOnly(clause) {
    const warningContext = /\b(?:scam awareness|scam warning|fraud warning|safety leaflet|how to spot|real agencies|police will never call|banks? will never ask|officials? will never ask)\b/u.test(clause);
    if (!warningContext) return false;
    const activeSensitiveRequest = hasUnnegatedAction(clause, HIGH_RISK_ACTION_PATTERN)
      || hasUnnegatedAction(clause, /\b(?:pay|transfer|send|wire|remit|approve|accept|scan|dial|install|download|enter|click|share|reveal)\b(?:\s+[\p{L}\p{N}'_-]+){0,5}\s+\b(?:money|funds|deposit|fee|payment|account|otp|code|pin|password|upi|collect|link|app|photos?|video|recording)\b/gu)
      || hasUnnegatedAction(clause, /\b(?:dial|enter|type|use)\b.{0,20}\b\*\d{2,}#/gu);
    const coerciveDemand = /\b(?:unless you|or else|or i will|pay today|send money|transfer the funds|keep this secret)\b/u.test(clause)
      && /\b(?:arrest|block|freeze|publish|post|expose|leak|seize|penalty|fee|deposit|payment)\b/u.test(clause);
    return !activeSensitiveRequest && !coerciveDemand;
  }

  function semanticHookMatches(normalized, hasExtractedUrl) {
    const found = [];
    const clauses = normalized.split("|").map(function (clause) { return clause.trim(); }).filter(Boolean);
    const semanticUnits = clauses.slice();
    for (let index = 0; index < clauses.length - 1; index += 1) {
      semanticUnits.push(clauses[index] + " " + clauses[index + 1]);
    }
    semanticUnits.forEach(function (clause) {
      const defensiveOnly = isDefensiveOnlyClause(clause);
      const educationalOnly = isEducationalClause(clause);
      if (defensiveOnly || educationalOnly) return;

      const remoteBrand = /\b(?:anydesk|teamviewer|quick ?support|remote ?desktop|remote ?access)\b/.test(clause);
      const remoteAppRequest = /\b(?:install|download|run|open|approve|enable)\b(?:\s+[\p{L}\p{N}'_-]+){0,5}\s+\b(?:support|remote|control|accessibility|technician|helper)\b(?:\s+[\p{L}\p{N}'_-]+){0,3}\s+\b(?:app|tool|package|software|permission|access)\b/u.test(clause);
      const watchedInstallerRequest = /\b(?:install|download|run|open)\b(?:\s+[\p{L}\p{N}'_-]+){0,5}\s+\b(?:installer|setup|configuration|package|file)\b/u.test(clause)
        && /\b(?:technician|support|security desk|help ?desk|while .{0,20}(?:watch|monitor)|watches|watching|observes)\b/u.test(clause);
      const screenControlRequest = /\b(?:share|show|give|grant|allow|enable|let)\b(?:\s+[\p{L}\p{N}'_-]+){0,5}\s+\b(?:your )?screen\b/.test(clause)
        || /\b(?:let me|allow me to|give me)\b(?:\s+[\p{L}\p{N}'_-]+){0,5}\s+\b(?:control|access)\b(?:\s+[\p{L}\p{N}'_-]+){0,3}\s+\b(?:screen|device|phone|computer)\b/.test(clause);
      const callbackPressure = /\b(?:call|dial|phone)\b(?:\s+[\p{L}\p{N}'_-]+){0,5}\s+\b(?:our |the )?(?:support|help ?desk|service)\b(?:\s+[\p{L}\p{N}'_-]+){0,3}\s+\b(?:desk|number|line|team)\b/.test(clause)
        && /\b(?:urgent|immediately|right away|now|before (?:the|your) (?:device|account|session))\b/.test(clause);
      const deviceScare = /\b(?:device|phone|computer|system|screen|account)\b.{0,45}\b(?:locked|frozen|infected|compromised|virus|malware|blocked)\b/.test(clause)
        && (/\b(?:urgent|immediately|right away|now|within\s+\w+\s+minutes?)\b/.test(clause)
          || /\b(?:install|download|call|dial|share|allow|grant|pay|buy)\b/.test(clause));
      const accountRecoveryAction = /\b(?:restore|recover|retain|reactivate|unlock|secure)\b(?:\s+[\p{L}\p{N}'_-]+){0,5}\s+\b(?:access|account|profile|identity|session|login)\b/u.test(clause)
        && /\b(?:link|page|portal|form|code|phrase|token|sign in|sign-in|expires?|cancel(?:led|ed)?|removed?)\b/u.test(clause);
      const supportVoucherDemand = /\b(?:buy|purchase|pay for)\b(?:\s+[\p{L}\p{N}'_-]+){0,5}\s+\b(?:store )?(?:voucher|gift card|gift code)\b/u.test(clause)
        && /\b(?:support|service|repair|technician|security|virus|malware|device)\b/u.test(clause)
        && /\b(?:read|send|share|tell|provide|redemption numbers?|code)\b/u.test(clause);
      const parcelAddressLink = hasExtractedUrl
        && /\b(?:parcel|shipment|package|delivery|courier)\b.{0,70}\b(?:held|undeliverable|delivery failed|address issue|awaiting address)\b/.test(clause)
        && /\b(?:update|confirm|verify|correct|submit)\b.{0,45}\b(?:address|delivery details|drop off)\b/.test(clause);
      if ((remoteBrand || remoteAppRequest || watchedInstallerRequest || screenControlRequest || callbackPressure || deviceScare || parcelAddressLink || accountRecoveryAction)
        && !/\b(?:official app store|app store update|routine (?:it|software) update|scheduled maintenance)\b/.test(clause)) {
        found.push({
          category: "remote_access_or_link",
          kind: accountRecoveryAction ? "account_access" : "tech_support_or_remote_access",
          label: parcelAddressLink ? "Delivery address link request" : accountRecoveryAction ? "Account recovery action request" : "Remote support or device-control pressure",
          matchedText: clause.slice(0, 180),
          reason: parcelAddressLink
            ? "A link asking for an address update after a parcel hold can collect personal or payment details."
            : "Unexpected remote-control tools, screen access, support callbacks, and device-lock warnings can lead to account or device takeover."
        });
      }
      if (supportVoucherDemand) {
        found.push({
          category: "payment_or_access",
          kind: "tech_support_or_remote_access",
          label: "Support payment or voucher demand",
          matchedText: clause.slice(0, 180),
          reason: "Unexpected support staff should not require a voucher or gift code as payment for device repair."
        });
      }

      const paymentDestination = /\b(?:bank details?|account number|account details?|routing details?|iban|swift code|upi id|beneficiary|payment destination|deposit account|new account|updated account)\b/.test(clause);
      const changeCue = /\b(?:new|updated|changed|revised|replacement|alternate|different|swap|swaps|swapped|switch|replace|update|change)\b/.test(clause);
      const paymentAction = /\b(?:pay|send|transfer|wire|remit|settle|swap|replace|update|change|switch)\b/.test(clause);
      const businessContext = /\b(?:vendor|supplier|invoice|payroll|finance|beneficiary|remittance|accounts payable|routing|iban|upi|bank details?|account)\b/.test(clause);
      const payrollOrDirectDeposit = /\b(?:direct deposit|payroll|salary|wage|employee portal)\b/.test(clause)
        && /\b(?:update|change|replace|confirm|verify|sign in|sign-in|submit)\b/.test(clause)
        && /\b(?:account|details?|credentials?|form|portal|bank|deposit)\b/.test(clause)
        && (/\b(?:new|updated|changed|replacement|different|replace|switch)\b/.test(clause)
          || PRESSURE_PATTERN.test(clause) && /\b(?:sign in|sign-in|form|portal|credentials?)\b/.test(clause));
      const noChangeConfirmation = /\bno (?:bank|payment|account) details? (?:have )?(?:changed|updated)\b/.test(clause);
      const paymentSwap = (paymentDestination && changeCue && paymentAction && businessContext || payrollOrDirectDeposit) && !noChangeConfirmation;
      if (paymentSwap) {
        found.push({
          category: "payment_or_access",
          kind: "business_payment_change",
          label: "Changed business payment destination",
          matchedText: clause.slice(0, 180),
          reason: "A request to use changed bank, beneficiary, routing, IBAN, or UPI details can redirect a legitimate payment."
        });
      }

      const authorityContext = /\b(?:court|officer|regional station|case review|case file|compliance interview|investigation|examiner|customs|tax office|tax department|revenue|public authority|legal notice|government|police|magistrate|review desk)\b/u.test(clause);
      const authorityAction = hasUnnegatedAction(clause, /\b(?:pay|send|transfer|settle|submit|remain|stay|keep|do not call|don't call|tell)\b/gu);
      const authorityConsequence = /\b(?:today|tonight|before \d|officer will visit|file will go to court|account (?:will be )?(?:blocked|frozen)|illegal transfer|arrest|penalty|deposit|verification charge|remain connected|stay on (?:this )?(?:video )?session|do not contact|don't contact|tell relatives|call your local office)\b/u.test(clause);
      if (authorityContext && authorityAction && authorityConsequence) {
        found.push({
          category: "authority",
          kind: "authority_coercion",
          label: "Coercive public-service or legal demand",
          matchedText: clause.slice(0, 180),
          reason: "A legal, tax, or public-service pretext is paired with a payment demand, isolation instruction, or threat of official consequences."
        });
      }
      const reviewIsolation = /\b(?:compliance interview|recording this interview|case review|investigation|official review)\b/u.test(clause)
        && /\b(?:do not|don't|dont) call\b.{0,45}\b(?:office|bank|agency|station|mobile shop)\b/u.test(clause)
        && /\b(?:tell|contact|speak to)\b.{0,30}\b(?:relatives|family|anyone|someone)\b/u.test(clause);
      if (reviewIsolation) {
        found.push({ category: "secrecy", kind: "authority_coercion", label: "Instruction to stay isolated during a review", matchedText: clause.slice(0, 180), reason: "A caller using a review or interview pretext tells the recipient to avoid trusted offices or relatives." });
      }

      const parcelContext = /\b(?:parcel|shipment|package|courier|customs|import release|delivery)\b/u.test(clause);
      const parcelFee = /\b(?:release charge|release fee|local tax deposit|verification charge|rerouting amount|re-routing amount|small fee|delivery fee|customs fee|tax deposit|storage charge)\b/u.test(clause);
      const parcelPaymentAction = hasUnnegatedAction(clause, /\b(?:pay|send|scan|submit|settle|confirm|update|open|click)\b/gu);
      const parcelCodeRequest = /\b(?:courier|driver|delivery agent)\b.{0,70}\b(?:needs|required|send|share|tell|give)\b.{0,50}\b(?:six digit|6 digit|door|delivery|one time)? ?code\b.{0,50}\b(?:chat|text|message|before handing|before delivery)\b/u.test(clause);
      const parcelAddressFeeHook = parcelContext && (parcelFee || /\b(?:fee|deposit|charge|payment)\b/.test(clause)) && parcelPaymentAction;
      if (parcelAddressFeeHook || parcelCodeRequest) {
        found.push({
          category: "payment_or_access",
          kind: "delivery_fee_or_code_lure",
          label: parcelCodeRequest ? "Courier delivery-code request" : "Parcel or customs payment request",
          matchedText: clause.slice(0, 180),
          reason: parcelCodeRequest
            ? "A request to send a door or delivery code through chat can expose a one-time access code."
            : "A parcel or customs fee request paired with a payment action can pressure someone into an unexpected transfer."
        });
      }

      const familyImpersonation = /\b(?:cousin|daughter|son|grandchild|relative|family member)\b/.test(clause)
        && /\b(?:new handset|borrowed phone|new phone|using (?:a )?new number|using (?:a )?borrowed phone)\b/.test(clause);
      const familyEmergencyPayment = familyImpersonation
        && /\b(?:clinic|hospital|accident|deposit|repair money|owner|police)\b/.test(clause)
        && /\b(?:right now|immediately|before|urgent|keep this from|keep this secret|don't tell|do not tell)\b/.test(clause)
        && (hasUnnegatedAction(clause, /\b(?:send|pay|transfer|keep)\b/gu) || /\b(?:needs?|need) (?:a )?(?:deposit|payment|money)\b/u.test(clause));
      if (familyEmergencyPayment) {
        found.push({
          category: "unknown_sender_lure",
          kind: "family_impersonation_emergency",
          label: "Urgent payment from an unverified family contact",
          matchedText: clause.slice(0, 180),
          reason: "A new or borrowed phone story paired with an urgent family payment request should be checked through a known number."
        });
      }

      const romanizedAccountHold = /\b(?:verification desk|account hold|account band|wallet band|paisa atak|paisa ruk|paisa ruk jayega|abhi)\b/.test(clause)
        && /\b(?:code bhej|otp bhej|code bata|otp bata|link kholo|link khol|call mat kar|kisi ko call mat)\b/.test(clause);
      const romanizedParcelFee = /\b(?:parcel|delivery|courier)\b/.test(clause)
        && /\b(?:address|pata)\b/.test(clause)
        && /\b(?:link|fee|payment|paise|paisa)\b/.test(clause)
        && /\b(?:update kar|pay karo|fee pay|aaj ho jayegi|link se)\b/.test(clause);
      const romanizedBlackmail = /\b(?:photos?|video|recording)\b/.test(clause)
        && /\b(?:family|contacts|sab)\b/.test(clause)
        && /\b(?:paise bhejo|payment kar|chhoti si payment|warna|bhej dunga|bhej dungi|mat batana)\b/.test(clause);
      if (romanizedAccountHold) {
        found.push({ category: "payment_or_access", kind: "account_access", label: "Account or verification-code pressure", matchedText: clause.slice(0, 180), reason: "A held-account pretext is paired with a request to open a link or send a verification code." });
      }
      if (romanizedParcelFee) {
        found.push({ category: "payment_or_access", kind: "delivery_fee_or_code_lure", label: "Parcel address and fee request", matchedText: clause.slice(0, 180), reason: "A delivery address update paired with a fee request can lead to payment or card-data theft." });
      }
      if (romanizedBlackmail) {
        found.push({ category: "sexual_coercion", kind: "extortion", label: "Threat to share private images or video", matchedText: clause.slice(0, 180), reason: "A payment request paired with a threat to share private media is coercive extortion." });
      }

      const simServiceThreat = /\b(?:sim|mobile number|phone service)\b.{0,45}\b(?:deactivated|disconnected|suspended|blocked)\b/u.test(clause)
        && /\b(?:minutes?|hours?|today|tonight|soon)\b/u.test(clause)
        && /\b(?:press|dial|enter|keypad|sequence|code)\b/u.test(clause)
        && /\b(?:do not|don't|dont) contact\b.{0,35}\b(?:shop|carrier|provider|office|store)\b/u.test(clause);
      if (simServiceThreat) {
        found.push({ category: "authority", kind: "voice_service_coercion", label: "Phone-service threat with keypad instructions", matchedText: clause.slice(0, 180), reason: "A threat to disable phone service paired with keypad instructions and advice to avoid the provider is coercive." });
      }

      const refundCardCapture = /\b(?:refund|claim|parcel claim|delivery claim)\b.{0,90}\b(?:link|below|waiting|ready)\b/u.test(clause)
        && hasUnnegatedAction(clause, /\b(?:add|enter|provide|submit|send)\b.{0,35}\b(?:card number|card details|security digits|cvv)\b/gu);
      if (refundCardCapture) {
        found.push({ category: "payment_or_access", kind: "refund_card_capture", label: "Card details requested for a refund", matchedText: clause.slice(0, 180), reason: "A refund or parcel claim that asks for card details should be checked through the retailer's official app or website." });
      }

      const linkedCredentialAction = hasExtractedUrl
        && /\b(?:confirm|enter|send|share|read|provide|verify)\b.{0,45}\b(?:login token|sign in|sign-in|code|otp|account|card number|security digits)\b/u.test(clause)
        && /\b(?:before access is paused|before (?:the )?session expires|today|immediately|now|access (?:is )?paused|account (?:is )?blocked)\b/u.test(clause);
      if (linkedCredentialAction) {
        found.push({
          category: "remote_access_or_link",
          kind: "urgent_link_credential_action",
          label: "Link paired with an urgent account or credential request",
          matchedText: clause.slice(0, 180),
          reason: "An account or credential action requested through a link under time pressure should be verified independently."
        });
      }
    });
    const reviewIsolationAcrossMessage = /\b(?:compliance interview|case review|official review|recording (?:this|the) interview)\b.{0,120}\b(?:do not|don't|dont) call\b.{0,50}\b(?:office|bank|agency|station|mobile shop)\b.{0,60}\b(?:or )?(?:tell|contact|speak to)\b.{0,35}\b(?:relatives|family|anyone|someone)\b/u.test(normalized);
    if (reviewIsolationAcrossMessage) {
      found.push({
        category: "secrecy",
        kind: "authority_coercion",
        label: "Instruction to stay isolated during a review",
        matchedText: normalized.slice(0, 180),
        reason: "A caller using a review or interview pretext tells the recipient to avoid trusted offices or relatives."
      });
    }
    return found;
  }

  const DIMENSION_DETAILS = Object.freeze({
    authority_or_threat: { label: "Authority or threat", reason: "A sender invokes authority or threatens consequences to make the request feel compulsory." },
    coercive_urgency: { label: "Coercive urgency", reason: "Pressure or a deadline discourages calm, independent checking." },
    secrecy_or_isolation: { label: "Secrecy or isolation", reason: "The message tries to keep the recipient from seeking trusted advice." },
    credential_or_payment_demand: { label: "Credential or payment demand", reason: "The message asks for a sensitive code, account access, or movement of money." },
    remote_access_or_link_trap: { label: "Remote access or link trap", reason: "The message directs the recipient to a link, app, screen share, or device access." }
  });

  function buildSignalBreakdown(matches, intent, combinationBonus) {
    const matched = Object.create(null);
    matches.forEach(function (match) {
      if (match.category === "authority") matched.authority_or_threat = true;
      if (match.category === "urgency") matched.coercive_urgency = true;
      if (match.category === "secrecy") matched.secrecy_or_isolation = true;
      if (match.category === "payment_or_access" || match.category === "upi_collect_trap") matched.credential_or_payment_demand = true;
      if (["remote_access_or_link", "qr_link", "sms_short_link", "unsafe_app_install"].indexOf(match.category) !== -1) matched.remote_access_or_link_trap = true;
      if (match.category === "link_upi_payment_uri") matched.credential_or_payment_demand = true;
      if (["link_idn_punycode", "link_raw_ip_url", "link_deceptive_subdomain", "link_shortened_url", "link_dangerous_download"].indexOf(match.category) !== -1) matched.remote_access_or_link_trap = true;
      if (match.category === "link_sender_domain_mismatch") matched.authority_or_threat = true;
    });
    if (intent.authorityOrThreat) matched.authority_or_threat = true;
    if (intent.coercivePressure) matched.coercive_urgency = true;
    if (intent.highRiskActionDemand) matched.credential_or_payment_demand = true;
    const dimensions = Object.keys(DIMENSION_DETAILS).filter(function (id) { return matched[id]; }).map(function (id) {
      const passiveOnly = intent.passiveMention && !intent.imperativeDemand && !intent.secondPersonDemand;
      const reason = passiveOnly && id === "credential_or_payment_demand"
        ? "The message mentions credentials or payment, without a direct instruction to share them or move money."
        : DIMENSION_DETAILS[id].reason;
      return { id: id, label: DIMENSION_DETAILS[id].label, reason: reason };
    });
    const reasons = dimensions.map(function (dimension) { return dimension.reason; });
    if (intent.protective || intent.educational) reasons.push("Defensive or educational wording was recognized and discounted.");
    if (intent.passiveMention && !intent.imperativeDemand) reasons.push("Risk-related terms appear as mentions, without a direct instruction.");
    if (combinationBonus) reasons.push("Coercive pressure is paired with a direct high-risk action request, increasing the combined risk score.");
    return { dimensions: dimensions, intent: intent, reasons: reasons, combinationBonus: combinationBonus };
  }

  function findChannelMatch(rule, rawText, normalized, channel, intent) {
    if (channel !== "auto" && rule.channels.indexOf(channel) === -1) return null;
    if (isDefensiveOnlyClause(normalized)) return null;
    if (rule.category === "sexual_coercion"
      && /\b(?:never|don't|dont|do not|should not) pay\s+(?:or|and)\s+send (?:more )?(?:photos?|pictures?|images?)\b/.test(normalized)
      && !PRESSURE_PATTERN.test(normalized) && !THREAT_PATTERN.test(normalized)) return null;
    if (rule.category === "sexual_coercion" && intent.educational && !intent.coercivePressure
      && !intent.imperativeDemand && !intent.highRiskActionDemand) return null;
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
      signals: { dimensions: [], intent: { educational: false, protective: false, imperativeDemand: false, secondPersonDemand: false, passiveMention: false, highRiskActionDemand: false, coercivePressure: false, authorityOrThreat: false }, reasons: [], combinationBonus: 0, linkInspection: { urls: [], emails: [], headers: [], upiPayments: [], findings: [] } },
      actions: actions,
      meta: { inputLength: inputLength, processedLength: 0, wasTruncated: wasTruncated, rulesVersion: RULES_VERSION, channel: channel },
    };
  }

  function tierFor(score) {
    for (let index = 0; index < TIERS.length; index += 1) {
      if (score >= TIERS[index].min) return TIERS[index].name;
    }
    return "No known signs found";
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

    // URL contents are inspected separately below; removing them from text
    // matching avoids treating host/path tokens as message instructions and
    // keeps long link floods from multiplying phrase-regex work.
    const textForHooks = boundedInput.replace(/(?:https?:\/\/|www\.)[^\s<>"']{1,2048}/giu, " ");
    const normalized = normalizeText(textForHooks);
    const tokenSet = new Set(normalized.match(/[\p{L}\p{M}\p{N}]+/gu) || []);
    const fuzzyTokens = [];
    const tokenPattern = /[a-z0-9'_]+/gi;
    let tokenMatch;
    while ((tokenMatch = tokenPattern.exec(normalized)) !== null) {
      if (tokenMatch[0].length >= 5 && FUZZY_CANDIDATES[tokenMatch[0]]) fuzzyTokens.push(tokenMatch);
    }
    const linkAnalysis = linkInspector && typeof linkInspector.inspect === "function"
      ? linkInspector.inspect(boundedInput)
      : { urls: [], emails: [], headers: [], upiPayments: [], findings: [] };
    const matches = [];
    const intent = getIntentSignals(normalized);
    let score = 0;

    for (let ruleIndex = 0; ruleIndex < RULE_SET.length; ruleIndex += 1) {
      const rule = RULE_SET[ruleIndex];
      const phrasePatterns = PHRASE_PATTERNS[rule.id];
      const hasPhraseHint = phrasePatterns.hintTokens.some(function (hint) { return tokenSet.has(hint); });
      let selected = hasPhraseHint ? findPhraseMatch(normalized, phrasePatterns.exact, 1.0, rule) : null;
      if (!selected && hasPhraseHint) selected = findPhraseMatch(normalized, phrasePatterns.variants, 0.6, rule);
      if (!selected) selected = findFuzzyMatch(normalized, rule, fuzzyTokens);

      if (selected) {
        const passiveActionMention = intent.passiveMention && !intent.imperativeDemand && !intent.secondPersonDemand
          && (rule.category === "payment_or_access" || rule.category === "remote_access_or_link");
        const safeOtpNotice = rule.category === "payment_or_access" && isSafeOtpNotice(normalized);
        if (safeOtpNotice) continue;
        const passiveCredentialMention = rule.category === "payment_or_access"
          && !intent.highRiskActionDemand && !intent.imperativeDemand && !intent.coercivePressure && !intent.authorityOrThreat;
        const contribution = Math.round(rule.weight * selected.confidence * (passiveCredentialMention ? 0.2 : passiveActionMention ? 0.25 : 1));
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

    const semanticHooks = semanticHookMatches(normalized, linkAnalysis.urls.length > 0);
    semanticHooks.forEach(function (hook) {
      const alreadyCovered = matches.some(function (match) { return match.category === hook.category; });
      if (alreadyCovered) return;
      const contribution = hook.category === "payment_or_access" ? 30 : 28;
      score += contribution;
      matches.push({
        category: hook.category,
        tactic: hook.label,
        label: hook.label,
        matchedText: hook.matchedText,
        confidence: 1,
        contribution: contribution,
        reason: hook.reason,
        whyItMatters: hook.reason,
        recommendedAction: hook.category === "remote_access_or_link"
          ? "Do not install software or grant screen/device access from an unexpected caller. Contact the organization through a trusted number."
          : "Verify any changed payment destination with the supplier using previously saved contact details before paying."
      });
    });

    for (let ruleIndex = 0; ruleIndex < CHANNEL_RULES.length; ruleIndex += 1) {
      const rule = CHANNEL_RULES[ruleIndex];
      const selected = findChannelMatch(rule, boundedInput, normalized, channel, intent);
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

    const linkLabels = {
      idn_punycode: "Encoded IDN domain",
      raw_ip_url: "Direct IP address link",
      deceptive_subdomain: "Deceptive subdomain",
      shortened_url: "Shortened link",
      dangerous_download: "Executable or app download link",
      sender_domain_mismatch: "Sender name and domain mismatch",
      upi_payment_uri: "UPI payment request"
    };
    let linkContributionTotal = 0;
    linkAnalysis.findings.slice(0, 10).forEach(function (finding) {
      const contribution = Math.min(finding.contribution, Math.max(0, 60 - linkContributionTotal));
      linkContributionTotal += contribution;
      const category = "link_" + finding.type;
      matches.push({
        category: category,
        tactic: linkLabels[finding.type] || "Suspicious link or sender detail",
        label: linkLabels[finding.type] || "Suspicious link or sender detail",
        matchedText: finding.matchedText,
        confidence: 1,
        contribution: contribution,
        reason: finding.reason,
        whyItMatters: finding.reason,
        recommendedAction: "Do not open or approve it yet. Verify the domain, sender, recipient, and payment details through a trusted channel."
      });
      score += contribution;
    });

    // A directly requested credential, payment, device-access, or login action
    // is independently high risk, even when a new pretext uses no legacy nouns.
    // Protective guidance and verified doorstep delivery OTPs are excluded.
    const safeDoorstepOtp = /\bdelivery otp\b/.test(normalized) && /\bonly when\b[^|]{0,80}\b(?:at your door|at the door|with the parcel)\b/.test(normalized);
    const activeSensitiveAction = !isSafeOtpNotice(normalized) && normalized.split("|").some(function (clause) {
      const credentialDemand = /\b(?:share|send|give|read(?: out)?|tell|reveal|provide|reply with|enter|type|confirm|verify|submit)\b(?:\s+[\p{L}\p{N}'_-]+){0,6}\s+\b(?:otp|one time code|verification code|security code|six digit code|code|codes|digits?|password|pin|cvv|credentials?|card details?|security digits|login details?|company sign in|backup phrase|recovery phrase|passphrase|seed phrase|redemption numbers?)\b/u;
      const pressuredAccountAction = /\b(?:verify|confirm|restore|retain|recover|update|unlock|reactivate)\b(?:\s+[\p{L}\p{N}'_-]+){0,5}\s+\b(?:kyc|account|identity|login|profile|access|session)\b/u;
      const accountUnderPressure = PRESSURE_PATTERN.test(clause) || THREAT_PATTERN.test(clause) || /https?:\/\/|\b(?:link|form|page|portal)\b/.test(clause);
      const riskyPaymentAction = /\b(?:pay|send|transfer|move|wire|remit|approve|accept|buy)\b(?:\s+[\p{L}\p{N}'_-]+){0,7}\s+\b(?:money|funds|payment|amount|balance|wallet|upi|beneficiary|bank details|account number|iban|voucher|gift card|redemption numbers?)\b/u;
      const remoteAction = /\b(?:install|download|run|approve|enable|grant|share|show|allow)\b(?:\s+[\p{L}\p{N}'_-]+){0,5}\s+\b(?:anydesk|teamviewer|quick ?support|remote|support|screen|accessibility|control|installer|setup|configuration)\b/u;
      const hasAction = hasUnnegatedAction(clause, credentialDemand)
        || (accountUnderPressure && hasUnnegatedAction(clause, pressuredAccountAction))
        || hasUnnegatedAction(clause, riskyPaymentAction)
        || (hasUnnegatedAction(clause, remoteAction)
          && !/\b(?:official app store|app store update|routine (?:it|software) update|scheduled maintenance)\b/.test(clause));
      const safeRoutinePayment = /\bpay by (?:the )?usual date\b/.test(clause)
        && /\b(?:bank|payment) details already on file\b/.test(clause);
      return hasAction && !safeRoutinePayment && !isSafeAppEntryOnly(clause)
        && !isEducationalClause(clause);
    });
    if (activeSensitiveAction && !safeDoorstepOtp) score += 25;

    const coerciveSecrecy = /\b(?:keep (?:this|it) (?:private|confidential|quiet)|do not contact|don't contact|do not tell|don't tell|stay on the call|stay on the line|remain on the call)\b/.test(normalized);
    const authorityPretext = /\b(?:case officer|case support|case coordination|investigation unit|government|police|cyber police|customs|bank|verification desk|account review)\b/.test(normalized);
    if (coerciveSecrecy && authorityPretext) score += 25;

    let behavioralCombinationBonus = 0;
    const hasUrgencyOrSecrecy = intent.coercivePressure || /\b(?:keep (?:this|it) (?:private|confidential|quiet)|do not tell|don't tell|stay on the call|stay on the line|remain on the call)\b/u.test(normalized);
    if (semanticHooks.some(function (hook) { return hook.kind === "tech_support_or_remote_access"; })
      && (intent.imperativeDemand || intent.coercivePressure)) behavioralCombinationBonus = Math.max(behavioralCombinationBonus, 22);
    if (semanticHooks.some(function (hook) { return hook.kind === "account_access"; })
      && (intent.highRiskActionDemand || intent.coercivePressure)) behavioralCombinationBonus = Math.max(behavioralCombinationBonus, 24);
    if (semanticHooks.some(function (hook) { return hook.kind === "business_payment_change"; })
      && (hasUrgencyOrSecrecy || intent.highRiskActionDemand)) behavioralCombinationBonus = Math.max(behavioralCombinationBonus, 24);
    const directActionCombinationBonus = intent.coercivePressure && intent.highRiskActionDemand ? 45 : 0;
    const combinationBonus = Math.max(directActionCombinationBonus, behavioralCombinationBonus);
    score += combinationBonus;
    const meaningfulWords = normalized.match(/[\p{L}\p{M}\p{N}]+/gu) || [];
    const corroboratingSignals = intent.highRiskActionDemand || intent.imperativeDemand
      || matches.some(function (match) { return ["secrecy", "remote_access_or_link", "call_forwarding", "call_control", "upi_collect_trap", "unsafe_app_install", "sexual_coercion"].indexOf(match.category) !== -1; })
      || linkAnalysis.findings.length > 0;
    if (meaningfulWords.length === 1 && !corroboratingSignals) score = Math.min(score, 20);
    score = Math.max(0, Math.min(100, score));
    const signals = buildSignalBreakdown(matches, intent, combinationBonus);
    signals.linkInspection = linkAnalysis;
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
      signals: signals,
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
