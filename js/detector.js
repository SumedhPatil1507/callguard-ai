(function (root, factory) {
  "use strict";

  const detector = factory();
  if (typeof module === "object" && module && module.exports) module.exports = detector;
  if (root) root.CallGuardDetector = detector;
})(typeof globalThis !== "undefined" ? globalThis : this, function () {
  "use strict";

  const MAX_INPUT_LENGTH = 8000;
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
      whyItMatters: "Scammers may borrow the names of officials or financial institutions to make demands feel compulsory.",
      exact: ["digital arrest", "bank manager", "kyc department", "cyber cell", "cyber police", "central bureau of investigation", "customs", "magistrate", "police", "cbi", "rbi"],
      variants: ["cyber crime unit", "cybercrime unit", "reserve bank of india", "bank kyc team", "kyc verification team", "officer from the police", "calling from the bank", "pol ice", "team claiming to be from the bank"],
      fuzzyWords: ["digital", "arrest", "manager", "magistrate", "investigation", "cybercrime", "cybercell", "police"]
    }),
    Object.freeze({
      id: "urgency-deadline",
      category: "urgency",
      weight: 25,
      label: "Urgency or deadline pressure",
      whyItMatters: "Artificial deadlines and threats are used to stop people from checking a request calmly.",
      exact: ["immediately", "urgent", "within 2 hours", "within 24 hours", "last chance", "act now", "account blocked", "account suspended", "arrest warrant", "final warning", "urgent action required"],
      variants: ["right away", "without delay", "within the next hour", "within a few hours", "within two hours", "within twenty four hours", "within 2 hrs", "within 24 hrs", "expires today", "limited time", "you will be arrested", "account will be blocked", "account will be suspended"],
      fuzzyWords: ["immediately", "urgent", "suspended", "blocked", "warrant", "chance", "warning", "expires", "deadline"]
    }),
    Object.freeze({
      id: "payment-credential-remote-access",
      category: "payment_or_access",
      weight: 25,
      label: "Payment, verification-code, or remote-access pressure",
      whyItMatters: "A request to reveal a code, move money, or give device access can enable theft or account takeover.",
      exact: ["one time password", "one time code", "otp", "cvv", "upi", "gift card", "transfer money", "send money", "anydesk", "teamviewer", "quicksupport", "screen share", "remote access", "pin"],
      variants: ["share your code", "tell me the code", "read out the code", "enter your card details", "install a remote support app", "install this app", "share your screen", "move funds to a safe account", "make a test payment", "any desk", "team viewer", "quick support"],
      fuzzyWords: ["password", "transfer", "anydesk", "teamviewer", "quicksupport", "remote", "payment", "giftcard"]
    }),
    Object.freeze({
      id: "secrecy-isolation",
      category: "secrecy",
      weight: 20,
      label: "Secrecy or isolation demand",
      whyItMatters: "Scammers often isolate people from trusted family, bank staff, or other sources of advice.",
      exact: ["don't tell anyone", "do not tell anyone", "keep this confidential", "stay on the line", "do not disconnect", "don't disconnect", "do not call the bank", "don't call the bank", "do not call your family", "don't call your family"],
      variants: ["keep this between us", "do not speak to anyone", "do not discuss this", "remain on the call", "do not hang up", "do not contact your bank", "do not tell your family", "do not call the saved number", "don't call the saved number", "do not call the number saved in your contacts", "don't call the number saved in your contacts"],
      fuzzyWords: ["confidential", "disconnect", "anyone", "between", "family"]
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
    const alternatives = phrases.slice().sort(function (left, right) { return right.length - left.length; }).map(function (phrase) {
      return phrase.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    });
    return new RegExp("(^|[^\\p{L}\\p{N}_])(" + alternatives.join("|") + ")(?=$|[^\\p{L}\\p{N}_])", "gu");
  }

  RULES.forEach(function (rule) {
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

  function normalizeText(input) {
    const bounded = input.slice(0, MAX_INPUT_LENGTH);
    let text;
    if (/[^\x00-\x7F]/.test(bounded)) {
      text = bounded
        .normalize("NFKD")
        .replace(/\p{M}/gu, "")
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
      .replace(/[^\p{L}\p{N}'_|]+/gu, " ")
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

  function neutralResult(wasTruncated, inputLength) {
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
      meta: { inputLength: inputLength, processedLength: 0, wasTruncated: wasTruncated, rulesVersion: "stage-02.2" },
    };
  }

  function tierFor(score) {
    for (let index = 0; index < TIERS.length; index += 1) {
      if (score >= TIERS[index].min) return TIERS[index].name;
    }
    return "Likely Safe";
  }

  function analyze(input) {
    if (typeof input !== "string") return neutralResult(false, 0);

    const wasTruncated = input.length > MAX_INPUT_LENGTH;
    const boundedInput = input.slice(0, MAX_INPUT_LENGTH);
    if (!boundedInput.trim()) return neutralResult(wasTruncated, input.length);

    const normalized = normalizeText(boundedInput);
    const matches = [];
    let score = 0;

    for (let ruleIndex = 0; ruleIndex < RULES.length; ruleIndex += 1) {
      const rule = RULES[ruleIndex];
      let selected = findPhraseMatch(normalized, PHRASE_PATTERNS[rule.id].exact, 1.0, rule);
      if (!selected) selected = findPhraseMatch(normalized, PHRASE_PATTERNS[rule.id].variants, 0.6, rule);
      if (!selected) selected = findFuzzyMatch(normalized, rule);

      if (selected) {
        const contribution = Math.round(rule.weight * selected.confidence);
        score += contribution;
        matches.push({
          category: rule.category,
          label: rule.label,
          matchedText: selected.phrase,
          confidence: selected.confidence,
          contribution: contribution,
          whyItMatters: rule.whyItMatters
        });
      }
    }

    score = Math.max(0, Math.min(100, score));
    const tier = tierFor(score);
    const summary = matches.length
      ? matches.map(function (match) { return match.label; }).join("; ") + ". Use the steps below to check safely."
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
        rulesVersion: "stage-02.2"
      }
    };
  }

  // Warm the bounded normalization and token paths once so the first pasted
  // message avoids a cold-start latency spike on slower mobile devices.
  analyze("Routine message received. No action is needed at this time.");

  return Object.freeze({ analyze: analyze, maxInputLength: MAX_INPUT_LENGTH });
});
