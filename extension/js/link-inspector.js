/**
 * @file Local, deterministic inspection of URLs, sender addresses, and UPI URIs.
 * This module parses bounded input only and never performs network requests.
 * @module CallGuardLinkInspector
 */
(function (root, factory) {
  "use strict";
  const inspector = factory();
  if (typeof module === "object" && module && module.exports) module.exports = inspector;
  if (root) root.CallGuardLinkInspector = inspector;
})(typeof globalThis !== "undefined" ? globalThis : this, function () {
  "use strict";

  const MAX_TEXT_LENGTH = 12000;
  const MAX_URL_LENGTH = 2048;
  const MAX_UPI_LENGTH = 1200;
  const MAX_URLS = 50;
  const MAX_EMAILS = 50;
  const SHORTENERS = Object.freeze(["bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "ow.ly", "buff.ly", "cutt.ly", "rb.gy", "shorturl.at", "rebrand.ly", "lnkd.in"]);
  const OFFICIAL_TERMS = /\b(?:bank|banking|kyc|rbi|reserve bank|sbi|state bank|hdfc|icici|axis bank|government|govt|gov|income tax|tax department|police|cyber ?crime|cbi|customs|uidai|aadhaar|passport|court|official|customer care|security desk|parcel claims|payroll desk|account team|support team)\b/i;
  const GENERIC_ORG_WORDS = new Set(["the", "of", "and", "bank", "banking", "official", "support", "customer", "service", "services", "team", "alert", "alerts", "india", "limited", "ltd", "plc", "group", "finance"]);
  const KNOWN_BRANDS = Object.freeze(["sbi", "statebank", "hdfc", "icici", "axis", "rbi", "uidai", "aadhaar", "incometax", "cybercrime", "indiapost", "passportindia", "cbi", "paypal"]);
  const DECEPTIVE_DOMAIN_TERMS = /(?:kyc|secure|verify|verification|update|login|support|account|online|alert|blocked|refund)/i;
  const FREE_EMAIL_DOMAINS = Object.freeze(["gmail.com", "googlemail.com", "yahoo.com", "yahoo.co.in", "outlook.com", "hotmail.com", "live.com", "icloud.com", "proton.me", "protonmail.com", "aol.com", "rediffmail.com"]);
  const BRAND_NAME_ALIASES = Object.freeze([
    ["state bank of india", "sbi"], ["state bank", "sbi"],
    ["reserve bank of india", "rbi"], ["reserve bank", "rbi"],
    ["aadhaar", "uidai"], ["income tax department", "incometax"],
    ["tax department", "incometax"], ["cyber crime", "cybercrime"],
    ["passport seva", "passportindia"]
  ]);
  // Exact first-party roots used only to avoid labelling those URL hosts as
  // deceptive. Sender identity is evaluated separately from display/domain fit.
  const OFFICIAL_URL_ROOTS = new Set([
    "sbi.co.in", "onlinesbi.sbi", "hdfcbank.com", "icicibank.com", "axisbank.com",
    "rbi.org.in", "incometax.gov.in", "uidai.gov.in", "cybercrime.gov.in",
    "indiapost.gov.in", "passportindia.gov.in"
  ]);
  const STRONG_OFFICIAL_CLAIM = /\b(?:state bank of india|sbi|hdfc|icici|axis|rbi|reserve bank|uidai|aadhaar|income tax|tax department|cyber ?crime|cbi|customs|passport|government|police|court)\b/i;
  const LOOKALIKE_CONFUSABLES = Object.freeze({ "0": "o", "1": "l", "3": "e", "5": "s", "8": "b" });

  function trimUrlCandidate(value) {
    return value.slice(0, MAX_URL_LENGTH).replace(/[.,!?;:)}\]>]+$/g, "");
  }

  function boundedMatches(text, pattern, limit) {
    const found = [];
    pattern.lastIndex = 0;
    let match;
    while (found.length < limit && (match = pattern.exec(text)) !== null) {
      found.push(match);
      if (!match[0].length) pattern.lastIndex += 1;
    }
    return found;
  }

  function extractEmails(source, limit) {
    const found = [];
    let atIndex = source.indexOf("@");
    while (atIndex !== -1 && found.length < limit) {
      let localStart = atIndex;
      while (localStart > 0 && atIndex - localStart < 64 && /[A-Z0-9.!#$%&'*+/=?^_`{|}~-]/i.test(source.charAt(localStart - 1))) localStart -= 1;
      const localPart = source.slice(localStart, atIndex);
      let domainEnd = atIndex + 1;
      while (domainEnd < source.length && domainEnd - atIndex <= 254 && /[A-Z0-9.-]/i.test(source.charAt(domainEnd))) domainEnd += 1;
      const domain = source.slice(atIndex + 1, domainEnd);
      const leftIsTokenContinuation = localStart > 0 && /[A-Z0-9.!#$%&'*+/=?^_`{|}~-]/i.test(source.charAt(localStart - 1));
      const rightIsTooLong = domainEnd < source.length && /[A-Z0-9.-]/i.test(source.charAt(domainEnd));
      const validDomain = domain.length <= 253 && /^(?:[A-Z0-9](?:[A-Z0-9-]{0,61}[A-Z0-9])?\.)+[A-Z]{2,63}$/i.test(domain);
      if (localPart.length > 0 && localPart.length <= 64 && !localPart.startsWith(".") && !localPart.endsWith(".")
        && !leftIsTokenContinuation && !rightIsTooLong && validDomain) {
        found.push({ value: localPart + "@" + domain, index: localStart });
      }
      atIndex = source.indexOf("@", atIndex + 1);
    }
    return found;
  }

  function parseUrl(value) {
    let candidate = value;
    if (/^www\./i.test(candidate)) candidate = "https://" + candidate;
    if (/^\/\//.test(candidate)) candidate = "https:" + candidate;
    try {
      const parsed = new URL(candidate);
      if (parsed.protocol !== "http:" && parsed.protocol !== "https:") return null;
      return parsed;
    } catch (_error) {
      return null;
    }
  }

  function isIpAddress(hostname) {
    const host = hostname.replace(/^\[|\]$/g, "");
    if (/^\d{1,3}(?:\.\d{1,3}){3}$/.test(host)) {
      return host.split(".").every(function (part) { return Number(part) <= 255; });
    }
    return host.indexOf(":") !== -1 && /^[0-9a-f:.]+$/i.test(host);
  }

  function registrableApproximation(host) {
    const labels = host.toLowerCase().split(".").filter(Boolean);
    if (labels.length < 2) return host.toLowerCase();
    const twoLevelSuffix = /^(?:co|com|org|net|gov|ac)\.(?:in|uk|au|nz|jp|br|sg|za)$/;
    const lastTwo = labels.slice(-2).join(".");
    return twoLevelSuffix.test(lastTwo) && labels.length >= 3 ? labels.slice(-3).join(".") : lastTwo;
  }

  function canonicalToken(value) {
    return value.toLowerCase().replace(/[01358]/g, function (character) { return LOOKALIKE_CONFUSABLES[character] || character; });
  }

  function isOneEditApart(left, right) {
    if (Math.abs(left.length - right.length) > 1) return false;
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

  function hasUrgentSensitiveAction(source) {
    const pressure = /\b(?:urgent(?:ly)?|immediately|right away|act now|today|tonight|before (?:your|the|\d)|within \w+ (?:minutes?|hours?)|will be blocked|account (?:locked|suspended)|access (?:is )?paused|session expires?)\b/i.test(source);
    const action = /\b(?:verify|confirm|enter|share|send|read|provide|pay|transfer|approve|submit|update|call|add|scan|open)\b/i.test(source);
    const sensitiveTarget = /\b(?:otp|code|token|pin|password|login|account|access|session|kyc|payment|bank|card|funds|deposit|fee|support desk|security digits|cvv)\b/i.test(source);
    const paymentClaim = /\b(?:refund|parcel claim|delivery claim|payment dispute|account recovery)\b/i.test(source);
    return action && sensitiveTarget && (pressure || paymentClaim);
  }

  function addFinding(findings, type, matchedText, reason, contribution, extra) {
    if (findings.length >= 300) return;
    const duplicate = findings.some(function (finding) { return finding.type === type && finding.matchedText === matchedText; });
    if (duplicate) return;
    findings.push(Object.assign({ type: type, matchedText: matchedText, reason: reason, contribution: contribution }, extra || {}));
  }

  function senderDomainMismatch(displayName, domain, urgentSensitiveAction) {
    const normalizedName = displayName.toLowerCase();
    const rootDomain = registrableApproximation(domain.toLowerCase());
    const freeDomain = FREE_EMAIL_DOMAINS.indexOf(rootDomain) !== -1;
    if (freeDomain) return true;

    const nameTerms = normalizedName.match(/[a-z0-9]+/g) || [];
    const entityTerms = nameTerms.filter(function (term) { return term.length >= 4 && !GENERIC_ORG_WORDS.has(term); });
    const rootLabels = rootDomain.split(".").map(canonicalToken);
    const rootCompactRaw = rootDomain.replace(/[^a-z0-9]/g, "");
    const rootCompact = canonicalToken(rootCompactRaw);
    const normalizedCompactName = normalizedName.replace(/[^a-z0-9]/g, "");
    const brandClaim = KNOWN_BRANDS.filter(function (brand) { return normalizedCompactName.indexOf(brand) !== -1; });
    const brandInDomain = KNOWN_BRANDS.some(function (brand) { return rootCompactRaw.indexOf(brand) !== -1; });
    const aliasedBrandClaim = BRAND_NAME_ALIASES.some(function (alias) {
      return normalizedCompactName.indexOf(alias[0].replace(/[^a-z0-9]/g, "")) !== -1
        && rootCompactRaw.indexOf(alias[1]) !== -1;
    });
    const entityMatchesDomain = entityTerms.some(function (term) {
      const canonicalName = canonicalToken(term);
      return rootLabels.some(function (label) { return label.indexOf(canonicalName) !== -1 || canonicalName.indexOf(label) !== -1; });
    });
    const confusableLookalike = entityTerms.some(function (term) {
      const canonicalName = canonicalToken(term);
      return rootCompact !== rootCompactRaw && rootCompact.indexOf(canonicalName) !== -1 && rootCompactRaw.indexOf(term) === -1;
    });
    const oneEditLookalike = entityTerms.some(function (term) {
      return term.length >= 5 && rootLabels.some(function (label) { return isOneEditApart(label, term); });
    });
    const deceptiveBrandDomain = brandInDomain && /-/.test(rootDomain) && DECEPTIVE_DOMAIN_TERMS.test(rootDomain);
    // Compare the claimed identity with the domain itself. Generic labels such
    // as "bank", "service", and "support" are not identities on their own;
    // unfamiliar custom domains remain neutral unless the message also urges
    // a sensitive action through a host that does not resemble the sender.
    return deceptiveBrandDomain || (brandClaim.length > 0 && !brandInDomain && !aliasedBrandClaim)
      || confusableLookalike || oneEditLookalike
      || (entityTerms.length > 0 && !entityMatchesDomain && Boolean(urgentSensitiveAction));
  }

  function inspectUrl(urlText, findings, source) {
    const parsed = parseUrl(urlText);
    if (!parsed) return;
    const host = parsed.hostname.toLowerCase().replace(/\.$/, "");
    if (host.indexOf("xn--") !== -1) {
      addFinding(findings, "idn_punycode", urlText, "The address uses an encoded internationalized domain that can hide lookalike characters.", 30, { host: host });
    }
    if (isIpAddress(host)) {
      addFinding(findings, "raw_ip_url", urlText, "The link points directly to a numeric or IPv6 address instead of a recognizable domain.", 25, { host: host });
    }
    if (SHORTENERS.indexOf(host) !== -1) {
      addFinding(findings, "shortened_url", urlText, "A URL shortener hides the final destination until the link is opened.", 12, { host: host });
    }

    const rootDomain = registrableApproximation(host);
    const labels = host.split(".");
    const subdomainText = labels.slice(0, Math.max(0, labels.length - rootDomain.split(".").length)).join(".");
    const hostText = host.replace(/[^a-z0-9.-]/g, " ");
    const knownBrandInHost = KNOWN_BRANDS.some(function (brand) { return hostText.replace(/[^a-z0-9]/g, "").indexOf(brand) !== -1; });
    const publicAgencyInHost = /\b(?:government|govt|gov|police|customs|passport|cybercrime|cbi|uidai|aadhaar|rbi)\b/i.test(hostText);
    const bankPortalInHost = /\bbank\b/i.test(hostText) && /\b(?:kyc|secure|verify|verification|update|login|account|online|alert|blocked|refund)\b/i.test(hostText);
    if (knownBrandInHost || publicAgencyInHost || bankPortalInHost) {
      const trustedRoot = OFFICIAL_URL_ROOTS.has(rootDomain);
      if (!trustedRoot) {
        addFinding(findings, "deceptive_subdomain", urlText, "Official-sounding words appear in the domain or a subdomain, but the registered domain is not a recognized official domain.", 30, { host: host });
      }
    }

    let decodedPath = parsed.pathname + " " + parsed.search;
    try { decodedPath = decodeURIComponent(decodedPath).toLowerCase(); } catch (_error) { decodedPath = decodedPath.toLowerCase(); }
    const officialClaimInPath = KNOWN_BRANDS.some(function (brand) { return decodedPath.replace(/[^a-z0-9]/g, "").indexOf(brand) !== -1; })
      || /\b(?:government|govt|police|customs|passport|cybercrime|cbi|uidai|aadhaar|rbi)\b/i.test(decodedPath);
    const sensitivePath = /\b(?:kyc|login|sign in|verify|verification|account|otp|payment|secure|update|claim|refund)\b/i.test(decodedPath);
    if (officialClaimInPath && sensitivePath && !knownBrandInHost && !publicAgencyInHost) {
      addFinding(findings, "deceptive_path", urlText, "The URL path imitates an official bank or agency action while the registered host does not belong to that organization.", 28, { host: host, path: parsed.pathname.slice(0, 240) });
    }

    if (hasUrgentSensitiveAction(source) && /\b(?:auth|login|sign-?in|verify|account|claim|refund|secure|update)\b/i.test(parsed.pathname + " " + parsed.search)
      && !OFFICIAL_URL_ROOTS.has(rootDomain)) {
      addFinding(findings, "urgent_sensitive_url", urlText, "A sensitive account or payment page is paired with an urgent request to act. Verify the destination independently.", 22, { host: host, path: parsed.pathname.slice(0, 240) });
    }

    const redirectKeys = ["url", "redirect", "redirect_url", "next", "continue", "target", "dest", "destination", "return", "return_url"];
    for (let index = 0; index < redirectKeys.length; index += 1) {
      const targetText = parsed.searchParams.get(redirectKeys[index]);
      if (!targetText || targetText.length > MAX_URL_LENGTH) continue;
      const target = parseUrl(targetText);
      if (!target || registrableApproximation(target.hostname.toLowerCase()) === rootDomain) continue;
      const targetHost = target.hostname.toLowerCase();
      const targetLooksOfficial = KNOWN_BRANDS.some(function (brand) { return targetHost.replace(/[^a-z0-9]/g, "").indexOf(brand) !== -1; })
        || /\b(?:government|govt|police|customs|passport|cybercrime|cbi|uidai|aadhaar|rbi)\b/i.test(targetHost);
      if (hasUrgentSensitiveAction(source) || targetLooksOfficial) {
        addFinding(findings, "deceptive_redirect", urlText, "The URL redirects to a different registered domain in a message with an official claim or urgent sensitive action.", 30, { host: host, targetHost: targetHost });
        break;
      }
    }

    if (/\.(?:apk|exe|msi|bat|cmd|com|scr|jar|dmg|pkg|ps1|vbs|zip|rar)(?:$|\/)/i.test(parsed.pathname)) {
      addFinding(findings, "dangerous_download", urlText, "The link points to an executable, app package, script, or archive that can install harmful software.", 30, { host: host });
    }
  }

  function inspect(text) {
    const source = typeof text === "string" ? text.slice(0, MAX_TEXT_LENGTH) : "";
    const findings = [];
    const urls = [];
    const urlPattern = /(?:https?:\/\/|www\.)[^\s<>"']{1,2048}/giu;
    boundedMatches(source, urlPattern, MAX_URLS).forEach(function (match) {
      const candidate = trimUrlCandidate(match[0]);
      if (!candidate || urls.indexOf(candidate) !== -1) return;
      urls.push(candidate);
      inspectUrl(candidate, findings, source);
    });

    const upiPayments = [];
    const upiPattern = /upi:\/\/pay\?[^\s<>"']{1,1200}/giu;
    boundedMatches(source, upiPattern, 10).forEach(function (match) {
      const uri = trimUrlCandidate(match[0]).slice(0, MAX_UPI_LENGTH);
      if (upiPayments.indexOf(uri) !== -1) return;
      upiPayments.push(uri);
      let details = {};
      try {
        const parsed = new URL(uri);
        details = {
          payeeName: (parsed.searchParams.get("pn") || "").slice(0, 100),
          payeeAddress: (parsed.searchParams.get("pa") || "").slice(0, 120),
          amount: (parsed.searchParams.get("am") || "").slice(0, 30),
          currency: (parsed.searchParams.get("cu") || "").slice(0, 8)
        };
      } catch (_error) { /* Keep the bounded URI visible as an opaque payment payload. */ }
      addFinding(findings, "upi_payment_uri", uri, "A UPI payment URI contains a payment destination; verify the recipient and amount before approving it.", 18, details);
    });

    const emails = extractEmails(source, MAX_EMAILS).map(function (match) { return match.value.slice(0, 254); });
    const headers = [];
    const headerPattern = /(?:^|[\r\n])\s*(From|Reply-To)\s*:\s*([^\r\n]{1,500})/gim;
    boundedMatches(source, headerPattern, 20).forEach(function (match) {
      const line = match[2].slice(0, 500);
      const addressMatch = extractEmails(line, 1)[0];
      if (!addressMatch) return;
      const address = addressMatch.value.slice(0, 254);
      const at = address.lastIndexOf("@");
      const domain = address.slice(at + 1).toLowerCase();
      const beforeAddress = line.replace(address, "").replace(/[<>\[\]"]+/g, " ").trim();
      const displayName = beforeAddress.replace(/\s+/g, " ").slice(0, 120);
      const header = { field: match[1].toLowerCase(), address: address, domain: domain, displayName: displayName };
      headers.push(header);
      const claimsOrganization = OFFICIAL_TERMS.test(displayName)
        || KNOWN_BRANDS.some(function (brand) { return displayName.toLowerCase().replace(/[^a-z0-9]/g, "").indexOf(brand) !== -1; });
      if (displayName && claimsOrganization && senderDomainMismatch(displayName, domain, hasUrgentSensitiveAction(source))) {
          addFinding(findings, "sender_domain_mismatch", address, "The sender display name claims an official organization, but the email domain is free or does not match that organization.", 30, { displayName: displayName, domain: domain, header: header.field });
      }
    });

    // Also inspect an explicit sender-domain label even when no full header is present.
    const senderDomainPattern = /\b(?:sender domain|sender|from domain)\s*:\s*([a-z0-9.-]{1,253}\.[a-z]{2,24})\b/gi;
    boundedMatches(source, senderDomainPattern, 20).forEach(function (match) {
      const domain = match[1].toLowerCase();
      if (STRONG_OFFICIAL_CLAIM.test(source.slice(Math.max(0, match.index - 120), match.index))) {
        addFinding(findings, "sender_domain_mismatch", domain, "An official-sounding sender claim is paired with a sender domain that should be verified independently.", 20, { domain: domain });
      }
    });

    if (hasUrgentSensitiveAction(source)) {
      headers.forEach(function (header) {
        if (!OFFICIAL_TERMS.test(header.displayName)) return;
        const senderRoot = registrableApproximation(header.domain);
        urls.forEach(function (urlText) {
          const parsed = parseUrl(urlText);
          if (!parsed || registrableApproximation(parsed.hostname.toLowerCase()) === senderRoot) return;
          addFinding(findings, "sender_domain_mismatch", urlText, "An urgent request for sensitive information pairs an official-sounding sender with a link on an unrelated registered domain.", 30, { displayName: header.displayName, domain: header.domain, linkHost: parsed.hostname.toLowerCase(), header: header.field });
        });
      });
    }

    return { urls: urls, emails: emails, headers: headers, upiPayments: upiPayments, findings: findings };
  }

  return Object.freeze({ inspect: inspect, maxTextLength: MAX_TEXT_LENGTH, maxUrlLength: MAX_URL_LENGTH });
});
