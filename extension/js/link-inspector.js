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
  const MAX_URLS = 4;
  const MAX_EMAILS = 50;
  const SHORTENERS = Object.freeze(["bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "ow.ly", "buff.ly", "cutt.ly", "rb.gy", "shorturl.at", "rebrand.ly", "lnkd.in"]);
  const OFFICIAL_TERMS = /\b(?:bank|banking|kyc|rbi|reserve bank|sbi|state bank|hdfc|icici|axis bank|government|govt|income tax|tax department|police|cyber ?crime|cbi|customs|uidai|aadhaar|passport|court|official|support|security)\b/i;
  const FREE_EMAIL_DOMAINS = Object.freeze(["gmail.com", "googlemail.com", "yahoo.com", "yahoo.co.in", "outlook.com", "hotmail.com", "live.com", "icloud.com", "proton.me", "protonmail.com", "aol.com", "rediffmail.com"]);
  const TRUSTED_ROOTS = Object.freeze({
    "sbi.co.in": ["sbi", "state bank"], "onlinesbi.sbi": ["sbi", "state bank"],
    "hdfcbank.com": ["hdfc"], "icicibank.com": ["icici"], "axisbank.com": ["axis"],
    "rbi.org.in": ["rbi", "reserve bank"], "incometax.gov.in": ["income tax", "tax department"],
    "uidai.gov.in": ["uidai", "aadhaar"], "cybercrime.gov.in": ["cyber crime", "cybercrime"],
    "indiapost.gov.in": ["government", "post"], "passportindia.gov.in": ["passport"]
  });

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

  function addFinding(findings, type, matchedText, reason, contribution, extra) {
    if (findings.length >= 30) return;
    const duplicate = findings.some(function (finding) { return finding.type === type && finding.matchedText === matchedText; });
    if (duplicate) return;
    findings.push(Object.assign({ type: type, matchedText: matchedText, reason: reason, contribution: contribution }, extra || {}));
  }

  function inspectUrl(urlText, findings) {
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
    if (subdomainText && OFFICIAL_TERMS.test(subdomainText)) {
      const trustedRoot = Object.keys(TRUSTED_ROOTS).some(function (trusted) {
        return rootDomain === trusted && TRUSTED_ROOTS[trusted].some(function (term) { return subdomainText.toLowerCase().indexOf(term.replace(/\s+/g, "")) !== -1 || subdomainText.toLowerCase().indexOf(term) !== -1; });
      });
      if (!trustedRoot) {
        addFinding(findings, "deceptive_subdomain", urlText, "Official-sounding words appear in a subdomain, while the registered domain belongs elsewhere.", 30, { host: host });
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
      inspectUrl(candidate, findings);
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
      if (displayName && OFFICIAL_TERMS.test(displayName)) {
        const matchingTrustedDomain = Object.keys(TRUSTED_ROOTS).some(function (trusted) {
          return (domain === trusted || domain.endsWith("." + trusted)) && TRUSTED_ROOTS[trusted].some(function (term) { return displayName.toLowerCase().indexOf(term) !== -1; });
        });
        const freeDomain = FREE_EMAIL_DOMAINS.indexOf(domain) !== -1;
        if (freeDomain || !matchingTrustedDomain) {
          addFinding(findings, "sender_domain_mismatch", address, "The sender display name claims an official organization, but the email domain is free or does not match that organization.", 30, { displayName: displayName, domain: domain, header: header.field });
        }
      }
    });

    // Also inspect an explicit sender-domain label even when no full header is present.
    const senderDomainPattern = /\b(?:sender domain|sender|from domain)\s*:\s*([a-z0-9.-]{1,253}\.[a-z]{2,24})\b/gi;
    boundedMatches(source, senderDomainPattern, 20).forEach(function (match) {
      const domain = match[1].toLowerCase();
      if (OFFICIAL_TERMS.test(source.slice(Math.max(0, match.index - 120), match.index))) {
        addFinding(findings, "sender_domain_mismatch", domain, "An official-sounding sender claim is paired with a sender domain that should be verified independently.", 20, { domain: domain });
      }
    });

    return { urls: urls, emails: emails, headers: headers, upiPayments: upiPayments, findings: findings };
  }

  return Object.freeze({ inspect: inspect, maxTextLength: MAX_TEXT_LENGTH, maxUrlLength: MAX_URL_LENGTH });
});
