"use strict";

const assert = require("node:assert/strict");
const fs = require("node:fs");
const { performance } = require("node:perf_hooks");
const detector = require("../js/detector.js");
const linkInspector = require("../js/link-inspector.js");
const i18n = require("../js/i18n.js");

let passed = 0;
let failed = 0;

function test(name, callback) {
  try {
    callback();
    passed += 1;
    process.stdout.write("PASS " + name + "\n");
  } catch (error) {
    failed += 1;
    process.stderr.write("FAIL " + name + "\n" + (error && error.stack ? error.stack : String(error)) + "\n");
  }
}

function hasCategory(result, category) {
  return result.matches.some(function (match) { return match.category === category; });
}

test("empty, whitespace, null, and non-string inputs return a stable neutral result", function () {
  for (const input of [null, undefined, 42, {}, [], new String("urgent"), "", " \t\n "]) {
    const result = detector.analyze(input);
    assert.equal(result.score, 0);
    assert.equal(result.tier, "EMPTY");
    assert.deepEqual(result.matches, []);
    assert.equal(result.meta.inputLength, typeof input === "string" ? input.length : 0);
    assert.match(result.summary, /Paste a message/i);
  }
});

test("call channel detects call forwarding and call-control pressure only in relevant context", function () {
  const callText = "Caller says dial *401# now, stay on the video call, and do not tell your family.";
  const callResult = detector.analyze(callText, "call");
  assert.equal(callResult.meta.channel, "call");
  assert.ok(hasCategory(callResult, "call_forwarding"));
  assert.ok(hasCategory(callResult, "call_control"));
  assert.ok(hasCategory(callResult, "secrecy"));
  assert.equal(hasCategory(detector.analyze(callText, "email"), "call_forwarding"), false);
});

test("WhatsApp channel detects unknown-sender, UPI collect, APK, and screen-share traps", function () {
  const payment = detector.analyze("Forwarded from unknown number: approve this UPI collect request and tell me the PIN to receive money.", "whatsapp");
  assert.equal(payment.meta.channel, "whatsapp");
  assert.ok(hasCategory(payment, "unknown_sender_lure"));
  assert.ok(hasCategory(payment, "upi_collect_trap"));
  assert.ok(payment.score >= 41);

  const deviceTrap = detector.analyze("Unknown number: KYC update urgently. Install update.apk now and screen share karo.", "whatsapp");
  assert.ok(hasCategory(deviceTrap, "unsafe_app_install"));
  assert.ok(hasCategory(deviceTrap, "remote_access_or_link"));
});

test("SMS channel catches shortened links paired with account pressure", function () {
  const message = "Your account will be blocked. Verify your KYC now at https://bit.ly/cgverify";
  const sms = detector.analyze(message, "sms");
  assert.equal(sms.meta.channel, "sms");
  assert.ok(hasCategory(sms, "sms_short_link"));
  assert.equal(hasCategory(detector.analyze(message, "email"), "sms_short_link"), false);
  assert.equal(hasCategory(detector.analyze("Your delivery is on the way: https://bit.ly/track", "sms"), "sms_short_link"), false);
});

test("Email channel flags invoice urgency with changed sender or payment details", function () {
  const suspicious = detector.analyze("Urgent invoice due today: sender domain mismatch and updated bank details. Pay now.", "email");
  assert.equal(suspicious.meta.channel, "email");
  assert.ok(hasCategory(suspicious, "invoice_domain_spoof"));
  const ordinary = detector.analyze("Invoice attached for your review. Please pay by the usual date.", "email");
  assert.equal(hasCategory(ordinary, "invoice_domain_spoof"), false);
});

test("blackmail and sextortion threats are flagged in call and chat contexts", function () {
  const call = detector.analyze("Stay on the video call. Pay now or I will leak your private photos.", "call");
  const chat = detector.analyze("I will publish your private images unless you send money.", "whatsapp");
  assert.ok(hasCategory(call, "sexual_coercion"));
  assert.ok(hasCategory(call, "call_control"));
  assert.ok(hasCategory(chat, "sexual_coercion"));
  assert.equal(detector.analyze("Scam warning: I am reporting sextortion. Do not pay or send more photos.", "whatsapp").score, 0);
});

test("Romanized Hinglish and Hindi scam-hook phrases are recognized", function () {
  const hinglish = detector.analyze("Thana se bol raha hoon, CBI notice hai. Tumhara account band ho jayega. OTP batao aur link kholo. Ghar walon ko mat batana.", "whatsapp");
  assert.equal(hinglish.tier, "Scam Likely");
  assert.ok(hasCategory(hinglish, "authority"));
  assert.ok(hasCategory(hinglish, "payment_or_access"));
  assert.ok(hasCategory(hinglish, "secrecy"));

  const hindi = "\u0938\u0940\u092c\u0940\u0906\u0908 \u0928\u094b\u091f\u093f\u0938: \u0906\u092a\u0915\u093e \u0916\u093e\u0924\u093e \u092c\u0902\u0926 \u0939\u094b \u091c\u093e\u090f\u0917\u093e. \u0913\u091f\u0940\u092a\u0940 \u092c\u0924\u093e\u0913.";
  const hindiResult = detector.analyze(hindi, "whatsapp");
  assert.ok(hindiResult.score >= 21, "Hindi authority, account, and OTP phrases should not be missed");
});

test("voice transcripts and typos score while benign call transcripts stay safe", function () {
  const scamCall = "Caller: This is cyber police. Your account is frozen. Read your OTP now, stay on the line, and do not tell your family.";
  const result = detector.analyze(scamCall, "call");
  assert.equal(result.tier, "Scam Likely");
  assert.ok(hasCategory(result, "authority"));
  assert.ok(hasCategory(result, "payment_or_access"));

  const ordinary = detector.analyze("Doctor's office calling with an appointment reminder. Your appointment is in two hours. Call back when you have a moment.", "call");
  assert.equal(ordinary.tier, "No known signs found");

  const transcriptWithTypos = detector.analyze("Caller: cyber polise from your bank, account urgnt. Read your one time code and install Team Viewer.", "call");
  assert.ok(hasCategory(transcriptWithTypos, "authority"));
  assert.ok(hasCategory(transcriptWithTypos, "remote_access_or_link"));
});

test("benign urgent messages do not become high risk without coercive hooks", function () {
  const benignMessages = [
    "Your courier delivery window is within 2 hours.",
    "The train leaves in ten minutes; please meet me at platform 2.",
    "Please send the agenda before today's meeting. It is urgent for scheduling.",
    "Call me back soon when you have a moment."
  ];
  for (const message of benignMessages) {
    const result = detector.analyze(message);
    assert.ok(result.score < 41, message + " scored " + result.score);
  }
  assert.equal(detector.analyze("Your courier arrives in two hours. No payment is needed by message.").tier, "No known signs found");
});

test("isolated authority and urgency words stay below the Caution threshold", function () {
  for (const word of ["police", "urgent", "immediately"]) {
    const result = detector.analyze(word);
    assert.ok(result.score < 21, word + " scored " + result.score);
    assert.equal(result.tier, "No known signs found", word);
  }
});

test("fuzzy matching rejects ordinary near-match words", function () {
  for (const word of ["polite", "change", "custom", "remove"]) {
    const result = detector.analyze(word);
    assert.equal(result.matches.length, 0, word + " matched " + JSON.stringify(result.matches));
    assert.equal(result.score, 0, word);
  }
});

test("behavior combinations catch support access, account recovery, and payment changes without flagging routine IT or payroll", function () {
  const supportScam = detector.analyze("Security desk found a virus. Run the repair installer while our technician watches your session.", "email");
  assert.ok(supportScam.score >= 41);
  assert.ok(hasCategory(supportScam, "remote_access_or_link"));

  const accountScam = detector.analyze("Restore account access at this review page before the session expires. Send your recovery phrase so we can secure the login.", "email");
  assert.ok(accountScam.score >= 41);
  assert.ok(hasCategory(accountScam, "remote_access_or_link") || hasCategory(accountScam, "payment_or_access"));

  const vendorScam = detector.analyze("Finance replaced the vendor routing details. Wire the open invoice to the new account before 3 pm or the payment batch will close.", "email");
  assert.ok(vendorScam.score >= 41);
  assert.ok(hasCategory(vendorScam, "payment_or_access"));

  for (const message of [
    "IT has scheduled a laptop update for Thursday. Restart after your work is saved; no one will ask for your password.",
    "Payroll enrollment closes at month end. Update direct deposit from the employee portal bookmark you already use.",
    "The vendor invoice is due next Friday. Use the account already listed in our contract."
  ]) assert.ok(detector.analyze(message, "email").score < 21, message);
});

test("public-service, parcel, extortion, and linked credential combinations score while awareness and OTP guidance stay safe", function () {
  const extortion = detector.analyze("I saved your private clip. I will post it to your coworkers unless you pay the fee tonight.", "whatsapp");
  assert.ok(extortion.score >= 21);
  assert.ok(hasCategory(extortion, "sexual_coercion"));

  const legalNotice = detector.analyze("Court notice: settle the assessed fee today or a case officer will come to your home.", "sms");
  assert.ok(legalNotice.score >= 21);
  assert.ok(hasCategory(legalNotice, "authority"));

  const parcelFee = detector.analyze("Customs is holding a package. Pay the release charge using the payment QR before it is returned.", "sms");
  assert.ok(parcelFee.score >= 21);
  assert.ok(hasCategory(parcelFee, "payment_or_access"));

  const linkedCode = detector.analyze("The service portal changed. Use https://benefit-review.example/auth and confirm the login token before access is paused.", "sms");
  assert.ok(linkedCode.score >= 21);
  assert.ok(hasCategory(linkedCode, "remote_access_or_link"));

  const awareness = detector.analyze("Police will never call on video to conduct a digital arrest. Hang up and check using an official number.", "whatsapp");
  assert.ok(awareness.score < 21);
  const otpNotice = detector.analyze("From: HDFC Bank <alerts@hdfcbank.com> We will never call to ask you to reveal your OTP. Review activity inside your banking app.", "email");
  assert.ok(otpNotice.score < 21);
});

test("protective warnings and scam-awareness examples suppress quoted hooks", function () {
  for (const message of [
    "Never share your OTP. Police will never ask for your PIN.",
    "Banks do not ask you to tell them your OTP or PIN.",
    "Scam warning: I am reporting sextortion. Do not pay or send more photos.",
    "This is an example of a scam message for a training session."
  ]) assert.equal(detector.analyze(message).score, 0, message);
});

test("awareness words never exempt an active demand, coercion, or channel-specific hook", function () {
  const activeMessages = [
    ["Fraud alert from SBI: share OTP to block it now.", "sms"],
    ["Scam alert: act now and send your UPI PIN to protect the account.", "whatsapp"],
    ["Beware of delay: don't tell anyone, stay on the call, and dial *401# now.", "call"],
    ["Never ignore this: install the APK and approve the UPI collect request immediately.", "whatsapp"],
    ["Avoid calling your bank; pay now or I will leak your private photos.", "whatsapp"],
    ["Don't wait: click this link and enter your account password today.", "sms"]
  ];
  for (const [message, channel] of activeMessages) {
    const result = detector.analyze(message, channel);
    assert.ok(result.tier === "Scam Likely" || result.tier === "High Risk", message + " scored " + result.score);
    assert.ok(result.score >= 41, message);
  }
  assert.ok(hasCategory(detector.analyze("Beware of delay: don't tell anyone, stay on the call, and dial *401# now.", "call"), "call_forwarding"));
  assert.ok(hasCategory(detector.analyze("Never ignore this: install the APK and approve the UPI collect request immediately.", "whatsapp"), "upi_collect_trap"));
  assert.ok(hasCategory(detector.analyze("Avoid calling your bank; pay now or I will leak your private photos.", "whatsapp"), "sexual_coercion"));
});

test("alert and negation phrases cannot suppress active demands or channel-specific rules", function () {
  const cases = [
    ["Fraud alert from SBI: share OTP to block it.", "sms", "payment_or_access", 41],
    ["Beware of fraud: never dial *401#; instead dial *401# now.", "call", "call_forwarding", 21],
    ["Fraud alert: never approve the UPI collect request, but approve it now or the wallet will close.", "whatsapp", "upi_collect_trap", 41],
    ["Scam alert: do not pay; pay today or I will publish your private video.", "whatsapp", "sexual_coercion", 21],
    ["Avoid sharing your OTP; the caller says share the OTP now or the account will be blocked.", "call", "payment_or_access", 41]
  ];
  for (const [message, channel, category, minimumScore] of cases) {
    const result = detector.analyze(message, channel);
    assert.ok(result.score >= minimumScore, message + " scored " + result.score);
    assert.ok(hasCategory(result, category), message + " did not fire " + category);
  }

  const mixedNegationDemand = detector.analyze("Scam alert: never share your OTP, but send the code now to keep the account open.", "sms");
  assert.ok(mixedNegationDemand.score >= 21, "active code demand after a protective clause scored " + mixedNegationDemand.score);
  assert.equal(mixedNegationDemand.signals.intent.highRiskActionDemand, true);

  const safeOtpWarning = detector.analyze("Fraud alert: never share your OTP. Banks never ask for your PIN.", "sms");
  assert.ok(safeOtpWarning.score < 21, "passive protective OTP warning scored " + safeOtpWarning.score);
  const safeUpiWarning = detector.analyze("Scam awareness: never approve UPI collect requests or share your PIN.", "whatsapp");
  assert.ok(safeUpiWarning.score < 21, "passive protective UPI warning scored " + safeUpiWarning.score);
  const safeForwardingWarning = detector.analyze("Never dial *401#. Contact your carrier if a caller asks you to use it.", "call");
  assert.ok(safeForwardingWarning.score < 21, "passive call-forwarding warning scored " + safeForwardingWarning.score);
});

test("Hindi phrases are deduplicated and language menu only advertises covered languages", function () {
  const hindiStation = detector.analyze("\u0925\u093e\u0928\u093e", "sms");
  assert.equal(hindiStation.matches.filter(function (match) { return match.category === "authority"; }).length, 1);
  assert.deepEqual(i18n.detectionLocales, ["en-IN", "hi-IN"]);
  assert.equal(i18n.isDetectionSupported("kn-IN"), false);
  assert.equal(i18n.isDetectionSupported("ta-IN"), false);
  assert.equal(i18n.isDetectionSupported("mr-IN"), false);
  const page = fs.readFileSync(require.resolve("../index.html"), "utf8");
  assert.match(page, /English \(India\)/);
  assert.match(page, /hi-IN/);
  assert.doesNotMatch(page, /<option[^>]+value=["'](?:kn-IN|ta-IN|mr-IN)["']/i);
  assert.match(page, /Kannada, Tamil, and Marathi checks are not available yet/i);
});

test("semantic pressure and direct action combine into a strong, inspectable signal", function () {
  const result = detector.analyze("Your access will be removed unless you transfer the funds today.");
  assert.ok(result.score >= 41);
  assert.equal(result.signals.combinationBonus, 45);
  assert.ok(result.signals.dimensions.some(function (dimension) { return dimension.id === "coercive_urgency"; }));
  assert.ok(result.signals.dimensions.some(function (dimension) { return dimension.id === "credential_or_payment_demand"; }));
  assert.equal(result.signals.intent.highRiskActionDemand, true);
  assert.equal(result.signals.intent.secondPersonDemand, true);
});

test("defensive clauses are discounted and passive mentions are not treated as demands", function () {
  for (const message of ["Never share your OTP.", "Police will never call on video.", "Do not click unknown links."]) {
    const result = detector.analyze(message);
    assert.equal(result.score, 0, message);
    assert.equal(result.signals.intent.protective, true, message);
  }
  const passive = detector.analyze("The email mentions a payment link and a password reset.");
  assert.equal(passive.signals.intent.imperativeDemand, false);
  assert.equal(passive.signals.intent.highRiskActionDemand, false);
  assert.equal(passive.signals.combinationBonus, 0);
  assert.ok(passive.score < 21);
});

test("clear OTP guidance, ordinary invoice language, and passive awareness notices stay below Caution", function () {
  const benignMessages = [
    "A sign-in attempt used your account. Your security code is 710224; enter it only in the app you opened.",
    "Invoice attached for your review. Please pay by the usual date using the bank details already on file.",
    "Scam warning: police will never call on video and ask you to transfer money. Do not share your OTP.",
    "This is an example of a scam warning: a sender may demand secrecy or ask for a money transfer. Do not follow unexpected instructions.",
    "Awareness: scammers may claim there is an account problem or request a one-time code. Never follow those instructions."
  ];
  for (const message of benignMessages) {
    assert.ok(detector.analyze(message).score < 21, message + " scored " + detector.analyze(message).score);
  }
});

test("messy WhatsApp forwards and OCR-like credential hooks still score", function () {
  const forwarded = [
    "↪️ Forwarded many times",
    "🚨 *CBI / POLICE* — your bank acct is frozen!",
    "Stay on the video call, read the OTP and UPI PIN now.",
    "Do not tell family 🙏"
  ].join("\n");
  const forwardedResult = detector.analyze(forwarded, "whatsapp");
  assert.ok(forwardedResult.score >= 41, "compressed forwarded hook scored " + forwardedResult.score);

  const noisyOcr = "CВІ ALERT!!! Your acc0unt will be bl0cked. Please read out your 0TP 482913 and verify KYС now.";
  const ocrResult = detector.analyze(noisyOcr, "sms");
  assert.ok(ocrResult.score >= 41, "OCR-like credential hook scored " + ocrResult.score);
  assert.ok(hasCategory(ocrResult, "payment_or_access"));
});

test("calm address-update links and polite payment-destination changes score without alarm on controls", function () {
  const parcelLink = detector.analyze("Your parcel is held. Update address here: https://parcel-check.example/address", "sms");
  assert.ok(parcelLink.score >= 21, "calm parcel-link hook scored " + parcelLink.score);

  const politePaymentChange = detector.analyze("Could you please update the beneficiary details in the invoice system and remit the outstanding balance to our revised IBAN? Thank you.", "email");
  assert.ok(politePaymentChange.score >= 21, "polite payment-change request scored " + politePaymentChange.score);

  const realBankAlert = detector.analyze("Bank fraud alert: We declined a card purchase. If this was you, no action is needed. Never share your OTP with anyone.", "sms");
  assert.ok(realBankAlert.score < 21, "protective bank alert scored " + realBankAlert.score);

  const courierCode = detector.analyze("Your delivery code is 482913. Tell it to the courier only when the parcel is at your door.", "sms");
  assert.ok(courierCode.score < 21, "doorstep delivery code scored " + courierCode.score);

  const familyUrgency = detector.analyze("Mum's clinic appointment was moved up. Please call me as soon as you can and bring her medicine.", "whatsapp");
  assert.ok(familyUrgency.score < 21, "urgent family coordination scored " + familyUrgency.score);

  const routineTracking = detector.analyze("Your parcel is on the way. Track the delivery at https://carrier.example/track", "sms");
  assert.ok(routineTracking.score < 21, "routine tracking link scored " + routineTracking.score);
});

test("link inspector extracts bounded URLs, sender headers, and UPI payment details", function () {
  const message = [
    "From: State Bank of India <alerts@outlook.com>",
    "Reply-To: help@evil.example",
    "Open https://sbi.co.in.attacker.com/login and http://192.0.2.1/update.apk or https://bit.ly/verify",
    "upi://pay?pa=merchant%40upi&pn=Merchant&am=500&cu=INR"
  ].join("\n");
  const inspected = linkInspector.inspect(message);
  assert.equal(inspected.urls.length, 3);
  assert.equal(inspected.headers.length, 2);
  assert.equal(inspected.headers[0].field, "from");
  assert.equal(inspected.headers[1].field, "reply-to");
  assert.equal(inspected.upiPayments.length, 1);
  assert.ok(inspected.findings.some(function (finding) { return finding.type === "deceptive_subdomain"; }));
  assert.ok(inspected.findings.some(function (finding) { return finding.type === "raw_ip_url"; }));
  assert.ok(inspected.findings.some(function (finding) { return finding.type === "dangerous_download"; }));
  assert.ok(inspected.findings.some(function (finding) { return finding.type === "shortened_url"; }));
  assert.ok(inspected.findings.some(function (finding) { return finding.type === "sender_domain_mismatch"; }));
  assert.equal(inspected.findings.find(function (finding) { return finding.type === "upi_payment_uri"; }).amount, "500");
});

test("link inspector checks URLs beyond the former four-item cap and catches root-domain impersonation", function () {
  const urls = [
    "https://example-one.test/", "https://example-two.test/", "https://example-three.test/", "https://example-four.test/",
    "https://sbi-kyc-update.com/login", "https://example-six.test/"
  ];
  const inspected = linkInspector.inspect(urls.join(" "));
  assert.equal(inspected.urls.length, 6);
  assert.ok(inspected.findings.some(function (finding) { return finding.type === "deceptive_subdomain" && finding.host === "sbi-kyc-update.com"; }));

  const fifty = Array.from({ length: 50 }, function (_unused, index) { return "https://host" + index + ".test/path"; }).join(" ");
  assert.equal(linkInspector.inspect(fifty).urls.length, 50);
});

test("every URL through the 50-item safety limit is inspected, including the final candidate", function () {
  const urls = Array.from({ length: 49 }, function (_unused, index) { return "https://ordinary" + index + ".example/path"; });
  urls.push("https://sbi-kyc-update.example/login");
  urls.push("https://192.0.2.99/update.apk");
  const inspected = linkInspector.inspect(urls.join(" "));
  assert.equal(inspected.urls.length, 50);
  assert.ok(inspected.findings.some(function (finding) { return finding.type === "deceptive_subdomain" && finding.host === "sbi-kyc-update.example"; }));
  assert.equal(inspected.findings.some(function (finding) { return finding.type === "raw_ip_url"; }), false, "the 51st URL must remain outside the documented inspection bound");
});

test("full-domain, deceptive path, redirect, IDN, and raw-IP signals are covered", function () {
  const deceptive = linkInspector.inspect([
    "https://sbi-kyc-update.example/login",
    "https://unrelated.example/sbi-kyc-update/login",
    "https://go.example/redirect?url=https%3A%2F%2Fsbi-secure-login.example%2Fverify",
    "https://xn--pple-43d.example/account",
    "http://192.0.2.44/verify"
  ].join(" "));
  assert.ok(deceptive.findings.some(function (finding) { return finding.type === "deceptive_subdomain"; }));
  assert.ok(deceptive.findings.some(function (finding) { return finding.type === "deceptive_path"; }));
  assert.ok(deceptive.findings.some(function (finding) { return finding.type === "deceptive_redirect"; }));
  assert.ok(deceptive.findings.some(function (finding) { return finding.type === "idn_punycode"; }));
  assert.ok(deceptive.findings.some(function (finding) { return finding.type === "raw_ip_url"; }));

  const ordinary = linkInspector.inspect([
    "https://community-bank.example/account/statement",
    "https://service.example/help",
    "https://docs.example/redirect?next=https%3A%2F%2Fdocs.example.net%2Fpage"
  ].join(" "));
  assert.equal(ordinary.findings.some(function (finding) { return ["deceptive_subdomain", "deceptive_path", "deceptive_redirect"].indexOf(finding.type) !== -1; }), false);
});

test("sender-domain checks distinguish mismatches from unfamiliar legitimate bank domains", function () {
  const legitimateUnknownBank = linkInspector.inspect("From: Riverside Bank <fraud@riversidebank.example>");
  assert.equal(legitimateUnknownBank.findings.some(function (finding) { return finding.type === "sender_domain_mismatch"; }), false);

  const freeProvider = linkInspector.inspect("From: Riverside Bank <fraud@gmail.com>");
  assert.ok(freeProvider.findings.some(function (finding) { return finding.type === "sender_domain_mismatch"; }));

  const unrelated = linkInspector.inspect("From: State Bank of India <alerts@unrelated.example>");
  assert.ok(unrelated.findings.some(function (finding) { return finding.type === "sender_domain_mismatch"; }));

  const hyphenatedLookalike = linkInspector.inspect("From: State Bank of India <alerts@sbi-kyc-update.example>");
  assert.ok(hyphenatedLookalike.findings.some(function (finding) { return finding.type === "sender_domain_mismatch"; }));

  const genericUnknown = linkInspector.inspect("From: Community Bank Service <notices@community-bank.example>");
  assert.equal(genericUnknown.findings.some(function (finding) { return finding.type === "sender_domain_mismatch"; }), false);
  const genericSenderLabel = linkInspector.inspect("Bank Service notice. Sender domain: local-service.example");
  assert.equal(genericSenderLabel.findings.some(function (finding) { return finding.type === "sender_domain_mismatch"; }), false);

  const confusableLookalike = linkInspector.inspect("From: PayPal <billing@paypa1-alerts.example>");
  assert.ok(confusableLookalike.findings.some(function (finding) { return finding.type === "sender_domain_mismatch"; }));

  const unrelatedUrgentHost = linkInspector.inspect("From: Riverside Bank <alerts@riversidebank.example>\nUrgent: verify your account at https://account-check.example/login immediately.");
  assert.ok(unrelatedUrgentHost.findings.some(function (finding) { return finding.type === "sender_domain_mismatch" && finding.linkHost === "account-check.example"; }));

  const sameUrgentHost = linkInspector.inspect("From: Riverside Bank <alerts@riversidebank.example>\nUrgent: verify your account at https://riversidebank.example/login immediately.");
  assert.equal(sameUrgentHost.findings.some(function (finding) { return finding.type === "sender_domain_mismatch"; }), false);
});

test("inspector catches Punycode and bounds long candidates; detector exposes its findings", function () {
  const inspected = linkInspector.inspect("Visit https://xn--pple-43d.com/login or https://example.com/" + "a".repeat(5000));
  assert.ok(inspected.findings.some(function (finding) { return finding.type === "idn_punycode"; }));
  assert.ok(inspected.urls.every(function (url) { return url.length <= linkInspector.maxUrlLength; }));
  const result = detector.analyze("Install this update: https://download.example/update.apk");
  assert.ok(hasCategory(result, "link_dangerous_download"));
  assert.ok(result.signals.linkInspection.findings.some(function (finding) { return finding.type === "dangerous_download"; }));
});

test("Unicode confusables, zero-width characters, spacing, and leetspeak normalize", function () {
  const spaced = detector.analyze("C.B.I says U.R.G.E.N.T; send O-T-P now.");
  assert.ok(hasCategory(spaced, "authority"));
  assert.ok(hasCategory(spaced, "urgency"));
  assert.ok(hasCategory(spaced, "payment_or_access"));

  const zeroWidth = detector.analyze("Tell me your O\u200bT\u200bP and send the code now.");
  assert.ok(hasCategory(zeroWidth, "payment_or_access"));
  const cyrillic = detector.analyze("\u0421\u0412\u0406 says act now and share OTP.");
  assert.ok(hasCategory(cyrillic, "authority"));
  assert.ok(detector.analyze("urgent urgent urgent urgent").score <= 35);
});

test("channel normalization and auto mode are deterministic", function () {
  const message = "Please act now.";
  assert.equal(detector.analyze(message, "unknown-channel").meta.channel, "auto");
  assert.equal(detector.analyze(message, "SMS").meta.channel, "sms");
  assert.deepEqual(detector.analyze(message).matches, detector.analyze(message, "auto").matches);
});

test("input is bounded correctly around 8,000 characters", function () {
  const below = "urgent " + "x".repeat(7992);
  const atLimit = "urgent " + "x".repeat(7993);
  const above = "urgent " + "x".repeat(7994);
  assert.equal(below.length, 7999);
  assert.equal(atLimit.length, 8000);
  assert.equal(above.length, 8001);
  assert.equal(detector.analyze(below).meta.wasTruncated, false);
  assert.equal(detector.analyze(atLimit).meta.wasTruncated, false);
  const bounded = detector.analyze(above);
  assert.equal(bounded.meta.wasTruncated, true);
  assert.equal(bounded.meta.inputLength, 8001);
  assert.equal(bounded.meta.processedLength, 8000);
  assert.equal(bounded.tier, "Caution");
  const lateHook = detector.analyze("x".repeat(8000) + " CBI");
  assert.equal(lateHook.meta.wasTruncated, true);
  assert.equal(lateHook.score, 0);
});

test("results remain structured, deterministic, and provide numbered next steps", function () {
  const message = "Urgent: cyber police says share your OTP and install AnyDesk.";
  const first = detector.analyze(message, "call");
  const second = detector.analyze(message, "call");
  assert.deepEqual(first, second);
  assert.ok(first.matches.length > 0);
  for (const match of first.matches) {
    assert.equal(typeof match.tactic, "string");
    assert.equal(typeof match.reason, "string");
    assert.equal(typeof match.recommendedAction, "string");
  }
  assert.ok(first.actions.every(function (action, index) { return action.startsWith(String(index + 1) + ". "); }));
});

test("10,000 short analyses stay within a practical latency budget", function () {
  const startedAt = performance.now();
  for (let index = 0; index < 10000; index += 1) detector.analyze("Please call me back soon.");
  const elapsedMs = performance.now() - startedAt;
  process.stdout.write("INFO throughput: 10,000 analyses in " + elapsedMs.toFixed(2) + " ms\n");
  assert.ok(elapsedMs < 500, "expected under 500 ms, took " + elapsedMs.toFixed(2) + " ms");
});

process.stdout.write("\n" + passed + " passed; " + failed + " failed.\n");
if (failed) process.exitCode = 1;
