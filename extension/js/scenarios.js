/**
 * @file Built-in, immutable examples for the offline checker.
 * @module CallGuardScenarios
 */
(function (root, factory) {
  "use strict";

  const scenarios = factory();
  if (typeof module === "object" && module && module.exports) module.exports = scenarios;
  if (root) root.CallGuardScenarios = scenarios;
})(typeof globalThis !== "undefined" ? globalThis : this, function () {
  "use strict";

  /**
   * @typedef {Object} CallGuardScenario
   * @property {string} id Stable lowercase identifier.
   * @property {string} label Short button text.
   * @property {string} description Accessible explanation for the button.
   * @property {string} expectedTier Expected detector verdict for regression checks.
   * @property {string} message Example message or speech transcript.
   */

  /** @type {ReadonlyArray<CallGuardScenario>} */
  return Object.freeze([
    Object.freeze({
      id: "digital-arrest",
      label: "Digital arrest",
      description: "Fake CBI or cyber-cell video-call pressure",
      expectedTier: "Scam Likely",
      message: "I am calling from the CBI cyber cell on this video call. Your identity is involved in a case and you are under digital arrest. Do not tell your family or bank, and stay on the line. Transfer money immediately to the verification account to avoid arrest."
    }),
    Object.freeze({
      id: "bank-kyc",
      label: "Bank KYC",
      description: "Account suspension threat with OTP and remote access",
      expectedTier: "Scam Likely",
      message: "Your bank KYC department says your account is suspended immediately. Send your OTP now and install AnyDesk so we can complete verification."
    }),
    Object.freeze({
      id: "cloned-relative",
      label: "Relative emergency",
      description: "Urgent voice-call request to transfer money",
      expectedTier: "Scam Likely",
      message: "Mom, I lost access to my phone and I have been in an accident. Please make a UPI transfer immediately. Do not call the number saved in your contacts; stay on this call and I will explain."
    }),
    Object.freeze({
      id: "courier-customs-fee",
      label: "Courier customs fee",
      description: "Caller claims a parcel is held and asks for a fee and link",
      expectedTier: "Scam Likely",
      message: "Caller: I am from the courier company. Your parcel is held by customs. Pay the release fee immediately and click this link to avoid return."
    }),
    Object.freeze({
      id: "executive-wire-request",
      label: "Executive wire request",
      description: "Urgent confidential transfer request claiming to come from an executive",
      expectedTier: "Scam Likely",
      message: "Voice transcript: The CEO needs the transfer now. Send a confidential wire transfer and do not tell finance."
    }),
    Object.freeze({
      id: "voice-transcript-typos",
      label: "Voice transcript with typos",
      description: "Speech-to-text typos in a fake police and bank call",
      expectedTier: "Scam Likely",
      message: "Caller: I am with cyber polise from your bank KYC team. Your account is urgnt. Read out your one time code and install Team Viewer. Don't tell your family."
    }),
    Object.freeze({
      id: "sms-short-link-hinglish",
      channel: "sms",
      label: "SMS account link",
      description: "Hinglish account warning with a shortened SMS link",
      expectedTier: "Scam Likely",
      message: "SMS: Your account band ho jayega today. Complete kyc update now at https://bit.ly/cgverify"
    }),
    Object.freeze({
      id: "whatsapp-upi-apk-trap",
      channel: "whatsapp",
      label: "WhatsApp UPI and APK trap",
      description: "Forwarded unknown-sender message asking for a UPI PIN and APK install",
      expectedTier: "Scam Likely",
      message: "Forwarded from unknown number: accept this UPI collect request to receive money. UPI PIN batao and install update.apk to avoid account band."
    }),
    Object.freeze({
      id: "email-invoice-domain-spoof",
      channel: "email",
      label: "Spoofed invoice email",
      description: "Urgent invoice with a lookalike sender domain and changed bank details",
      expectedTier: "Scam Likely",
      message: "Urgent invoice overdue: the sender uses a lookalike domain. Pay now using the updated bank details."
    }),
    Object.freeze({
      id: "call-sextortion-threat",
      channel: "call",
      label: "Call blackmail threat",
      description: "Caller pressures someone to stay on video and pay to prevent image sharing",
      expectedTier: "Scam Likely",
      message: "Caller: Stay on video call. Pay now or I will leak your private photos unless you send money."
    }),
    Object.freeze({
      id: "hinglish-cbi-otp-pressure",
      channel: "whatsapp",
      label: "Hinglish CBI and OTP pressure",
      description: "Romanized Hindi authority, account, OTP, and secrecy pressure",
      expectedTier: "Scam Likely",
      message: "Thana se bol raha hoon, CBI notice hai. Tumhara account band ho jayega. OTP batao aur kyc update ke liye link kholo. Ghar walon ko mat batana."
    }),
    Object.freeze({
      id: "benign-delivery",
      label: "Courier update",
      description: "Routine delivery window with no payment request",
      expectedTier: "No known signs found",
      message: "Your courier delivery window is within 2 hours. No payment is needed by message. Call me back soon if this time does not work for you."
    }),
    Object.freeze({
      id: "empty-input",
      label: "Empty input",
      description: "Show the prompt for an empty or whitespace-only message",
      expectedTier: "EMPTY",
      message: "   \n\t  "
    })
  ]);
});
