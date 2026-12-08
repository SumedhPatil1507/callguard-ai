(function (root, factory) {
  "use strict";

  const scenarios = factory();
  if (typeof module === "object" && module && module.exports) module.exports = scenarios;
  if (root) root.CallGuardScenarios = scenarios;
})(typeof globalThis !== "undefined" ? globalThis : this, function () {
  "use strict";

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
      expectedTier: "High Risk",
      message: "Mom, I lost access to my phone and I have been in an accident. Please make a UPI transfer immediately. Do not call the number saved in your contacts; stay on this call and I will explain."
    }),
    Object.freeze({
      id: "benign-delivery",
      label: "Courier update",
      description: "Routine delivery window with no payment request",
      expectedTier: "Likely Safe",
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
