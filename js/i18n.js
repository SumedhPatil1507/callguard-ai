/**
 * @file Offline UI strings and browser speech locales for CallGuard.
 * @module CallGuardI18n
 */
(function (root, factory) {
  "use strict";

  const i18n = factory();
  if (typeof module === "object" && module && module.exports) module.exports = i18n;
  if (root) root.CallGuardI18n = i18n;
})(typeof globalThis !== "undefined" ? globalThis : this, function () {
  "use strict";

  const DEFAULT_LOCALE = "en-IN";
  const DETECTION_LOCALES = Object.freeze(["en-IN", "hi-IN"]);
  const CATEGORIES = Object.freeze([
    "authority", "urgency", "payment_or_access", "remote_access_or_link", "secrecy",
    "call_forwarding", "sms_short_link", "unknown_sender_lure", "upi_collect_trap",
    "unsafe_app_install", "invoice_domain_spoof", "call_control", "sexual_coercion"
  ]);

  // Country guidance is data-only so the UI can render it with textContent and
  // safe, fixed links without injecting markup or making network requests.
  const OFFICIAL_HELP = Object.freeze({
    regions: Object.freeze({
      india: Object.freeze({
        title: "India",
        guidance: "If money was lost or financial access was shared, call 1930 promptly and report at the National Cyber Crime Reporting Portal. For a suspected fraud call, SMS, or WhatsApp message that has not caused a loss, report it through Chakshu on Sanchar Saathi.",
        scope: "1930 is for financial cyber fraud. Chakshu is for suspicious communications; it does not replace reporting a loss. Contact your bank using the number on your card or its official app.",
        emergency: "If you are in immediate danger, contact local emergency services.",
        links: Object.freeze([
          Object.freeze({ label: "Call 1930", href: "tel:1930" }),
          Object.freeze({ label: "National Cyber Crime Reporting Portal", href: "https://cybercrime.gov.in/" }),
          Object.freeze({ label: "Chakshu on Sanchar Saathi", href: "https://sancharsaathi.gov.in/sfc/" })
        ])
      }),
      us: Object.freeze({
        title: "United States",
        guidance: "Report scams to the Federal Trade Commission. For internet-enabled crime, you can also report to the FBI Internet Crime Complaint Center. If you paid or shared account details, contact your bank or card issuer using its official app or the number on your card.",
        scope: "FTC and IC3 reports help authorities identify patterns; filing a report does not guarantee recovery or an investigation.",
        emergency: "For immediate danger in the United States, call 911.",
        links: Object.freeze([
          Object.freeze({ label: "ReportFraud.ftc.gov", href: "https://reportfraud.ftc.gov/" }),
          Object.freeze({ label: "FBI Internet Crime Complaint Center (IC3)", href: "https://www.ic3.gov/" }),
          Object.freeze({ label: "Call 911", href: "tel:911" })
        ])
      }),
      uk: Object.freeze({
        title: "United Kingdom",
        guidance: "Call 159 to reach the fraud team at participating banks if you are unsure about a bank call or payment. Report fraud and cyber crime through Report Fraud in England, Wales, and Northern Ireland. In Scotland, contact Police Scotland on 101.",
        scope: "159 connects to participating banks; if your bank is not available, use the number on your card or its official app. Report Fraud replaced Action Fraud on 4 December 2025.",
        emergency: "For immediate danger in the UK, call 999.",
        links: Object.freeze([
          Object.freeze({ label: "Call 159 (participating banks)", href: "tel:159" }),
          Object.freeze({ label: "Report Fraud", href: "https://www.reportfraud.police.uk/" }),
          Object.freeze({ label: "Police Scotland: call 101", href: "tel:101" }),
          Object.freeze({ label: "Call 999", href: "tel:999" })
        ])
      }),
      global: Object.freeze({
        title: "EU / Global",
        guidance: "Contact your bank or card issuer through the number on your card or its official app. Report the incident to your national police or cybercrime authority.",
        scope: "There is no single worldwide fraud-reporting number or portal. Reporting routes and emergency numbers vary by country; this quick check cannot submit a report or verify an organization for you.",
        emergency: "In immediate danger, call your local emergency service. EU-wide, 112 reaches emergency services.",
        links: Object.freeze([
          Object.freeze({ label: "EU emergency number 112 information", href: "https://europa.eu/youreurope/citizens/travel/security-and-emergencies/emergency/index_en.htm" })
        ])
      })
    })
  });

  /**
   * @typedef {Object} LocaleMessages
   * @property {string} speechLocale BCP-47 locale used by browser voice APIs.
   * @property {Object} labels Localized interface labels and live status text.
   * @property {Object} tiers Localized verdict names indexed by detector tier.
   * @property {Object} categories Localized signal names indexed by category.
   * @property {Object} actions Localized safe action steps indexed by tier.
   */
  const catalog = Object.freeze({
    "en-IN": Object.freeze({
      languageName: "English (India)", speechLocale: "en-IN",
      labels: Object.freeze({
        tagline: "Pause. Check. Decide.", subtitle: "Paste a message or call transcript, or use the microphone.", checker: "Check a message",
        message: "Message or call transcript", placeholder: "Type or paste the message here.", inputHelp: "Avoid passwords, codes, or payment details.",
        language: "Language", channel: "Channel", channels: { auto: "Auto detect", call: "Call", whatsapp: "WhatsApp", sms: "SMS", email: "Email" },
        analyze: "Analyze message", clear: "Clear", microphoneStart: "Start microphone", microphoneStop: "Stop microphone",
        speechOff: "Spoken guidance: Off", speechOn: "Spoken guidance: On", speechStop: "Stop / Mute", voiceHelp: "Voice features depend on browser support and permission.",
        micUnsupported: "Microphone speech recognition isn't supported here. You can type or paste a message.",
        speechUnsupported: "Spoken guidance isn't supported here. Results remain available on screen.",
        listeningStart: "Starting microphone transcription.", listening: "Listening. Speak when you're ready.", noSpeech: "I didn't hear speech just now. The microphone is still listening.",
        micStopped: "Microphone transcription stopped.", micEnded: "Microphone transcription ended. Start it again whenever you're ready.",
        micDenied: "Microphone access was denied. Allow access in your browser, or type the message instead.",
        micError: "Microphone transcription had a problem. You can try again or type the message instead.",
        micStartError: "Microphone transcription couldn't start. Check access or type the message instead.",
        speechError: "Spoken guidance couldn't play. You can read the result and steps on screen.",
        speechStartError: "Spoken guidance couldn't start. You can read the result and steps on screen.",
        speechStopped: "Spoken guidance stopped. Turn it back on whenever you're ready.",
        presets: "Try an example", why: "Why this was flagged", actionsTitle: "What to do right now", safety: "Text checks run locally. Never share passwords, codes, or payment details; verify requests independently.",
        keyboardAnalyze: "to analyze", keyboardClear: "to clear", emptyBadge: "Empty input", emptyVerdict: "Add a message to check", fallbackVerdict: "Check could not be completed",
        genericReason: "This wording can be used to pressure someone into acting before checking.", genericAction: "Verify through an official app, website, or trusted number you find independently.", saferPrefix: "Safer check:", matchedPrefix: "Matched wording:",
        clearAnnouncement: "Message and results cleared.", emptyAnnouncement: "No message to check. Paste a message without personal details.",
        count: "{count} / {max}", signalCountOne: "{tier}. {count} warning sign found.", signalCountMany: "{tier}. {count} warning signs found.",
        summaryEmpty: "Paste a message to check for common scam warning signs. Leave out private information.",
        summarySignals: "Possible pressure signs: {signals}. Verify independently before acting.",
        summarySafe: "No strong hooks from this starter check were found. Scams can still look ordinary, so verify unexpected requests independently.",
        safeVerdictNote: "This check only looks for common pressure tactics—if something feels off, verify independently before acting.",
        statusCheckError: "The message could not be checked. Pause and verify any request using contact details you find independently.",
        stopTitle: "Stop Before You Act",
        blockedOtp: "Do NOT share an OTP or UPI PIN.",
        blockedApps: "Do NOT install APKs or screen-sharing apps.",
        blockedHangup: "Hang up and verify independently using a trusted number or official app.",
        copyFamily: "Copy safe summary for family",
        region: "Region / Country",
        officialHelp: "Official Help & Safe Checks",
        helpScopeLabel: "Scope and safe verification",
        helpLinkLabel: "Official reporting and emergency routes",
        helpOffline: "This guidance is available offline. Official portals need an internet connection. Always confirm contact details independently.",
        helpRegionNames: { india: "India", us: "United States", uk: "United Kingdom", global: "EU / Global" }
      }),
      tiers: { "No known signs found": "No known signs found", Caution: "Caution", "High Risk": "High Risk", "Scam Likely": "Scam Likely", EMPTY: "Add a message to check" },
      categories: { authority: "Authority or identity claim", urgency: "Urgency or deadline pressure", payment_or_access: "Payment or code request", remote_access_or_link: "Link or remote-access pressure", secrecy: "Secrecy or isolation request", call_forwarding: "Call-forwarding code request", sms_short_link: "Shortened SMS link", unknown_sender_lure: "Unknown sender or forwarded lure", upi_collect_trap: "UPI collect or PIN trap", unsafe_app_install: "APK or screen-sharing request", invoice_domain_spoof: "Invoice or sender-domain pressure", call_control: "Call or video control", sexual_coercion: "Blackmail or sextortion threat" },
      actions: {
        EMPTY: ["Paste a message without private details.", "Verify unexpected requests independently."],
        "No known signs found": ["No strong warning signs were found; this does not prove the message is genuine.", "Verify unexpected requests before sharing information, codes, or money."],
        Caution: ["Pause before replying, paying, or tapping a link.", "Check the request using a contact method you find independently.", "Ask someone you trust if anything feels unusual."],
        "High Risk": ["Pause and end the call if you are being rushed or isolated.", "Do not share codes, passwords, payment details, or device access.", "Contact the organization or person using a saved, trusted number."],
        "Scam Likely": ["Hang up or stop replying. Do not follow the sender's instructions.", "Do not share codes, passwords, money, or device access.", "Contact your bank or the person through a trusted, independent channel."]
      },
      presetNames: {}
    }),
    "hi-IN": Object.freeze({
      languageName: "हिन्दी", speechLocale: "hi-IN",
      labels: Object.freeze({
        tagline: "रुकें। जाँचें। फिर तय करें।", subtitle: "संदेश या कॉल का ट्रांसक्रिप्ट डालें, या माइक्रोफ़ोन इस्तेमाल करें।", checker: "संदेश जाँचें",
        message: "संदेश या कॉल ट्रांसक्रिप्ट", placeholder: "संदेश यहाँ लिखें या पेस्ट करें।", inputHelp: "पासवर्ड, कोड या भुगतान की जानकारी न डालें।",
        language: "भाषा", channel: "माध्यम", channels: { auto: "अपने-आप पहचानें", call: "कॉल", whatsapp: "व्हाट्सऐप", sms: "SMS", email: "ईमेल" },
        analyze: "संदेश जाँचें", clear: "साफ़ करें", microphoneStart: "माइक्रोफ़ोन शुरू करें", microphoneStop: "माइक्रोफ़ोन रोकें",
        speechOff: "बोलकर सुनाएँ: बंद", speechOn: "बोलकर सुनाएँ: चालू", speechStop: "रोकें / म्यूट", voiceHelp: "आवाज़ की सुविधाएँ ब्राउज़र के समर्थन और अनुमति पर निर्भर हैं।",
        micUnsupported: "इस ब्राउज़र में माइक्रोफ़ोन से लिखने की सुविधा उपलब्ध नहीं है। संदेश लिखें या पेस्ट करें।", speechUnsupported: "इस ब्राउज़र में बोलकर सुनाने की सुविधा उपलब्ध नहीं है। नतीजा स्क्रीन पर दिखेगा।",
        listeningStart: "माइक्रोफ़ोन शुरू हो रहा है।", listening: "सुन रहा है। तैयार हों तो बोलें।", noSpeech: "अभी आवाज़ नहीं सुनाई दी। माइक्रोफ़ोन सुन रहा है।",
        micStopped: "माइक्रोफ़ोन रुक गया।", micEnded: "माइक्रोफ़ोन बंद हो गया। चाहें तो फिर शुरू करें।", micDenied: "माइक्रोफ़ोन की अनुमति नहीं मिली। ब्राउज़र में अनुमति दें या संदेश लिखें।",
        micError: "माइक्रोफ़ोन में समस्या हुई। फिर कोशिश करें या संदेश लिखें।", micStartError: "माइक्रोफ़ोन शुरू नहीं हो सका। अनुमति जाँचें या संदेश लिखें।",
        speechError: "आवाज़ नहीं चल सकी। नतीजा और कदम स्क्रीन पर पढ़ें।", speechStartError: "आवाज़ शुरू नहीं हो सकी। नतीजा स्क्रीन पर पढ़ें।", speechStopped: "आवाज़ रोक दी गई। तैयार हों तो फिर चालू करें।",
        presets: "उदाहरण देखें", why: "इसमें क्या संदिग्ध लगा", actionsTitle: "अभी क्या करें", safety: "संदेश की जाँच इसी ब्राउज़र में होती है। पासवर्ड, कोड या भुगतान की जानकारी साझा न करें; अनुरोध की अलग से पुष्टि करें।",
        keyboardAnalyze: "जाँचने के लिए", keyboardClear: "साफ़ करने के लिए", emptyBadge: "खाली संदेश", emptyVerdict: "जाँचने के लिए संदेश डालें", fallbackVerdict: "जाँच पूरी नहीं हो सकी",
        genericReason: "ऐसी भाषा जाँच करने से पहले जल्दबाज़ी में कदम उठाने का दबाव बना सकती है।", genericAction: "आधिकारिक ऐप या खुद खोजे भरोसेमंद नंबर से पुष्टि करें।", saferPrefix: "सुरक्षित कदम:", matchedPrefix: "मिला हुआ वाक्य:",
        clearAnnouncement: "संदेश और नतीजे साफ़ कर दिए गए।", emptyAnnouncement: "जाँचने के लिए संदेश नहीं है। निजी जानकारी हटाकर संदेश पेस्ट करें।",
        count: "{count} / {max}", signalCountOne: "{tier}। {count} चेतावनी संकेत मिला।", signalCountMany: "{tier}। {count} चेतावनी संकेत मिले।",
        summaryEmpty: "आम धोखाधड़ी संकेत देखने के लिए संदेश डालें। निजी जानकारी शामिल न करें।", summarySignals: "दबाव के संभावित संकेत: {signals}। आगे बढ़ने से पहले अलग से पुष्टि करें।",
        summarySafe: "इस शुरुआती जाँच में बड़े संकेत नहीं मिले। फिर भी अनजान अनुरोध की अलग से पुष्टि करें।", safeVerdictNote: "यह जाँच केवल आम दबाव की तरकीबें पहचानती है—कुछ ठीक न लगे, तो कदम उठाने से पहले अलग से पुष्टि करें।", statusCheckError: "संदेश की जाँच नहीं हो सकी। रुकें और अनुरोध की पुष्टि किसी भरोसेमंद संपर्क से करें।"
      }),
      tiers: { "No known signs found": "बड़े संकेत नहीं मिले", Caution: "सावधानी रखें", "High Risk": "ज़्यादा जोखिम", "Scam Likely": "धोखाधड़ी की आशंका", EMPTY: "जाँचने के लिए संदेश डालें" },
      categories: { authority: "अधिकारी या पहचान का दावा", urgency: "जल्दबाज़ी या समय-सीमा का दबाव", payment_or_access: "भुगतान या कोड की माँग", remote_access_or_link: "लिंक या डिवाइस पहुँच का दबाव", secrecy: "गुप्त रखने या अलग करने की माँग", call_forwarding: "कॉल फ़ॉरवर्ड करने का कोड", sms_short_link: "SMS का छोटा लिंक", unknown_sender_lure: "अनजान नंबर या फ़ॉरवर्डेड संदेश", upi_collect_trap: "UPI कलेक्ट या PIN का जाल", unsafe_app_install: "APK या स्क्रीन शेयर की माँग", invoice_domain_spoof: "संदिग्ध इनवॉइस या ईमेल डोमेन", call_control: "कॉल या वीडियो पर रोकने का दबाव", sexual_coercion: "ब्लैकमेल या निजी वीडियो की धमकी" },
      actions: {
        EMPTY: ["निजी जानकारी हटाकर संदेश पेस्ट करें।", "अनजान अनुरोध की अलग से पुष्टि करें।"],
        "No known signs found": ["बड़े संकेत नहीं मिले; इससे संदेश के सही होने की गारंटी नहीं मिलती।", "जानकारी, कोड या पैसे देने से पहले अनुरोध की पुष्टि करें।"],
        Caution: ["जवाब देने, भुगतान करने या लिंक खोलने से पहले रुकें।", "भरोसेमंद नंबर या आधिकारिक ऐप से जाँचें।", "कुछ असामान्य लगे तो भरोसेमंद व्यक्ति से बात करें।"],
        "High Risk": ["जल्दबाज़ी या अकेले रखने का दबाव हो तो कॉल रोकें।", "कोड, पासवर्ड, भुगतान या डिवाइस की पहुँच साझा न करें।", "संस्था या व्यक्ति से सेव किए भरोसेमंद नंबर पर संपर्क करें।"],
        "Scam Likely": ["कॉल काटें या जवाब देना रोकें। भेजने वाले के निर्देश न मानें।", "कोड, पासवर्ड, पैसे या डिवाइस की पहुँच साझा न करें।", "बैंक या व्यक्ति से अलग, भरोसेमंद माध्यम से संपर्क करें।"]
      }, presetNames: {}
    }),
    "kn-IN": Object.freeze({
      languageName: "ಕನ್ನಡ", speechLocale: "kn-IN",
      labels: Object.freeze({
        tagline: "ನಿಲ್ಲಿಸಿ. ಪರಿಶೀಲಿಸಿ. ನಿರ್ಧರಿಸಿ.", subtitle: "ಸಂದೇಶ ಅಥವಾ ಕರೆ ಪಠ್ಯವನ್ನು ಹಾಕಿ, ಅಥವಾ ಮೈಕ್ರೋಫೋನ್ ಬಳಸಿ.", checker: "ಸಂದೇಶ ಪರಿಶೀಲಿಸಿ",
        message: "ಸಂದೇಶ ಅಥವಾ ಕರೆ ಪಠ್ಯ", placeholder: "ಸಂದೇಶವನ್ನು ಇಲ್ಲಿ ಟೈಪ್ ಮಾಡಿ ಅಥವಾ ಅಂಟಿಸಿ.", inputHelp: "ಪಾಸ್‌ವರ್ಡ್, ಕೋಡ್ ಅಥವಾ ಪಾವತಿ ವಿವರಗಳನ್ನು ಹಾಕಬೇಡಿ.",
        language: "ಭಾಷೆ", channel: "ಮಾಧ್ಯಮ", channels: { auto: "ಸ್ವಯಂ ಪತ್ತೆ", call: "ಕರೆ", whatsapp: "WhatsApp", sms: "SMS", email: "ಇಮೇಲ್" },
        analyze: "ಸಂದೇಶ ಪರಿಶೀಲಿಸಿ", clear: "ಅಳಿಸಿ", microphoneStart: "ಮೈಕ್ರೋಫೋನ್ ಪ್ರಾರಂಭಿಸಿ", microphoneStop: "ಮೈಕ್ರೋಫೋನ್ ನಿಲ್ಲಿಸಿ",
        speechOff: "ಮಾತಿನ ಮಾರ್ಗದರ್ಶನ: ಆಫ್", speechOn: "ಮಾತಿನ ಮಾರ್ಗದರ್ಶನ: ಆನ್", speechStop: "ನಿಲ್ಲಿಸಿ / ಮ್ಯೂಟ್", voiceHelp: "ಧ್ವನಿ ಸೌಲಭ್ಯಗಳು ಬ್ರೌಸರ್ ಬೆಂಬಲ ಮತ್ತು ಅನುಮತಿಯನ್ನು ಅವಲಂಬಿಸಿವೆ.",
        micUnsupported: "ಈ ಬ್ರೌಸರ್‌ನಲ್ಲಿ ಮೈಕ್ರೋಫೋನ್ ಪಠ್ಯ ಬೆಂಬಲವಿಲ್ಲ. ಸಂದೇಶವನ್ನು ಟೈಪ್ ಮಾಡಿ ಅಥವಾ ಅಂಟಿಸಿ.", speechUnsupported: "ಈ ಬ್ರೌಸರ್‌ನಲ್ಲಿ ಮಾತಿನ ಮಾರ್ಗದರ್ಶನ ಲಭ್ಯವಿಲ್ಲ. ಫಲಿತಾಂಶ ಪರದೆಯಲ್ಲೇ ಇರುತ್ತದೆ.",
        listeningStart: "ಮೈಕ್ರೋಫೋನ್ ಪ್ರಾರಂಭವಾಗುತ್ತಿದೆ.", listening: "ಕೇಳುತ್ತಿದೆ. ಸಿದ್ಧರಾದಾಗ ಮಾತನಾಡಿ.", noSpeech: "ಈಗ ಧ್ವನಿ ಕೇಳಿಸಲಿಲ್ಲ. ಮೈಕ್ರೋಫೋನ್ ಇನ್ನೂ ಕೇಳುತ್ತಿದೆ.",
        micStopped: "ಮೈಕ್ರೋಫೋನ್ ನಿಲ್ಲಿಸಲಾಗಿದೆ.", micEnded: "ಮೈಕ್ರೋಫೋನ್ ನಿಂತಿದೆ. ಬೇಕಾದರೆ ಮತ್ತೆ ಪ್ರಾರಂಭಿಸಿ.", micDenied: "ಮೈಕ್ರೋಫೋನ್ ಅನುಮತಿ ನಿರಾಕರಿಸಲಾಗಿದೆ. ಅನುಮತಿ ನೀಡಿ ಅಥವಾ ಸಂದೇಶ ಟೈಪ್ ಮಾಡಿ.",
        micError: "ಮೈಕ್ರೋಫೋನ್‌ನಲ್ಲಿ ಸಮಸ್ಯೆಯಾಗಿದೆ. ಮತ್ತೆ ಪ್ರಯತ್ನಿಸಿ ಅಥವಾ ಸಂದೇಶ ಟೈಪ್ ಮಾಡಿ.", micStartError: "ಮೈಕ್ರೋಫೋನ್ ಪ್ರಾರಂಭವಾಗಲಿಲ್ಲ. ಅನುಮತಿ ಪರಿಶೀಲಿಸಿ ಅಥವಾ ಸಂದೇಶ ಟೈಪ್ ಮಾಡಿ.",
        speechError: "ಮಾತಿನ ಮಾರ್ಗದರ್ಶನ ಪ್ಲೇ ಆಗಲಿಲ್ಲ. ಫಲಿತಾಂಶವನ್ನು ಪರದೆಯಲ್ಲಿ ಓದಿ.", speechStartError: "ಮಾತಿನ ಮಾರ್ಗದರ್ಶನ ಪ್ರಾರಂಭವಾಗಲಿಲ್ಲ. ಫಲಿತಾಂಶ ಪರದೆಯಲ್ಲಿದೆ.", speechStopped: "ಮಾತಿನ ಮಾರ್ಗದರ್ಶನ ನಿಲ್ಲಿಸಲಾಗಿದೆ. ಬೇಕಾದರೆ ಮತ್ತೆ ಆನ್ ಮಾಡಿ.",
        presets: "ಉದಾಹರಣೆ ಪ್ರಯತ್ನಿಸಿ", why: "ಇದನ್ನು ಏಕೆ ಗುರುತಿಸಲಾಗಿದೆ", actionsTitle: "ಈಗ ಏನು ಮಾಡಬೇಕು", safety: "ಸಂದೇಶ ಪರಿಶೀಲನೆ ಈ ಬ್ರೌಸರ್‌ನಲ್ಲೇ ನಡೆಯುತ್ತದೆ. ಪಾಸ್‌ವರ್ಡ್, ಕೋಡ್ ಅಥವಾ ಹಣದ ವಿವರ ಹಂಚಬೇಡಿ; ಸ್ವತಂತ್ರವಾಗಿ ಪರಿಶೀಲಿಸಿ.",
        keyboardAnalyze: "ಪರಿಶೀಲಿಸಲು", keyboardClear: "ಅಳಿಸಲು", emptyBadge: "ಖಾಲಿ ಸಂದೇಶ", emptyVerdict: "ಪರಿಶೀಲಿಸಲು ಸಂದೇಶ ಸೇರಿಸಿ", fallbackVerdict: "ಪರಿಶೀಲನೆ ಪೂರ್ಣವಾಗಲಿಲ್ಲ",
        genericReason: "ಈ ಪದಗಳು ಪರಿಶೀಲಿಸುವ ಮೊದಲು ತ್ವರಿತ ಕ್ರಮಕ್ಕೆ ಒತ್ತಡ ತರುವ ಸಾಧ್ಯತೆ ಇದೆ.", genericAction: "ಅಧಿಕೃತ ಆಪ್ ಅಥವಾ ನೀವೇ ಕಂಡುಕೊಂಡ ವಿಶ್ವಾಸಾರ್ಹ ಸಂಖ್ಯೆಯ ಮೂಲಕ ಪರಿಶೀಲಿಸಿ.", saferPrefix: "ಸುರಕ್ಷಿತ ಕ್ರಮ:", matchedPrefix: "ಗುರುತಿಸಿದ ಪದಗಳು:",
        clearAnnouncement: "ಸಂದೇಶ ಮತ್ತು ಫಲಿತಾಂಶಗಳನ್ನು ಅಳಿಸಲಾಗಿದೆ.", emptyAnnouncement: "ಪರಿಶೀಲಿಸಲು ಸಂದೇಶವಿಲ್ಲ. ಖಾಸಗಿ ವಿವರಗಳಿಲ್ಲದ ಸಂದೇಶವನ್ನು ಅಂಟಿಸಿ.",
        count: "{count} / {max}", signalCountOne: "{tier}। {count} ಎಚ್ಚರಿಕೆ ಸೂಚನೆ ಕಂಡುಬಂದಿದೆ.", signalCountMany: "{tier}। {count} ಎಚ್ಚರಿಕೆ ಸೂಚನೆಗಳು ಕಂಡುಬಂದಿವೆ.",
        summaryEmpty: "ಸಾಮಾನ್ಯ ವಂಚನೆ ಸೂಚನೆಗಳನ್ನು ಪರಿಶೀಲಿಸಲು ಸಂದೇಶ ಹಾಕಿ. ಖಾಸಗಿ ಮಾಹಿತಿಯನ್ನು ಬಿಡಿ.", summarySignals: "ಒತ್ತಡದ ಸಂಭವನೀಯ ಸೂಚನೆಗಳು: {signals}. ಮುಂದುವರಿಯುವ ಮೊದಲು ಸ್ವತಂತ್ರವಾಗಿ ಪರಿಶೀಲಿಸಿ.",
        summarySafe: "ಈ ಪ್ರಾಥಮಿಕ ಪರಿಶೀಲನೆಯಲ್ಲಿ ಬಲವಾದ ಸೂಚನೆಗಳು ಕಂಡುಬಂದಿಲ್ಲ. ಅನಿರೀಕ್ಷಿತ ವಿನಂತಿಯನ್ನು ಸ್ವತಂತ್ರವಾಗಿ ಪರಿಶೀಲಿಸಿ.", statusCheckError: "ಸಂದೇಶವನ್ನು ಪರಿಶೀಲಿಸಲಾಗಲಿಲ್ಲ. ನಿಲ್ಲಿಸಿ, ವಿಶ್ವಾಸಾರ್ಹ ಸಂಪರ್ಕದ ಮೂಲಕ ಪರಿಶೀಲಿಸಿ."
      }),
      tiers: { "No known signs found": "ಬಲವಾದ ಸೂಚನೆಗಳಿಲ್ಲ", Caution: "ಎಚ್ಚರಿಕೆ ವಹಿಸಿ", "High Risk": "ಹೆಚ್ಚಿನ ಅಪಾಯ", "Scam Likely": "ವಂಚನೆಯ ಸಾಧ್ಯತೆ", EMPTY: "ಪರಿಶೀಲಿಸಲು ಸಂದೇಶ ಸೇರಿಸಿ" },
      categories: { authority: "ಅಧಿಕಾರ ಅಥವಾ ಗುರುತಿನ ಹೇಳಿಕೆ", urgency: "ತುರ್ತು ಅಥವಾ ಗಡುವಿನ ಒತ್ತಡ", payment_or_access: "ಪಾವತಿ ಅಥವಾ ಕೋಡ್ ಬೇಡಿಕೆ", remote_access_or_link: "ಲಿಂಕ್ ಅಥವಾ ಸಾಧನ ಪ್ರವೇಶದ ಒತ್ತಡ", secrecy: "ರಹಸ್ಯವಾಗಿಡಲು ಅಥವಾ ಪ್ರತ್ಯೇಕಿಸಲು ಒತ್ತಡ", call_forwarding: "ಕರೆ ಫಾರ್ವರ್ಡ್ ಕೋಡ್ ಬೇಡಿಕೆ", sms_short_link: "SMS ಸಂಕ್ಷಿಪ್ತ ಲಿಂಕ್", unknown_sender_lure: "ಅಪರಿಚಿತ ಸಂಖ್ಯೆ ಅಥವಾ ಫಾರ್ವರ್ಡ್ ಸಂದೇಶ", upi_collect_trap: "UPI ಕಲೆಕ್ಟ್ ಅಥವಾ PIN ಬಲೆ", unsafe_app_install: "APK ಅಥವಾ ಸ್ಕ್ರೀನ್ ಹಂಚಿಕೆ ಬೇಡಿಕೆ", invoice_domain_spoof: "ಸಂದೇಹಾಸ್ಪದ ಇನ್‌ವಾಯ್ಸ್ ಅಥವಾ ಇಮೇಲ್ ಡೊಮೇನ್", call_control: "ಕರೆ ಅಥವಾ ವೀಡಿಯೊ ನಿಯಂತ್ರಣ", sexual_coercion: "ಬ್ಲ್ಯಾಕ್‌ಮೇಲ್ ಅಥವಾ ಖಾಸಗಿ ವೀಡಿಯೊ ಬೆದರಿಕೆ" },
      actions: {
        EMPTY: ["ಖಾಸಗಿ ವಿವರಗಳಿಲ್ಲದ ಸಂದೇಶವನ್ನು ಅಂಟಿಸಿ.", "ಅನಿರೀಕ್ಷಿತ ವಿನಂತಿಗಳನ್ನು ಸ್ವತಂತ್ರವಾಗಿ ಪರಿಶೀಲಿಸಿ."],
        "No known signs found": ["ಬಲವಾದ ಸೂಚನೆಗಳು ಕಂಡುಬಂದಿಲ್ಲ; ಇದರಿಂದ ಸಂದೇಶ ನಿಜವೆಂದು ಖಚಿತವಾಗುವುದಿಲ್ಲ.", "ಮಾಹಿತಿ, ಕೋಡ್ ಅಥವಾ ಹಣ ಹಂಚುವ ಮೊದಲು ಪರಿಶೀಲಿಸಿ."],
        Caution: ["ಉತ್ತರಿಸುವ, ಪಾವತಿಸುವ ಅಥವಾ ಲಿಂಕ್ ತೆರೆಯುವ ಮೊದಲು ನಿಲ್ಲಿಸಿ.", "ನಿಮಗೆ ಸ್ವತಂತ್ರವಾಗಿ ತಿಳಿದಿರುವ ಸಂಪರ್ಕದ ಮೂಲಕ ಪರಿಶೀಲಿಸಿ.", "ಅಸಾಮಾನ್ಯವೆನಿಸಿದರೆ ವಿಶ್ವಾಸಾರ್ಹ ವ್ಯಕ್ತಿಯನ್ನು ಕೇಳಿ."],
        "High Risk": ["ತುರ್ತು ಅಥವಾ ಪ್ರತ್ಯೇಕಿಸುವ ಒತ್ತಡವಿದ್ದರೆ ಕರೆಯನ್ನು ನಿಲ್ಲಿಸಿ.", "ಕೋಡ್, ಪಾಸ್‌ವರ್ಡ್, ಹಣ ಅಥವಾ ಸಾಧನ ಪ್ರವೇಶ ಹಂಚಬೇಡಿ.", "ಅಧಿಕೃತ ಆಪ್ ಅಥವಾ ಉಳಿಸಿದ ವಿಶ್ವಾಸಾರ್ಹ ಸಂಖ್ಯೆಗೆ ಸಂಪರ್ಕಿಸಿ."],
        "Scam Likely": ["ಕರೆಯನ್ನು ಕಡಿತಗೊಳಿಸಿ ಅಥವಾ ಉತ್ತರಿಸುವುದನ್ನು ನಿಲ್ಲಿಸಿ.", "ಕೋಡ್, ಪಾಸ್‌ವರ್ಡ್, ಹಣ ಅಥವಾ ಸಾಧನ ಪ್ರವೇಶ ಹಂಚಬೇಡಿ.", "ಬ್ಯಾಂಕ್ ಅಥವಾ ವ್ಯಕ್ತಿಯನ್ನು ಸ್ವತಂತ್ರ ವಿಶ್ವಾಸಾರ್ಹ ಮಾರ್ಗದಿಂದ ಸಂಪರ್ಕಿಸಿ."]
      }, presetNames: {}
    }),
    "ta-IN": Object.freeze({
      languageName: "தமிழ்", speechLocale: "ta-IN",
      labels: Object.freeze({
        tagline: "நிறுத்துங்கள். சரிபாருங்கள். முடிவு செய்யுங்கள்.", subtitle: "செய்தி அல்லது அழைப்பு உரையைப் பதிவிடுங்கள், அல்லது மைக்கைப் பயன்படுத்துங்கள்.", checker: "செய்தியைச் சரிபாருங்கள்",
        message: "செய்தி அல்லது அழைப்பு உரை", placeholder: "செய்தியை இங்கே தட்டச்சு செய்யவும் அல்லது ஒட்டவும்.", inputHelp: "கடவுச்சொல், குறியீடு அல்லது பண விவரங்களை சேர்க்காதீர்கள்.",
        language: "மொழி", channel: "வழி", channels: { auto: "தானாகக் கண்டறி", call: "அழைப்பு", whatsapp: "WhatsApp", sms: "SMS", email: "மின்னஞ்சல்" },
        analyze: "செய்தியைச் சரிபார்க்கவும்", clear: "அழிக்கவும்", microphoneStart: "மைக்ரோஃபோனைத் தொடங்கு", microphoneStop: "மைக்ரோஃபோனை நிறுத்து",
        speechOff: "குரல் வழிகாட்டல்: முடக்கம்", speechOn: "குரல் வழிகாட்டல்: இயக்கம்", speechStop: "நிறுத்து / ஒலி நிறுத்து", voiceHelp: "குரல் அம்சங்கள் உலாவி ஆதரவு மற்றும் அனுமதியைப் பொறுத்தது.",
        micUnsupported: "இந்த உலாவியில் மைக் பேச்சு ஆதரிக்கப்படவில்லை. செய்தியைத் தட்டச்சு செய்யவும் அல்லது ஒட்டவும்.", speechUnsupported: "இந்த உலாவியில் குரல் வழிகாட்டல் இல்லை. முடிவுகள் திரையில் இருக்கும்.",
        listeningStart: "மைக்ரோஃபோன் தொடங்குகிறது.", listening: "கேட்கிறது. தயாரானதும் பேசுங்கள்.", noSpeech: "இப்போது பேச்சு கேட்கவில்லை. மைக் தொடர்ந்து கேட்கிறது.",
        micStopped: "மைக்ரோஃபோன் நிறுத்தப்பட்டது.", micEnded: "மைக்ரோஃபோன் முடிந்தது. விரும்பினால் மீண்டும் தொடங்குங்கள்.", micDenied: "மைக்ரோஃபோன் அனுமதி மறுக்கப்பட்டது. அனுமதி அளிக்கவும் அல்லது செய்தியைத் தட்டச்சு செய்யவும்.",
        micError: "மைக்ரோஃபோனில் சிக்கல் ஏற்பட்டது. மீண்டும் முயற்சிக்கவும் அல்லது தட்டச்சு செய்யவும்.", micStartError: "மைக்ரோஃபோனைத் தொடங்க முடியவில்லை. அனுமதியைச் சரிபார்க்கவும் அல்லது தட்டச்சு செய்யவும்.",
        speechError: "குரல் வழிகாட்டலை இயக்க முடியவில்லை. முடிவையும் படிகளையும் திரையில் படிக்கலாம்.", speechStartError: "குரல் வழிகாட்டலைத் தொடங்க முடியவில்லை. முடிவு திரையில் உள்ளது.", speechStopped: "குரல் வழிகாட்டல் நிறுத்தப்பட்டது. விரும்பினால் மீண்டும் இயக்குங்கள்.",
        presets: "உதாரணத்தைப் பாருங்கள்", why: "இது ஏன் குறிக்கப்பட்டது", actionsTitle: "இப்போது செய்ய வேண்டியது", safety: "செய்திகள் இந்த உலாவியிலேயே சரிபார்க்கப்படும். கடவுச்சொல், குறியீடு அல்லது பண விவரங்களைப் பகிர வேண்டாம்; தனியாகச் சரிபாருங்கள்.",
        keyboardAnalyze: "சரிபார்க்க", keyboardClear: "அழிக்க", emptyBadge: "செய்தி இல்லை", emptyVerdict: "சரிபார்க்க செய்தியைச் சேர்க்கவும்", fallbackVerdict: "சரிபார்ப்பை முடிக்க முடியவில்லை",
        genericReason: "சரிபார்க்கும் முன் அவசரமாகச் செயல்பட இந்த வார்த்தைகள் அழுத்தம் கொடுக்கலாம்.", genericAction: "அதிகாரப்பூர்வ செயலி அல்லது நீங்களே கண்டறிந்த நம்பகமான எண்ணில் சரிபாருங்கள்.", saferPrefix: "பாதுகாப்பான செயல்:", matchedPrefix: "கண்டறிந்த சொற்கள்:",
        clearAnnouncement: "செய்தியும் முடிவுகளும் அழிக்கப்பட்டன.", emptyAnnouncement: "சரிபார்க்க செய்தி இல்லை. தனிப்பட்ட விவரங்களை நீக்கி ஒட்டவும்.",
        count: "{count} / {max}", signalCountOne: "{tier}. {count} எச்சரிக்கை அறிகுறி கண்டறியப்பட்டது.", signalCountMany: "{tier}. {count} எச்சரிக்கை அறிகுறிகள் கண்டறியப்பட்டன.",
        summaryEmpty: "பொதுவான மோசடி அறிகுறிகளைப் பார்க்க செய்தியைச் சேர்க்கவும். தனிப்பட்ட தகவல்களை விடுங்கள்.", summarySignals: "அழுத்தத்தின் சாத்தியமான அறிகுறிகள்: {signals}. செயல்படும் முன் தனியாகச் சரிபாருங்கள்.",
        summarySafe: "இந்த ஆரம்பச் சரிபார்ப்பில் வலுவான அறிகுறிகள் இல்லை. எதிர்பாராத கோரிக்கைகளைத் தனியாகச் சரிபாருங்கள்.", statusCheckError: "செய்தியைச் சரிபார்க்க முடியவில்லை. நிறுத்தி, நம்பகமான தொடர்பு வழியில் உறுதிப்படுத்துங்கள்."
      }),
      tiers: { "No known signs found": "வலுவான அறிகுறிகள் இல்லை", Caution: "எச்சரிக்கையாக இருங்கள்", "High Risk": "அதிக ஆபத்து", "Scam Likely": "மோசடியாக இருக்கலாம்", EMPTY: "சரிபார்க்க செய்தியைச் சேர்க்கவும்" },
      categories: { authority: "அதிகார அல்லது அடையாளக் கூற்று", urgency: "அவசரம் அல்லது காலக்கெடு அழுத்தம்", payment_or_access: "பணம் அல்லது குறியீடு கோரிக்கை", remote_access_or_link: "இணைப்பு அல்லது சாதன அணுகல் அழுத்தம்", secrecy: "ரகசியம் அல்லது தனிமைப்படுத்தல் கோரிக்கை", call_forwarding: "அழைப்பைத் திருப்பும் குறியீடு", sms_short_link: "குறுக்கப்பட்ட SMS இணைப்பு", unknown_sender_lure: "அறியாத எண் அல்லது பகிரப்பட்ட செய்தி", upi_collect_trap: "UPI கோரிக்கை அல்லது PIN வலை", unsafe_app_install: "APK அல்லது திரைப் பகிர்வு கோரிக்கை", invoice_domain_spoof: "சந்தேகமான விலைப்பட்டியல் அல்லது மின்னஞ்சல் டொமைன்", call_control: "அழைப்பு அல்லது வீடியோ கட்டுப்பாடு", sexual_coercion: "மிரட்டல் அல்லது தனிப்பட்ட வீடியோ அச்சுறுத்தல்" },
      actions: {
        EMPTY: ["தனிப்பட்ட விவரங்கள் இல்லாத செய்தியை ஒட்டவும்.", "எதிர்பாராத கோரிக்கைகளைத் தனியாகச் சரிபாருங்கள்."],
        "No known signs found": ["வலுவான அறிகுறிகள் இல்லை; இது செய்தி உண்மை என்பதற்கான உறுதி அல்ல.", "தகவல், குறியீடு அல்லது பணத்தைப் பகிரும் முன் சரிபாருங்கள்."],
        Caution: ["பதில் அளிப்பதற்கு, பணம் செலுத்துவதற்கு அல்லது இணைப்பைத் திறப்பதற்கு முன் நிறுத்துங்கள்.", "நீங்களே கண்டறிந்த தொடர்பு வழியில் சரிபாருங்கள்.", "சந்தேகம் இருந்தால் நம்பகமான ஒருவரிடம் பேசுங்கள்."],
        "High Risk": ["அவசரப்படுத்தினால் அல்லது தனிமைப்படுத்தினால் அழைப்பை நிறுத்துங்கள்.", "குறியீடு, கடவுச்சொல், பணம் அல்லது சாதன அணுகலைப் பகிர வேண்டாம்.", "நம்பகமான எண்ணில் வங்கி அல்லது நிறுவனத்தைத் தொடர்புகொள்ளுங்கள்."],
        "Scam Likely": ["அழைப்பைத் துண்டிக்கவும் அல்லது பதிலளிப்பதை நிறுத்தவும்.", "குறியீடு, கடவுச்சொல், பணம் அல்லது சாதன அணுகலைப் பகிர வேண்டாம்.", "வங்கி அல்லது நபரைத் தனியான நம்பகமான வழியில் தொடர்புகொள்ளுங்கள்."]
      }, presetNames: {}
    }),
    "mr-IN": Object.freeze({
      languageName: "मराठी", speechLocale: "mr-IN",
      labels: Object.freeze({
        tagline: "थांबा. तपासा. मग ठरवा.", subtitle: "संदेश किंवा कॉलचे लिखित रूप द्या, किंवा मायक्रोफोन वापरा.", checker: "संदेश तपासा",
        message: "संदेश किंवा कॉलचे लिखित रूप", placeholder: "संदेश येथे टाइप करा किंवा पेस्ट करा.", inputHelp: "पासवर्ड, कोड किंवा पेमेंटची माहिती देऊ नका.",
        language: "भाषा", channel: "माध्यम", channels: { auto: "आपोआप ओळखा", call: "कॉल", whatsapp: "WhatsApp", sms: "SMS", email: "ईमेल" },
        analyze: "संदेश तपासा", clear: "पुसून टाका", microphoneStart: "मायक्रोफोन सुरू करा", microphoneStop: "मायक्रोफोन थांबवा",
        speechOff: "बोलून मार्गदर्शन: बंद", speechOn: "बोलून मार्गदर्शन: सुरू", speechStop: "थांबवा / म्यूट", voiceHelp: "आवाजाची सुविधा ब्राउझरच्या आधारावर आणि परवानगीवर अवलंबून असते.",
        micUnsupported: "या ब्राउझरमध्ये मायक्रोफोनवरून मजकूर लिहिण्याची सुविधा नाही. संदेश टाइप करा किंवा पेस्ट करा.", speechUnsupported: "या ब्राउझरमध्ये बोलून मार्गदर्शन उपलब्ध नाही. निकाल स्क्रीनवर दिसतील.",
        listeningStart: "मायक्रोफोन सुरू होत आहे.", listening: "ऐकत आहे. तयार असाल तेव्हा बोला.", noSpeech: "आत्ता आवाज ऐकू आला नाही. मायक्रोफोन ऐकत आहे.",
        micStopped: "मायक्रोफोन थांबवला.", micEnded: "मायक्रोफोन बंद झाला. हवे असल्यास पुन्हा सुरू करा.", micDenied: "मायक्रोफोनची परवानगी नाकारली. ब्राउझरमध्ये परवानगी द्या किंवा संदेश टाइप करा.",
        micError: "मायक्रोफोनमध्ये अडचण आली. पुन्हा प्रयत्न करा किंवा संदेश टाइप करा.", micStartError: "मायक्रोफोन सुरू झाला नाही. परवानगी तपासा किंवा संदेश टाइप करा.",
        speechError: "बोलून मार्गदर्शन ऐकू आले नाही. निकाल आणि पायऱ्या स्क्रीनवर वाचा.", speechStartError: "बोलून मार्गदर्शन सुरू झाले नाही. निकाल स्क्रीनवर वाचा.", speechStopped: "बोलून मार्गदर्शन थांबवले. हवे असल्यास पुन्हा सुरू करा.",
        presets: "उदाहरण वापरून पाहा", why: "हे का धोक्याचे वाटले", actionsTitle: "आत्ता काय करा", safety: "मजकूराची तपासणी याच ब्राउझरमध्ये होते. पासवर्ड, कोड किंवा पेमेंट माहिती शेअर करू नका; विनंतीची स्वतंत्रपणे खात्री करा.",
        keyboardAnalyze: "तपासण्यासाठी", keyboardClear: "पुसण्यासाठी", emptyBadge: "रिकामा संदेश", emptyVerdict: "तपासण्यासाठी संदेश द्या", fallbackVerdict: "तपासणी पूर्ण झाली नाही",
        genericReason: "तपासण्यापूर्वी कृती करण्यासाठी हा मजकूर दबाव आणू शकतो.", genericAction: "अधिकृत अॅप किंवा तुम्ही स्वतः शोधलेल्या विश्वासार्ह क्रमांकावरून खात्री करा.", saferPrefix: "सुरक्षित पाऊल:", matchedPrefix: "आढळलेले शब्द:",
        clearAnnouncement: "संदेश आणि निकाल पुसले.", emptyAnnouncement: "तपासण्यासाठी संदेश नाही. वैयक्तिक माहिती काढून संदेश पेस्ट करा.",
        count: "{count} / {max}", signalCountOne: "{tier}. {count} इशारा आढळला.", signalCountMany: "{tier}. {count} इशारे आढळले.",
        summaryEmpty: "सामान्य फसवणुकीचे संकेत तपासण्यासाठी संदेश द्या. खाजगी माहिती टाळा.", summarySignals: "दबावाचे संभाव्य संकेत: {signals}. कृती करण्यापूर्वी स्वतंत्रपणे खात्री करा.",
        summarySafe: "या प्राथमिक तपासणीत ठोस संकेत आढळले नाहीत. अनपेक्षित विनंत्यांची स्वतंत्रपणे खात्री करा.", statusCheckError: "संदेश तपासता आला नाही. थांबा आणि विश्वासार्ह संपर्कातून खात्री करा."
      }),
      tiers: { "No known signs found": "ठोस संकेत नाहीत", Caution: "सावध रहा", "High Risk": "जास्त धोका", "Scam Likely": "फसवणूक असण्याची शक्यता", EMPTY: "तपासण्यासाठी संदेश द्या" },
      categories: { authority: "अधिकारी किंवा ओळखीचा दावा", urgency: "घाई किंवा मुदतीचा दबाव", payment_or_access: "पैसे किंवा कोडची मागणी", remote_access_or_link: "लिंक किंवा डिव्हाइस प्रवेशाचा दबाव", secrecy: "गुप्त ठेवण्याची किंवा वेगळे करण्याची मागणी", call_forwarding: "कॉल फॉरवर्डिंग कोडची मागणी", sms_short_link: "लहान केलेली SMS लिंक", unknown_sender_lure: "अनोळखी नंबर किंवा फॉरवर्ड केलेला संदेश", upi_collect_trap: "UPI कलेक्ट किंवा PINचा सापळा", unsafe_app_install: "APK किंवा स्क्रीन शेअरची मागणी", invoice_domain_spoof: "संशयास्पद इनव्हॉइस किंवा ईमेल डोमेन", call_control: "कॉल किंवा व्हिडिओवर नियंत्रण", sexual_coercion: "ब्लॅकमेल किंवा खाजगी व्हिडिओची धमकी" },
      actions: {
        EMPTY: ["खाजगी माहिती नसलेला संदेश पेस्ट करा.", "अनपेक्षित विनंतीची स्वतंत्रपणे खात्री करा."],
        "No known signs found": ["ठोस संकेत आढळले नाहीत; याचा अर्थ संदेश खरा आहे याची खात्री नाही.", "माहिती, कोड किंवा पैसे देण्यापूर्वी तपासा."],
        Caution: ["उत्तर देण्यापूर्वी, पैसे भरण्यापूर्वी किंवा लिंक उघडण्यापूर्वी थांबा.", "स्वतः शोधलेल्या संपर्कातून खात्री करा.", "काही वेगळे वाटल्यास विश्वासू व्यक्तीशी बोला."],
        "High Risk": ["घाई किंवा एकटे ठेवण्याचा दबाव असल्यास कॉल थांबवा.", "कोड, पासवर्ड, पैसे किंवा डिव्हाइसचा प्रवेश शेअर करू नका.", "संस्थेशी सेव्ह केलेल्या विश्वासार्ह नंबरवर संपर्क करा."],
        "Scam Likely": ["कॉल कट करा किंवा उत्तर देणे थांबवा.", "कोड, पासवर्ड, पैसे किंवा डिव्हाइसचा प्रवेश शेअर करू नका.", "बँक किंवा व्यक्तीशी स्वतंत्र विश्वासार्ह मार्गाने संपर्क करा."]
      }, presetNames: {}
    })
  });

  return Object.freeze({
    defaultLocale: DEFAULT_LOCALE,
    detectionLocales: DETECTION_LOCALES,
    isDetectionSupported: function (locale) { return DETECTION_LOCALES.indexOf(locale) !== -1; },
    categoryKeys: CATEGORIES,
    officialHelp: OFFICIAL_HELP,
    catalog: catalog,
    get: function (locale) { return catalog[locale] || catalog[DEFAULT_LOCALE]; }
  });
});
