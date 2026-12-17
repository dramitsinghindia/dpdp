// Principal portal strings. Add a language by adding a dictionary with the same keys; missing keys fall back to English.
// Hindi strings should be reviewed by a professional translator before go-live.
export type Lang = "en" | "hi";

const en = {
  privacy_portal: "Privacy portal",
  intro: "See and change how your personal data is used, make a request, or raise a grievance.",
  identifier: "Email or mobile number you gave us",
  send_code: "Send code",
  code_sent: "If we hold data linked to {id}, we have sent a 6-digit code.",
  code: "Code",
  sign_in: "Sign in",
  back: "Back",
  questions: "Questions:",
  loading: "Loading…",
  sign_out: "Sign out",
  how_we_use: "How we use your data",
  how_we_use_note: "Each use needs your consent, except where the law allows it without consent. You can withdraw consent at any time; it takes effect immediately.",
  needed: "needed for the service",
  data: "Data:",
  via_cm: "via consent manager",
  since: "since",
  withdraw: "Withdraw",
  give_consent: "Give consent",
  withdraw_all: "Withdraw all optional consents",
  legit_uses: "Uses allowed by law without consent",
  other_bases: "Other ways we are allowed to use your data",
  privacy_choices: "Your privacy choices",
  dns: "Do not sell or share my personal information",
  limit_sensitive: "Limit the use of my sensitive personal information",
  opted_out: "Opt-out request honoured",
  gpc_seen: "Your browser sent a Global Privacy Control signal, so we have treated it as a request to opt out of selling or sharing.",
  opt_back_in: "Allow again",
  opt_out: "Opt out",
  complain_to: "If you are not satisfied with our response, you may complain to the {r}.",
  dpo: "Data Protection Officer:",
  board: "If you are not satisfied with our response, you may complain to the Data Protection Board of India.",
  your_requests: "Your requests",
  reference: "Reference", type: "Type", status: "Status", due_by: "Due by",
  no_requests: "No requests yet.",
  make_request: "Make a request",
  what_need: "What do you need?",
  nominee_name: "Nominee name", nominee_mobile: "Nominee mobile",
  details_optional: "Details (optional)",
  erasure_note: "We will erase your data and ask our processors to do the same, except where another law requires us to keep it.",
  submit: "Submit",
  child_consent: "Consent for a child",
  guardian_of: "You are a verified guardian for {n} account(s).",
  guardian_note: "If your child has asked to use our service, verify that you are their parent. We check you are an adult through DigiLocker or an age token; we do not store your documents.",
  child_id: "Child's account ID from the request",
  test_verifier: "Test verifier (dev)",
  verify_me: "Verify me",
  t_access: "Get a summary of my data", t_correction: "Correct my data", t_updating: "Update my data",
  t_completion: "Complete missing data", t_erasure: "Erase my data", t_nomination: "Nominate someone", t_grievance: "Raise a grievance",
  s_granted: "given", s_withdrawn: "withdrawn", s_denied: "not given", s_expired: "expired", "s_not given": "not given",
  language: "Language",
};

const hi: Partial<typeof en> = {
  privacy_portal: "गोपनीयता पोर्टल",
  intro: "देखें और बदलें कि आपके व्यक्तिगत डेटा का उपयोग कैसे होता है, अनुरोध करें या शिकायत दर्ज करें।",
  identifier: "आपके द्वारा दिया गया ईमेल या मोबाइल नंबर",
  send_code: "कोड भेजें",
  code_sent: "यदि हमारे पास {id} से जुड़ा डेटा है, तो हमने 6 अंकों का कोड भेजा है।",
  code: "कोड",
  sign_in: "साइन इन करें",
  back: "वापस",
  questions: "प्रश्न:",
  loading: "लोड हो रहा है…",
  sign_out: "साइन आउट",
  how_we_use: "हम आपके डेटा का उपयोग कैसे करते हैं",
  how_we_use_note: "हर उपयोग के लिए आपकी सहमति ज़रूरी है, सिवाय उन मामलों के जहाँ कानून बिना सहमति के अनुमति देता है। आप कभी भी सहमति वापस ले सकते हैं; यह तुरंत लागू होती है।",
  needed: "सेवा के लिए आवश्यक",
  data: "डेटा:",
  via_cm: "सहमति प्रबंधक के माध्यम से",
  since: "से",
  withdraw: "सहमति वापस लें",
  give_consent: "सहमति दें",
  withdraw_all: "सभी वैकल्पिक सहमतियाँ वापस लें",
  legit_uses: "कानून द्वारा बिना सहमति के अनुमत उपयोग",
  other_bases: "आपके डेटा के उपयोग के अन्य कानूनी आधार",
  privacy_choices: "आपकी गोपनीयता पसंद",
  dns: "मेरी व्यक्तिगत जानकारी न बेचें और न साझा करें",
  limit_sensitive: "मेरी संवेदनशील व्यक्तिगत जानकारी का उपयोग सीमित करें",
  opted_out: "ऑप्ट-आउट अनुरोध का पालन किया गया",
  gpc_seen: "आपके ब्राउज़र ने ग्लोबल प्राइवेसी कंट्रोल संकेत भेजा है, इसलिए हमने इसे बेचने या साझा करने से ऑप्ट-आउट का अनुरोध माना है।",
  opt_back_in: "फिर से अनुमति दें",
  opt_out: "ऑप्ट-आउट करें",
  complain_to: "यदि आप हमारे उत्तर से संतुष्ट नहीं हैं, तो आप {r} में शिकायत कर सकते हैं।",
  dpo: "डेटा संरक्षण अधिकारी:",
  board: "यदि आप हमारे उत्तर से संतुष्ट नहीं हैं, तो आप भारतीय डेटा संरक्षण बोर्ड में शिकायत कर सकते हैं।",
  your_requests: "आपके अनुरोध",
  reference: "संदर्भ", type: "प्रकार", status: "स्थिति", due_by: "अंतिम तिथि",
  no_requests: "अभी कोई अनुरोध नहीं है।",
  make_request: "अनुरोध करें",
  what_need: "आपको क्या चाहिए?",
  nominee_name: "नामांकित व्यक्ति का नाम", nominee_mobile: "नामांकित व्यक्ति का मोबाइल",
  details_optional: "विवरण (वैकल्पिक)",
  erasure_note: "हम आपका डेटा मिटा देंगे और अपने प्रोसेसरों से भी ऐसा करने को कहेंगे, सिवाय उस डेटा के जिसे किसी अन्य कानून के तहत रखना ज़रूरी है।",
  submit: "जमा करें",
  child_consent: "बच्चे के लिए सहमति",
  guardian_of: "आप {n} खाते(खातों) के सत्यापित अभिभावक हैं।",
  guardian_note: "यदि आपके बच्चे ने हमारी सेवा का उपयोग करने के लिए कहा है, तो सत्यापित करें कि आप उनके माता-पिता हैं। हम डिजीलॉकर या आयु टोकन से जाँचते हैं कि आप वयस्क हैं; हम आपके दस्तावेज़ संग्रहीत नहीं करते।",
  child_id: "अनुरोध में दिया गया बच्चे का खाता आईडी",
  test_verifier: "परीक्षण सत्यापनकर्ता (डेव)",
  verify_me: "मुझे सत्यापित करें",
  t_access: "मेरे डेटा का सारांश पाएँ", t_correction: "मेरा डेटा सुधारें", t_updating: "मेरा डेटा अपडेट करें",
  t_completion: "अधूरा डेटा पूरा करें", t_erasure: "मेरा डेटा मिटाएँ", t_nomination: "किसी को नामांकित करें", t_grievance: "शिकायत दर्ज करें",
  s_granted: "दी गई", s_withdrawn: "वापस ली गई", s_denied: "नहीं दी गई", s_expired: "समाप्त", "s_not given": "नहीं दी गई",
  language: "भाषा",
};

const DICTS: Record<Lang, Partial<typeof en>> = { en, hi };
export const LANGS: [Lang, string][] = [["en", "English"], ["hi", "हिन्दी"]];
export const LOCALE_OF: Record<Lang, string> = { en: "en-IN", hi: "hi-IN" };
export type Key = keyof typeof en;

export function initialLang(): Lang {
  const saved = localStorage.getItem("dpdp.portal.lang");
  if (saved === "en" || saved === "hi") return saved;
  return navigator.language?.toLowerCase().startsWith("hi") ? "hi" : "en";
}

export function translator(lang: Lang) {
  return (key: Key, vars: Record<string, string | number> = {}) => {
    let s = (DICTS[lang][key] ?? en[key]) as string;
    for (const [k, v] of Object.entries(vars)) s = s.replace(`{${k}}`, String(v));
    return s;
  };
}
export type T = ReturnType<typeof translator>;
