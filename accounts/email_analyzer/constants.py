DEFAULT_KEYWORD_RULES = (
    {
        "phrase": "urgent",
        "weight": 14,
        "category": "urgency",
        "description": "Pressure language that pushes the reader to act quickly.",
    },
    {
        "phrase": "verify",
        "weight": 12,
        "category": "verification",
        "description": "A request to verify identity or account ownership.",
    },
    {
        "phrase": "click here",
        "weight": 14,
        "category": "link",
        "description": "A generic link prompt that hides the real action.",
    },
    {
        "phrase": "password",
        "weight": 18,
        "category": "credential",
        "description": "Direct credential harvesting language.",
    },
    {
        "phrase": "bank",
        "weight": 10,
        "category": "finance",
        "description": "Bank-related claims often appear in phishing and refund scams.",
    },
    {
        "phrase": "otp",
        "weight": 16,
        "category": "credential",
        "description": "One-time password requests are high-risk in unsolicited email.",
    },
    {
        "phrase": "reset",
        "weight": 10,
        "category": "account",
        "description": "Password-reset style language is commonly abused.",
    },
    {
        "phrase": "account suspended",
        "weight": 20,
        "category": "urgency",
        "description": "Threats about losing access are a strong phishing signal.",
    },
    {
        "phrase": "gift card",
        "weight": 22,
        "category": "fraud",
        "description": "Gift card payment requests are highly suspicious.",
    },
    {
        "phrase": "wire transfer",
        "weight": 24,
        "category": "fraud",
        "description": "Wire transfer requests are common in business email compromise.",
    },
    {
        "phrase": "confirm",
        "weight": 10,
        "category": "verification",
        "description": "Confirmation requests can be used to capture credentials.",
    },
    {
        "phrase": "refund",
        "weight": 10,
        "category": "finance",
        "description": "Refund bait is a common phishing lure.",
    },
    {
        "phrase": "payment failed",
        "weight": 16,
        "category": "finance",
        "description": "Payment-failure claims are often used to force clicks.",
    },
    {
        "phrase": "security alert",
        "weight": 13,
        "category": "security",
        "description": "Security alert language may be legitimate, but it increases risk when combined with other signals.",
    },
    {
        "phrase": "login immediately",
        "weight": 18,
        "category": "urgency",
        "description": "Immediate login instructions can indicate account takeover attempts.",
    },
)

SHORTENER_DOMAINS = ("bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "ow.ly")
FREE_MAIL_DOMAINS = ("gmail.com", "yahoo.com", "outlook.com", "hotmail.com")
TRUST_BRANDS = ("bank", "paypal", "microsoft", "google", "amazon", "office", "admin")
DISPLAY_PREDICTION_LABELS = {
    "legitimate": "Safe",
    "suspicious": "Spam",
    "phishing": "Phishing",
}
SUSPICIOUS_TLDS = {
    "biz",
    "click",
    "fit",
    "gq",
    "info",
    "live",
    "rest",
    "ru",
    "shop",
    "support",
    "tk",
    "top",
    "work",
    "xyz",
    "zip",
}
COMMON_MULTI_PART_TLDS = {
    "ac.in",
    "co.in",
    "co.uk",
    "com.au",
    "com.br",
    "com.mx",
    "edu.au",
    "org.uk",
}
OFFICIAL_BRAND_DOMAINS = {
    "amazon": {"amazon.com", "amazon.in", "amazon.co.uk"},
    "google": {"google.com", "gmail.com"},
    "microsoft": {"microsoft.com", "office.com", "outlook.com", "live.com"},
    "paypal": {"paypal.com"},
}
LOOKALIKE_TRANSLATION = str.maketrans(
    {
        "0": "o",
        "1": "l",
        "3": "e",
        "4": "a",
        "5": "s",
        "7": "t",
        "@": "a",
    }
)
CREDENTIAL_TOKENS = ("password", "otp", "pin", "ssn", "credential", "passcode", "login code")
