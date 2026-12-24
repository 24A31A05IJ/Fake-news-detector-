
import re

SCAM_KEYWORDS = [
    "urgent",
    "winner",
    "free prize",
    "claim now",
    "click here",
    "bank account",
    "verify your account",
    "otp",
    "password",
    "lottery",
    "limited time",
    "send money",
    "cash prize",
    "account blocked"
]


def analyze_message(message):
    message_lower = message.lower()

    detected_keywords = []

    for keyword in SCAM_KEYWORDS:
        if keyword in message_lower:
            detected_keywords.append(keyword)

    urls = re.findall(
        r"https?://[^\s]+|www\.[^\s]+",
        message,
        re.IGNORECASE
    )

    risk_score = min(len(detected_keywords) * 15, 100)

    if urls:
        risk_score = min(risk_score + 20, 100)

    if risk_score >= 60:
        risk_level = "HIGH"
    elif risk_score >= 30:
        risk_level = "MEDIUM"
    else:
        risk_level = "LOW"

    return {
        "message": message,
        "risk_score": risk_score,
        "risk_level": risk_level,
        "detected_keywords": detected_keywords,
        "suspicious_urls": urls
    }


if __name__ == "__main__":

    print("================================")
    print("       AI-ScamShield")
    print("   Scam Message Detector")
    print("================================")

    user_message = input("\nEnter a message to analyze: ")

    result = analyze_message(user_message)

    print("\n--------- ANALYSIS RESULT ---------")
    print("Risk Level:", result["risk_level"])
    print("Risk Score:", result["risk_score"], "/ 100")
    print("Detected Keywords:", result["detected_keywords"])
    print("Suspicious URLs:", result["suspicious_urls"])

    if result["risk_level"] == "HIGH":
        print("\nWARNING: Multiple scam indicators detected!")

    elif result["risk_level"] == "MEDIUM":
        print("\nCAUTION: Suspicious indicators found.")

    else:
        print("\nNo strong scam indicators detected.")

    print("-----------------------------------")

