
from src.scam_detector import analyze_message


def main():
    print("=" * 45)
    print("          AI-SCAMSHIELD")
    print("     AI-Powered Scam Detection System")
    print("=" * 45)

    while True:
        message = input("\nEnter a message (or type 'exit'): ")

        if message.lower() == "exit":
            print("Thank you for using AI-ScamShield!")
            break

        if not message.strip():
            print("Please enter a valid message.")
            continue

        result = analyze_message(message)

        print("\n========== DETECTION RESULT ==========")
        print("Risk Level:", result["risk_level"])
        print("Risk Score:", result["risk_score"], "/ 100")

        print("Detected Keywords:",
              result["detected_keywords"])

        print("Suspicious URLs:",
              result["suspicious_urls"])

        print("======================================")

        
if __name__ == "__main__":
    main()
