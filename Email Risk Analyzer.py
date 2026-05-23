import re

# Suspicious keywords and phrases
suspicious_keywords = [
    "urgent",
    "immediately",
    "verify your account",
    "click here",
    "password",
    "bank details",
    "otp",
    "confidential",
    "winner",
    "claim prize",
    "limited time",
    "login now"
]


def analyze_email(email_text):
    risk_score = 0
    warnings = []

    # Check suspicious keywords
    for keyword in suspicious_keywords:
        if keyword.lower() in email_text.lower():
            risk_score += 1
            warnings.append(f"Suspicious phrase detected: '{keyword}'")

    # Detect links
    links = re.findall(r'https?://\\S+|www\\.\\S+', email_text)
    if links:
        risk_score += len(links)
        warnings.append("Email contains external links.")

    # Detect email addresses
    emails = re.findall(r'\\S+@\\S+', email_text)
    if emails:
        warnings.append("Email contains email addresses.")

    # Determine risk level
    if risk_score >= 5:
        risk_level = "HIGH RISK"
    elif risk_score >= 3:
        risk_level = "MEDIUM RISK"
    else:
        risk_level = "LOW RISK"

    return risk_level, warnings


# Main Program
print("=== Email Risk Analyzer ===")
email_content = input("Paste email content:\\n")

risk, warnings = analyze_email(email_content)

print(f"\\nRisk Level: {risk}")

if warnings:
    print("\\nWarnings:")
    for warning in warnings:
        print(f"- {warning}")
else:
    print("No suspicious content detected.")
