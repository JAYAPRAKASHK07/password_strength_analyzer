#!/usr/bin/env python3
"""
Password Strength Analyzer
A local, command-line password assessment tool.

Security notes:
- Password input is hidden using getpass.
- Passwords are not saved, logged, or transmitted.
- Generated alternatives use Python's cryptographically secure `secrets` module.
- The tool cannot determine whether a password has been reused on another site
  or exposed in a data breach unless an external breach-check service/database
  is added. This version performs local pattern and repetition checks only.
"""

import getpass
import math
import re
import secrets
import string

COMMON_PASSWORDS = {
    "password", "password123", "123456", "123456789", "qwerty",
    "qwerty123", "admin", "letmein", "welcome", "iloveyou",
    "abc123", "111111", "000000", "123123", " India123".strip().lower()
}

SEQUENCES = (
    "abcdefghijklmnopqrstuvwxyz",
    "0123456789",
    "qwertyuiop",
    "asdfghjkl",
    "zxcvbnm",
)


def has_sequence(password: str) -> bool:
    """Detects common ascending or keyboard sequences of 4+ characters."""
    lowered = password.lower()
    for sequence in SEQUENCES:
        for index in range(len(sequence) - 3):
            chunk = sequence[index:index + 4]
            if chunk in lowered or chunk[::-1] in lowered:
                return True
    return False


def analyze_password(password: str) -> dict:
    """Return local password-quality checks and a heuristic strength score."""
    checks = {
        "length_12": len(password) >= 12,
        "length_16": len(password) >= 16,
        "lowercase": any(ch.islower() for ch in password),
        "uppercase": any(ch.isupper() for ch in password),
        "digit": any(ch.isdigit() for ch in password),
        "special": any(ch in string.punctuation for ch in password),
        "no_repeated_character": len(set(password)) == len(password),
        "not_common": password.lower() not in COMMON_PASSWORDS,
        "no_obvious_sequence": not has_sequence(password),
    }

    # A simple heuristic score, not a formal security guarantee.
    score = 0
    score += 2 if len(password) >= 16 else 1 if len(password) >= 12 else 0
    score += sum(checks[key] for key in (
        "lowercase", "uppercase", "digit", "special"
    ))
    score += 1 if checks["no_repeated_character"] else 0
    score += 1 if checks["not_common"] else 0
    score += 1 if checks["no_obvious_sequence"] else 0

    if not password or password.lower() in COMMON_PASSWORDS:
        strength = "Very Weak"
    elif score <= 3:
        strength = "Weak"
    elif score <= 5:
        strength = "Moderate"
    elif score <= 7:
        strength = "Strong"
    else:
        strength = "Very Strong"

    # Rough estimate only; real password entropy depends on how it was created.
    charset_size = 0
    if checks["lowercase"]:
        charset_size += 26
    if checks["uppercase"]:
        charset_size += 26
    if checks["digit"]:
        charset_size += 10
    if checks["special"]:
        charset_size += len(string.punctuation)
    estimated_entropy = (
        len(password) * math.log2(charset_size)
        if charset_size > 0 else 0
    )

    return {
        "checks": checks,
        "score": score,
        "max_score": 10,
        "strength": strength,
        "estimated_entropy": estimated_entropy,
    }


def generate_password(length: int = 20) -> str:
    """Generate a random password containing all four character categories."""
    if length < 12:
        raise ValueError("Generated passwords must be at least 12 characters.")

    groups = [
        string.ascii_lowercase,
        string.ascii_uppercase,
        string.digits,
        string.punctuation,
    ]

    # Guarantee at least one character from each category.
    chars = [secrets.choice(group) for group in groups]
    all_chars = string.ascii_letters + string.digits + string.punctuation
    chars.extend(secrets.choice(all_chars) for _ in range(length - len(chars)))

    # Securely shuffle the characters.
    for i in range(len(chars) - 1, 0, -1):
        j = secrets.randbelow(i + 1)
        chars[i], chars[j] = chars[j], chars[i]

    return "".join(chars)


def show_results(result: dict) -> None:
    labels = {
        "length_12": "At least 12 characters",
        "length_16": "At least 16 characters (recommended)",
        "lowercase": "Contains lowercase letters",
        "uppercase": "Contains uppercase letters",
        "digit": "Contains numbers",
        "special": "Contains special characters",
        "no_repeated_character": "No repeated characters",
        "not_common": "Not in the built-in common-password list",
        "no_obvious_sequence": "No obvious sequence detected",
    }

    print("\n" + "=" * 52)
    print("PASSWORD ANALYSIS")
    print("=" * 52)
    for key, label in labels.items():
        status = "PASS" if result["checks"][key] else "CHECK"
        print(f"[{status:5}] {label}")

    print("-" * 52)
    print(f"Strength: {result['strength']}")
    print(f"Heuristic score: {result['score']}/{result['max_score']}")
    print(
        "Estimated entropy: "
        f"{result['estimated_entropy']:.1f} bits (rough estimate)"
    )
    print("=" * 52)


def show_recommendations(result: dict) -> None:
    checks = result["checks"]
    tips = []

    if not checks["length_12"]:
        tips.append("Use at least 12 characters; 16 or more is better.")
    elif not checks["length_16"]:
        tips.append("Consider increasing the length to 16 characters or more.")
    if not checks["lowercase"]:
        tips.append("Include lowercase letters.")
    if not checks["uppercase"]:
        tips.append("Include uppercase letters.")
    if not checks["digit"]:
        tips.append("Include numbers.")
    if not checks["special"]:
        tips.append("Include special characters.")
    if not checks["no_repeated_character"]:
        tips.append("Avoid repeated characters and repeated patterns.")
    if not checks["not_common"]:
        tips.append("Avoid common passwords and predictable substitutions.")
    if not checks["no_obvious_sequence"]:
        tips.append("Avoid keyboard patterns and sequences such as abcd or 1234.")

    print("\nRECOMMENDATIONS")
    if tips:
        for tip in tips:
            print(f"- {tip}")
    else:
        print("- Good result. Use a unique password for every account.")
        print("- Store passwords in a reputable password manager.")
        print("- Enable multi-factor authentication wherever possible.")


def main() -> None:
    print("=" * 52)
    print("       PASSWORD STRENGTH ANALYZER")
    print("=" * 52)
    print("Your password is checked locally and is not stored.")
    print("Tip: Use a test password, not your real account password.\n")

    while True:
        password = getpass.getpass("Enter a password to analyze: ")
        if not password:
            print("Password cannot be empty. Try again.\n")
            continue
        break

    result = analyze_password(password)
    show_results(result)
    show_recommendations(result)

    print("\nSTRONGER PASSWORD ALTERNATIVES")
    print("Generated locally using Python's secrets module:")
    for number in range(1, 4):
        print(f"{number}. {generate_password()}")

    print("\nImportant:")
    print("- Never reuse the same password across different accounts.")
    print("- This tool cannot check password reuse across your accounts.")
    print("- It does not check live data breaches or guarantee security.")
    print("- Save generated passwords only in a trusted password manager.")


if __name__ == "__main__":
    main()
