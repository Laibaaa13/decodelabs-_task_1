import sys
import math


def calculate_entropy(password: str) -> float:
    """Estimate password entropy (security strength)."""
    if not password:
        return 0.0
    has_lower = any(c.islower() for c in password)
    has_upper = any(c.isupper() for c in password)
    has_digit = any(c.isdigit() for c in password)
    has_special = any(not c.isalnum() for c in password)
    pool_size = 0
    if has_lower:
        pool_size += 26
    if has_upper:
        pool_size += 26
    if has_digit:
        pool_size += 10
    if has_special:
        pool_size += 32
    if pool_size == 0:
        return 0.0
    return len(password) * math.log2(pool_size)


def check_password_strength(password: str):
    """Analyzes password strength."""
    if not password:
        return "Weak", "Password cannot be empty.", 0.0

    length = len(password)
    feedback_parts = []

    # Length Check
    if length < 8:
        return "Weak", "Password must be at least 8 characters long.", 0.0
    elif length >= 12:
        feedback_parts.append("✅ Good length")
    else:
        feedback_parts.append("⚠️ Decent length (consider 12+ characters)")

    # Character checks
    has_upper = any(c.isupper() for c in password)
    has_lower = any(c.islower() for c in password)
    has_digit = any(c.isdigit() for c in password)
    has_special = any(not c.isalnum() for c in password)

    # Scoring
    score = length
    if has_upper:
        score += 15
    if has_lower:
        score += 10
    if has_digit:
        score += 12
    if has_special:
        score += 18

    # Strength Classification
    if score < 35:
        strength = "Weak"
    elif score < 55:
        strength = "Medium"
    else:
        strength = "Strong"

    # Feedback
    if not has_upper:
        feedback_parts.append("❌ Add at least one uppercase letter (A-Z)")
    if not has_lower:
        feedback_parts.append("❌ Add at least one lowercase letter (a-z)")
    if not has_digit:
        feedback_parts.append("❌ Add at least one number (0-9)")
    if not has_special:
        feedback_parts.append("❌ Add at least one special character (!@#$%^&*)")

    if strength == "Strong":
        feedback_parts.append("🎉 Excellent! This is a strong password.")

    feedback = "\n".join(feedback_parts)
    entropy = calculate_entropy(password)

    return strength, feedback, entropy


def main():
    print("🔐 Professional Password Strength Checker")
    print("=" * 50)
    try:
        password = input("\nEnter your password: ").strip()
        if not password:
            print("❌ Error: Password cannot be empty.")
            sys.exit(1)

        strength, feedback, entropy = check_password_strength(password)
        strength_colors = {
            "Weak": "🔴",
            "Medium": "🟠",
            "Strong": "🟢"
        }
        print("\n" + "=" * 50)
        print(f"STRENGTH : {strength_colors.get(strength, '⚪')} {strength.upper()}")
        print(f"ENTROPY  : {entropy:.1f} bits")
        print("-" * 50)
        print("FEEDBACK:")
        print(feedback)
        print("=" * 50)

        if strength == "Strong":
            print("\n💡 Security Tip: This password is ready for use!")
        else:
            print("\n💡 Recommendation: Improve your password using the feedback above.")

    except KeyboardInterrupt:
        print("\n\nProgram terminated by user.")
    except Exception as e:
        print(f"\n❌ An error occurred: {e}")


if __name__ == "__main__":
    main()
