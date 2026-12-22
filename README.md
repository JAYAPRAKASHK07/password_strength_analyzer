# Password Strength Analyzer

A beginner-friendly Python command-line project for assessing password quality.

## Features

- Checks password length (12- and 16-character thresholds).
- Checks lowercase, uppercase, digits, and special characters.
- Flags repeated characters, common passwords, and obvious sequences.
- Produces a heuristic strength label and a rough entropy estimate.
- Gives improvement recommendations.
- Generates three random password alternatives using Python's `secrets` module.
- Hides password input and does not save or transmit passwords.

## Requirements

- Python 3.8 or newer
- No third-party packages required

## Run on Linux / Xubuntu

1. Open Terminal.
2. Move into the project folder:

   ```bash
   cd password_strength_analyzer
   ```

3. Run the program:

   ```bash
   python3 password_analyzer.py
   ```

4. Type a test password when prompted. The characters will not appear on screen.

## Important limitations

- "Uniqueness" here means local checks for repeated characters and predictable patterns.
- The program cannot tell whether you reused a password on another website.
- It does not query breached-password databases.
- The entropy number is a rough estimate based on character categories. It is not a guarantee of password strength.
- The built-in common-password list is intentionally small for this beginner project.

## Suggested future improvements

1. Add unit tests for the analysis functions.
2. Expand the common-password dictionary using a safe local list.
3. Add a graphical user interface.
4. Add an optional privacy-preserving breached-password check using a k-anonymity API.
5. Add a password-manager-friendly export only if the user explicitly requests it (never log passwords).

## Portfolio description

**Password Strength Analyzer | Python**

Built a command-line password assessment tool that evaluates password length, character diversity, repeated characters, common-password patterns, and predictable sequences. Added actionable recommendations and cryptographically secure password generation using Python's `secrets` module. Password input is hidden and processed locally without storage or network transmission.
