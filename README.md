# CS331 Final Project MFA Password Security System

## Author: Lex Watts

### Software Used

VSCode - IDE

XAMPP - Apache and MySQL manager

Claude - AI Assistant

### Setup

1. Clone this repository using: git clone "https://github.com/LexW2007/CS331_FinalProject_MFA-Password-Security-System.git"

2. Download XAMPP if you haven't already.

3. Start Apache and MySQL in XAMPP.

4. Create the users_db database.

5. Run the init_table.sql code in phpMyAdmin to create the users table with the security_question and security_answer columns.

6. Paste this project's files into your XAMPP htdocs folder.

7. Visit http://localhost/"project-folder"/index.php

### Features

- Registration - unique usernames are required, password hashed with password_hash(), password rules, and a security question/answer chosen at signup (answer is hashed too).

- Login - verifies against the stored hash with password_verify().

- Password storage - all passwords and security-question answers are stored as hashes.

- Password reset - forgot_password.php implements a 3-step flow:

    1. Enter your username.

    2. Answer your security question.

    3. Choose and confirm a new password.

- Password complexity - minimum 8 characters, at least one uppercase letter, one lowercase letter, one digit, and one special character.

### Files

- index.php - main login/register page

- login_register.php - handles registration and login POST requests

- forgot_password.php - handles the password reset flow

- user_page.php - page shown after a successful login

- functions.php - shared password validation + security question list

- config.php - database connection

- init_table.sql - SQL to set up/update the users table

- script.js - client-side behavior

- style.css - styling

### Notes for the security writeup

Both the "user not found" and "wrong security answer" cases in forgot_password.php return the same error message, so the reset flow can't be used to enumerate valid usernames.

All secrets (passwords and security answers) are hashed, never compared or stored in plaintext.

## Multi-Factor Authentication

### MFA Setup

1. Run migration_mfa.sql in phpMyAdmin (adds MFA columns + recovery_codes and otp_codes tables).

2. Replace/add the files listed below in your htdocs project folder.

3. Edit MFA_ENC_KEY in config.php to a long random string (it encrypts TOTP secrets at rest).

### Login flow

1. Factor 1 - password (login_register.php): verified with password_verify(). Success only creates a *pending* session (mfa_user_id), never a logged-in one.

2. Factor 2 - one-time code (mfa_verify.php): authenticator-app TOTP, a simulated SMS code, or a single-use recovery code.

3. Only then does completeLogin() set user_id, which is what user_page.php checks.
Users without MFA are forced through mfa_setup.php (QR enrollment) right after their password check.

### New / changed files

- mfa_lib.php - TOTP (RFC 6238, pure PHP), simulated OTP, recovery codes, lockout, session helpers

- mfa_setup.php - QR code enrollment + recovery codes (QR drawn client-side with qrcode.js)

- mfa_verify.php - second-factor prompt

- logout.php - proper session destroy

- mfa.css, .htaccess, migration_mfa.sql

- changed: config.php, login_register.php, user_page.php

### Resilience features

- Account lockout: 5 failed attempts (password or code) -> 15 minute lock

- TOTP clock-drift tolerance (+/- 30s) and replay protection (totp_last_step, atomic update)

- Simulated codes expire in 5 min, single use, 30 s resend cooldown

- Recovery codes (8, hashed, single use) so a lost phone isn't a permanent lockout

- Pending-MFA window expires after 5 min; idle session timeout 15 min

- Session ID regenerated at each privilege change (session fixation)

- Setup page refuses to run for accounts that already have MFA (prevents a password-only attacker replacing the secret)

- TOTP secrets encrypted with AES-256-GCM; one-time codes stored as HMACs

- Login errors are generic ("Invalid username or password") to prevent username enumeration

### Testing the simulated code

Click "Text me a code" on the verify page. In demo mode the code is shown on screen and also appended to simulated_sms.log. Set MFA_DEMO_MODE to false to hide the on-screen copy.
