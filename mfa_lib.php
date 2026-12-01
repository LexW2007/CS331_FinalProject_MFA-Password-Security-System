<?php
// MFA helpers: TOTP (RFC 6238), simulated OTP, recovery codes, lockout, session handling.
// Requires config.php to be loaded first (constants + $conn).

const B32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

/* ---------------------------- Base32 ---------------------------- */

function base32Encode(string $bin): string {
    $bits = '';
    foreach (str_split($bin) as $c) {
        $bits .= str_pad(decbin(ord($c)), 8, '0', STR_PAD_LEFT);
    }
    $out = '';
    foreach (str_split($bits, 5) as $chunk) {
        $out .= B32_ALPHABET[bindec(str_pad($chunk, 5, '0', STR_PAD_RIGHT))];
    }
    return $out;
}

function base32Decode(string $b32): string {
    $b32 = strtoupper(preg_replace('/[^A-Za-z2-7]/', '', $b32));
    $bits = '';
    foreach (str_split($b32) as $c) {
        $bits .= str_pad(decbin(strpos(B32_ALPHABET, $c)), 5, '0', STR_PAD_LEFT);
    }
    $out = '';
    foreach (str_split($bits, 8) as $byte) {
        if (strlen($byte) === 8) $out .= chr(bindec($byte));
    }
    return $out;
}

/* ------------------------------ TOTP ------------------------------ */

function generateTotpSecret(): string {
    return base32Encode(random_bytes(20)); // 160 bits, 32 base32 chars
}

function totpCode(string $secret, int $step): string {
    $key  = base32Decode($secret);
    $hash = hash_hmac('sha1', pack('N2', 0, $step), $key, true);
    $off  = ord($hash[19]) & 0x0F;
    $bin  = ((ord($hash[$off])     & 0x7F) << 24)
          | ((ord($hash[$off + 1]) & 0xFF) << 16)
          | ((ord($hash[$off + 2]) & 0xFF) << 8)
          |  (ord($hash[$off + 3]) & 0xFF);
    return str_pad((string)($bin % 1000000), 6, '0', STR_PAD_LEFT);
}

/**
 * Returns the matched time-step, or null. Allows +/-1 step (30s) of clock drift.
 * Steps <= $lastStep are rejected so a code can't be replayed.
 */
function verifyTotp(string $secret, string $code, int $lastStep = 0, int $window = 1): ?int {
    $current = intdiv(time(), 30);
    for ($i = -$window; $i <= $window; $i++) {
        $step = $current + $i;
        if ($step <= $lastStep) continue;
        if (hash_equals(totpCode($secret, $step), $code)) return $step;
    }
    return null;
}

/** Atomically record the used step; false if someone already used it (race/replay). */
function claimTotpStep(mysqli $conn, int $userId, int $step): bool {
    $stmt = $conn->prepare("UPDATE allusers SET totp_last_step = ? WHERE id = ? AND totp_last_step < ?");
    $stmt->bind_param("iii", $step, $userId, $step);
    $stmt->execute();
    return $stmt->affected_rows === 1;
}

function otpauthUri(string $username, string $secret): string {
    $label = rawurlencode(MFA_ISSUER) . ':' . rawurlencode($username);
    return "otpauth://totp/$label?secret=$secret&issuer=" . rawurlencode(MFA_ISSUER)
         . "&algorithm=SHA1&digits=6&period=30";
}

/* ------------------- Secret encryption at rest ------------------- */

function mfaKey(): string { return hash('sha256', MFA_ENC_KEY, true); }

function mfaEncrypt(string $plain): string {
    $iv = random_bytes(12);
    $tag = '';
    $ct = openssl_encrypt($plain, 'aes-256-gcm', mfaKey(), OPENSSL_RAW_DATA, $iv, $tag);
    return base64_encode($iv . $tag . $ct);
}

function mfaDecrypt(string $blob): ?string {
    $raw = base64_decode($blob, true);
    if ($raw === false || strlen($raw) < 29) return null;
    $plain = openssl_decrypt(substr($raw, 28), 'aes-256-gcm', mfaKey(), OPENSSL_RAW_DATA,
                             substr($raw, 0, 12), substr($raw, 12, 16));
    return $plain === false ? null : $plain;
}

function codeHash(string $code): string {
    return hash_hmac('sha256', $code, MFA_ENC_KEY);
}

/* -------------- Simulated one-time code (fake SMS/email) -------------- */

/** Returns seconds to wait if rate-limited, otherwise 0 after issuing a code. */
function issueSimulatedOtp(mysqli $conn, array $user, ?string &$codeOut): int {
    $stmt = $conn->prepare("SELECT TIMESTAMPDIFF(SECOND, created_at, NOW()) AS age FROM otp_codes WHERE user_id = ?");
    $stmt->bind_param("i", $user['id']);
    $stmt->execute();
    $row = $stmt->get_result()->fetch_assoc();
    if ($row && (int)$row['age'] < SIM_OTP_COOLDOWN) {
        return SIM_OTP_COOLDOWN - (int)$row['age'];
    }

    $codeOut = str_pad((string)random_int(0, 999999), 6, '0', STR_PAD_LEFT);
    $hash = codeHash($codeOut);
    $ttl = SIM_OTP_TTL;
    $stmt = $conn->prepare("REPLACE INTO otp_codes (user_id, code_hash, expires_at, created_at)
                            VALUES (?, ?, DATE_ADD(NOW(), INTERVAL ? SECOND), NOW())");
    $stmt->bind_param("isi", $user['id'], $hash, $ttl);
    $stmt->execute();

    // "Deliver" the code: write to a simulated outbox instead of a real SMS gateway
    $line = sprintf("[%s] SMS to %s: Your verification code is %s (valid %d min)\n",
                    date('Y-m-d H:i:s'), $user['username'], $codeOut, intdiv(SIM_OTP_TTL, 60));
    @file_put_contents(__DIR__ . '/simulated_sms.log', $line, FILE_APPEND | LOCK_EX);
    return 0;
}

/** Single use: the row is deleted atomically on success. */
function verifySimulatedOtp(mysqli $conn, int $userId, string $code): bool {
    $hash = codeHash($code);
    $stmt = $conn->prepare("DELETE FROM otp_codes WHERE user_id = ? AND code_hash = ? AND expires_at > NOW()");
    $stmt->bind_param("is", $userId, $hash);
    $stmt->execute();
    return $stmt->affected_rows === 1;
}

/* ------------------------ Recovery codes ------------------------ */

function generateRecoveryCodes(mysqli $conn, int $userId, int $count = 8): array {
    $stmt = $conn->prepare("DELETE FROM recovery_codes WHERE user_id = ?");
    $stmt->bind_param("i", $userId);
    $stmt->execute();

    $ins = $conn->prepare("INSERT INTO recovery_codes (user_id, code_hash) VALUES (?, ?)");
    $codes = [];
    for ($i = 0; $i < $count; $i++) {
        $raw = strtoupper(bin2hex(random_bytes(5)));       // 40 bits, 10 chars
        $hash = codeHash($raw);
        $ins->bind_param("is", $userId, $hash);
        $ins->execute();
        $codes[] = substr($raw, 0, 5) . '-' . substr($raw, 5);
    }
    return $codes;
}

function consumeRecoveryCode(mysqli $conn, int $userId, string $normalized): bool {
    $hash = codeHash(strtoupper($normalized));
    $stmt = $conn->prepare("UPDATE recovery_codes SET used_at = NOW()
                            WHERE user_id = ? AND code_hash = ? AND used_at IS NULL");
    $stmt->bind_param("is", $userId, $hash);
    $stmt->execute();
    return $stmt->affected_rows === 1;
}

function countRecoveryCodes(mysqli $conn, int $userId): int {
    $stmt = $conn->prepare("SELECT COUNT(*) AS n FROM recovery_codes WHERE user_id = ? AND used_at IS NULL");
    $stmt->bind_param("i", $userId);
    $stmt->execute();
    return (int)$stmt->get_result()->fetch_assoc()['n'];
}

/* ------------------- Users, lockout, sessions ------------------- */

const USER_SELECT = "SELECT *,
        (locked_until IS NOT NULL AND locked_until > NOW()) AS is_locked,
        GREATEST(1, CEIL(TIMESTAMPDIFF(SECOND, NOW(), locked_until) / 60)) AS lock_minutes
    FROM allusers";

function getUserByUsername(mysqli $conn, string $username): ?array {
    $stmt = $conn->prepare(USER_SELECT . " WHERE username = ?");
    $stmt->bind_param("s", $username);
    $stmt->execute();
    return $stmt->get_result()->fetch_assoc() ?: null;
}

function getUserById(mysqli $conn, int $id): ?array {
    $stmt = $conn->prepare(USER_SELECT . " WHERE id = ?");
    $stmt->bind_param("i", $id);
    $stmt->execute();
    return $stmt->get_result()->fetch_assoc() ?: null;
}

function lockMessage(array $user): string {
    return "Too many failed attempts. Try again in " . (int)$user['lock_minutes'] . " minute(s).";
}

function registerFailure(mysqli $conn, int $userId): void {
    $stmt = $conn->prepare("UPDATE allusers SET failed_attempts = failed_attempts + 1 WHERE id = ?");
    $stmt->bind_param("i", $userId);
    $stmt->execute();

    $minutes = LOCKOUT_MINUTES;
    $max = MAX_FAILED_ATTEMPTS;
    $stmt = $conn->prepare("UPDATE allusers SET locked_until = DATE_ADD(NOW(), INTERVAL ? MINUTE), failed_attempts = 0
                            WHERE id = ? AND failed_attempts >= ?");
    $stmt->bind_param("iii", $minutes, $userId, $max);
    $stmt->execute();
}

function clearMfaPending(): void {
    unset($_SESSION['mfa_user_id'], $_SESSION['mfa_username'], $_SESSION['mfa_started'],
          $_SESSION['mfa_setup_secret'], $_SESSION['sim_inbox']);
}

/** Gate for the 2nd-factor pages: password must have been verified recently. */
function requirePendingMfa(): int {
    if (empty($_SESSION['mfa_user_id']) || time() - ($_SESSION['mfa_started'] ?? 0) > MFA_PENDING_TTL) {
        clearMfaPending();
        $_SESSION['login_error'] = "Your verification session expired. Please log in again.";
        $_SESSION['active_form'] = 'login';
        header("Location: index.php");
        exit();
    }
    return (int)$_SESSION['mfa_user_id'];
}

/** Both factors passed: promote the session to fully authenticated. */
function completeLogin(mysqli $conn, array $user): void {
    session_regenerate_id(true);          // defeats session fixation
    clearMfaPending();
    $_SESSION['user_id'] = (int)$user['id'];
    $_SESSION['username'] = $user['username'];
    $_SESSION['last_activity'] = time();

    $stmt = $conn->prepare("UPDATE allusers SET failed_attempts = 0, locked_until = NULL WHERE id = ?");
    $stmt->bind_param("i", $user['id']);
    $stmt->execute();
}

?>
