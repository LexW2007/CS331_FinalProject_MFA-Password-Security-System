<?php
// MFA enrollment: scan QR code -> confirm with a code -> receive recovery codes.

session_start();
require_once 'config.php';
require_once 'functions.php';
require_once 'mfa_lib.php';

/* ---- Stage 3: show recovery codes ONCE (user is already fully logged in at this point) ---- */
if (!empty($_SESSION['new_recovery_codes']) && !empty($_SESSION['user_id'])) {
    $stage = 'codes';
    $codes = $_SESSION['new_recovery_codes'];
    unset($_SESSION['new_recovery_codes']);
} else {
    $stage = 'setup';
    $userId = requirePendingMfa();
    $user = getUserById($conn, $userId);

    // SECURITY: if MFA is already on, a password-only session must NOT be able to replace the secret.
    if (!$user || $user['mfa_enabled']) {
        header("Location: mfa_verify.php");
        exit();
    }

    if (empty($_SESSION['mfa_setup_secret'])) {
        $_SESSION['mfa_setup_secret'] = generateTotpSecret();
    }
    $secret = $_SESSION['mfa_setup_secret'];

    if (isset($_POST['confirm_setup'])) {
        if ($user['is_locked']) {
            $_SESSION['mfa_error'] = lockMessage($user);
        } else {
            $code = preg_replace('/\s/', '', $_POST['code'] ?? '');
            $step = preg_match('/^\d{6}$/', $code) ? verifyTotp($secret, $code, 0) : null;

            if ($step !== null) {
                // Only now is the secret persisted (encrypted), proving the user's app works
                $enc = mfaEncrypt($secret);
                $stmt = $conn->prepare("UPDATE allusers SET totp_secret = ?, mfa_enabled = 1, totp_last_step = ?
                                        WHERE id = ? AND mfa_enabled = 0");
                $stmt->bind_param("sii", $enc, $step, $userId);
                $stmt->execute();

                if ($stmt->affected_rows === 1) {
                    $codes = generateRecoveryCodes($conn, $userId);
                    completeLogin($conn, $user);
                    $_SESSION['new_recovery_codes'] = $codes;
                    header("Location: mfa_setup.php");
                    exit();
                }
            } else {
                registerFailure($conn, $userId);
                $_SESSION['mfa_error'] = "That code didn't match. Check your phone's clock and try the newest code.";
            }
        }
        header("Location: mfa_setup.php");
        exit();
    }

    $uri = otpauthUri($user['username'], $secret);
    if ($user['is_locked']) $_SESSION['mfa_error'] = lockMessage($user);
}

$error = $_SESSION['mfa_error'] ?? '';
unset($_SESSION['mfa_error']);
?>
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Set Up Two-Factor Authentication</title>
    <link rel="stylesheet" href="style.css?v=2">
    <link rel="stylesheet" href="mfa.css">
</head>
<body>
<div class="container">
    <div class="form-box active">

    <?php if ($stage === 'setup'): ?>
        <h2>Secure Your Account</h2>
        <?php if ($error): ?><div class="error-message"><?= htmlspecialchars($error) ?></div><?php endif; ?>
        <p class="hint">1. Scan this QR code with Microsoft Authenticator.</p>
        <div class="qr-box" id="qrcode"></div>
        <p class="hint">Can't scan? Enter this key manually:</p>
        <div class="secret-key"><?= htmlspecialchars(trim(chunk_split($secret, 4, ' '))) ?></div>
        <p class="hint">2. Enter the 6-digit code it shows.</p>
        <form action="mfa_setup.php" method="post">
            <input type="text" name="code" placeholder="123456" inputmode="numeric"
                   autocomplete="one-time-code" maxlength="7" required autofocus>
            <button type="submit" name="confirm_setup">Enable</button>
        </form>
        <p><a href="logout.php">Cancel</a></p>

        <!-- QR is drawn in the browser, so your secret is never sent to a third-party QR service -->
        <script src="https://cdnjs.cloudflare.com/ajax/libs/qrcodejs/1.0.0/qrcode.min.js"></script>
        <script>
            if (window.QRCode) {
                new QRCode(document.getElementById('qrcode'), {
                    text: <?= json_encode($uri, JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT) ?>,
                    width: 200, height: 200, correctLevel: QRCode.CorrectLevel.M
                });
            } else {
                document.getElementById('qrcode').textContent = 'QR library unavailable - use the manual key below.';
            }
        </script>

    <?php else: ?>
        <h2>Save Your Recovery Codes</h2>
        <p class="hint">Each code works once if you lose your authenticator. They will not be shown again.</p>
        <ul class="codes">
            <?php foreach ($codes as $c): ?><li><?= htmlspecialchars($c) ?></li><?php endforeach; ?>
        </ul>
        <button class="wide" onclick="window.location.href='user_page.php'">I've saved them</button>
    <?php endif; ?>

    </div>
</div>
</body>
</html>
