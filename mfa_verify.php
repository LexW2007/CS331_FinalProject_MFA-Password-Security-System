<?php
// LOGIN, step 2 of 2: one-time code (authenticator app, simulated SMS, or recovery code).

session_start();
require_once 'config.php';
require_once 'functions.php';
require_once 'mfa_lib.php';

$userId = requirePendingMfa();
$user = getUserById($conn, $userId);

if (!$user || !$user['mfa_enabled']) {
    header("Location: mfa_setup.php");
    exit();
}

/* ---- "Send me a code" (simulated SMS) ---- */
if (isset($_POST['send_sim'])) {
    if ($user['is_locked']) {
        $_SESSION['mfa_error'] = lockMessage($user);
    } else {
        $code = null;
        $wait = issueSimulatedOtp($conn, $user, $code);
        if ($wait > 0) {
            $_SESSION['mfa_error'] = "Please wait $wait second(s) before requesting another code.";
        } else {
            $_SESSION['mfa_notice'] = "A code was sent to your (simulated) phone. It expires in " . intdiv(SIM_OTP_TTL, 60) . " minutes.";
            if (MFA_DEMO_MODE) $_SESSION['sim_inbox'] = $code; // demo only: real systems never show the code
        }
    }
    header("Location: mfa_verify.php");
    exit();
}

/* ---- Verify submitted code ---- */
if (isset($_POST['verify'])) {
    if ($user['is_locked']) {
        $_SESSION['mfa_error'] = lockMessage($user);
        header("Location: mfa_verify.php");
        exit();
    }

    $input = preg_replace('/[\s-]/', '', trim($_POST['code'] ?? ''));
    $ok = false;

    if (preg_match('/^\d{6}$/', $input)) {
        // 6 digits: authenticator-app code first, then the simulated SMS code
        $secret = mfaDecrypt($user['totp_secret'] ?? '');
        if ($secret !== null) {
            $step = verifyTotp($secret, $input, (int)$user['totp_last_step']);
            if ($step !== null && claimTotpStep($conn, $userId, $step)) $ok = true;
        }
        if (!$ok && verifySimulatedOtp($conn, $userId, $input)) $ok = true;
    } elseif (preg_match('/^[A-Za-z0-9]{10}$/', $input)) {
        // 10 chars: single-use recovery code
        $ok = consumeRecoveryCode($conn, $userId, $input);
    }

    if ($ok) {
        completeLogin($conn, $user);
        header("Location: user_page.php");
        exit();
    }

    registerFailure($conn, $userId);
    $_SESSION['mfa_error'] = "Invalid or expired code.";
    header("Location: mfa_verify.php");
    exit();
}

$error  = $_SESSION['mfa_error'] ?? '';
$notice = $_SESSION['mfa_notice'] ?? '';
$inbox  = $_SESSION['sim_inbox'] ?? '';
unset($_SESSION['mfa_error'], $_SESSION['mfa_notice']);
if ($user['is_locked'] && !$error) $error = lockMessage($user);
?>
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Verify Your Identity</title>
    <link rel="stylesheet" href="style.css?v=2">
    <link rel="stylesheet" href="mfa.css">
</head>
<body>
<div class="container">
    <div class="form-box active">
        <h2>Second Seal</h2>
        <p class="hint">Welcome back, <?= htmlspecialchars($user['username']) ?>. Enter the 6-digit code from your authenticator app.</p>

        <?php if ($error): ?><div class="error-message"><?= htmlspecialchars($error) ?></div><?php endif; ?>
        <?php if ($notice): ?><p class="hint"><?= htmlspecialchars($notice) ?></p><?php endif; ?>
        <?php if (MFA_DEMO_MODE && $inbox): ?>
            <div class="sim-inbox">Simulated SMS inbox<br>Your verification code is <strong><?= htmlspecialchars($inbox) ?></strong></div>
        <?php endif; ?>

        <form action="mfa_verify.php" method="post">
            <input type="text" name="code" placeholder="123456 or recovery code" autocomplete="one-time-code"
                   maxlength="12" required autofocus <?= $user['is_locked'] ? 'disabled' : '' ?>>
            <button type="submit" name="verify" <?= $user['is_locked'] ? 'disabled' : '' ?>>Verify</button>
        </form>

        <hr class="divider">
        <p class="hint">No access to your app?</p>
        <form action="mfa_verify.php" method="post">
            <button type="submit" name="send_sim" class="wide">Text me a code</button>
        </form>
        <p class="hint">...or enter one of your saved recovery codes above.</p>
        <p><a href="logout.php">Cancel</a></p>
    </div>
</div>
</body>
</html>
