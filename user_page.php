<?php

session_start();
require_once 'config.php';
require_once 'mfa_lib.php';

// Must have passed BOTH factors (user_id is only set by completeLogin())
if (empty($_SESSION['user_id'])) {
    header("Location: index.php");
    exit();
}

// Idle timeout
if (time() - ($_SESSION['last_activity'] ?? 0) > SESSION_IDLE_TTL) {
    header("Location: logout.php");
    exit();
}
$_SESSION['last_activity'] = time();

$remaining = countRecoveryCodes($conn, (int)$_SESSION['user_id']);

?>

<!DOCTYPE html>
<html lang="en">

<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>User Page</title>
    <link rel="stylesheet" href="style.css?v=2">
</head>

<body>
    <div class="box">
        <h1>Welcome, <?php echo htmlspecialchars($_SESSION['username']); ?>!</h1>
        <p>You have successfully logged in with two-factor authentication.</p>
        <p>Recovery codes remaining: <?= $remaining ?><?= $remaining <= 2 ? ' (running low!)' : '' ?></p>
        <button onclick="window.location.href='logout.php'">Logout</button>
    </div>

</body>

</html>
