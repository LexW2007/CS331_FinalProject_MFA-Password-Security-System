<?php

$host = "localhost";
$user = "root";
$password = "";
$database = "users_db";

$conn = new mysqli($host, $user, $password, $database);

if ($conn->connect_error) {
    die("Connection failed: " . $conn->connect_error);
}

// MFA settings
define('MFA_ISSUER', 'Coven Login');            // name shown in the authenticator app
define('MFA_ENC_KEY', 'JGHSFDKJFGHRHNRIOGOISNHELIHNLOIENT'); // encrypts TOTP secrets at rest
define('MFA_DEMO_MODE', true);                  // true = show simulated SMS code on screen (turn OFF in production)

define('MAX_FAILED_ATTEMPTS', 5);               // failures before lockout
define('LOCKOUT_MINUTES', 15);                  // lockout duration
define('MFA_PENDING_TTL', 300);                 // seconds allowed between password step and code step
define('SIM_OTP_TTL', 300);                     // simulated code lifetime (seconds)
define('SIM_OTP_COOLDOWN', 30);                 // min seconds between simulated code requests
define('SESSION_IDLE_TTL', 900);                // idle logout (seconds)

?>
