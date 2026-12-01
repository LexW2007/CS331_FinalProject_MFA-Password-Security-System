<?php

session_start();
require_once 'config.php';
require_once 'functions.php';
require_once 'mfa_lib.php';

if (isset($_POST['register'])) {
    $username = trim($_POST['username']);
    $rawPassword = $_POST['password'];
    $securityQuestion = $_POST['security_question'] ?? '';
    $securityAnswer = strtolower(trim($_POST['security_answer'] ?? ''));

    $passwordError = validatePassword($rawPassword);

    if ($passwordError) {
        $_SESSION['register_error'] = $passwordError;
        $_SESSION['active_form'] = 'register';
    } elseif ($securityQuestion === '' || $securityAnswer === '') {
        $_SESSION['register_error'] = "Please choose a security question and provide an answer.";
        $_SESSION['active_form'] = 'register';
    } else {
        $checkStmt = $conn->prepare("SELECT username FROM allusers WHERE username = ?");
        $checkStmt->bind_param("s", $username);
        $checkStmt->execute();
        $checkResult = $checkStmt->get_result();

        if ($checkResult->num_rows > 0) {
            $_SESSION['register_error'] = "Username already exists. Please choose a different username.";
            $_SESSION['active_form'] = 'register';
        } else {
            $hashedPassword = password_hash($rawPassword, PASSWORD_DEFAULT);
            $hashedAnswer = password_hash($securityAnswer, PASSWORD_DEFAULT);

            $insertStmt = $conn->prepare(
                "INSERT INTO allusers (username, password, security_question, security_answer) VALUES (?, ?, ?, ?)"
            );
            $insertStmt->bind_param("ssss", $username, $hashedPassword, $securityQuestion, $hashedAnswer);
            $insertStmt->execute();
        }
    }

    header("Location: index.php");
    exit();
}

/* ---------- LOGIN, step 1 of 2: password ---------- */
if (isset($_POST['login'])) {
    $username = trim($_POST['username']);
    $password = $_POST['password'];

    $user = getUserByUsername($conn, $username);

    if ($user && $user['is_locked']) {
        // Don't even test the password while locked: stops brute-forcing through the lockout
        $_SESSION['login_error'] = lockMessage($user);
        $_SESSION['active_form'] = 'login';
    } elseif ($user && password_verify($password, $user['password'])) {
        // Password OK, but NOT logged in yet. Park the user in a "pending" state.
        session_regenerate_id(true);
        $_SESSION['mfa_user_id'] = (int)$user['id'];
        $_SESSION['mfa_username'] = $user['username'];
        $_SESSION['mfa_started'] = time();

        // Users without MFA must enroll first; everyone else enters a code
        header("Location: " . ($user['mfa_enabled'] ? "mfa_verify.php" : "mfa_setup.php"));
        exit();
    } else {
        if ($user) {
            registerFailure($conn, (int)$user['id']);
        } else {
            password_hash($password, PASSWORD_DEFAULT); // burn similar CPU time so timing doesn't reveal valid usernames
        }
        // Same message for "no such user" and "wrong password" (no username enumeration)
        $_SESSION['login_error'] = "Invalid username or password.";
        $_SESSION['active_form'] = 'login';
    }

    header("Location: index.php");
    exit();
}

?>
