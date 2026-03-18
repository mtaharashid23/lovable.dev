<?php
/**
 * api.php — Lovable Clone Auth Backend
 * Handles: login, signup, forgot password
 * 
 * Setup: Place in same folder as index.html
 * Database: MySQL/MariaDB (configure DB_ constants below)
 */

header('Content-Type: application/json');
header('Access-Control-Allow-Origin: *');
header('Access-Control-Allow-Methods: POST');
header('Access-Control-Allow-Headers: Content-Type');

// ── DATABASE CONFIG ──────────────────────────────────────
define('DB_HOST', 'localhost');
define('DB_NAME', 'lovable_db');
define('DB_USER', 'root');
define('DB_PASS', '');
define('DB_CHARSET', 'utf8mb4');

// ── HELPER: JSON response ────────────────────────────────
function respond($success, $message, $data = []) {
    echo json_encode(array_merge([
        'success' => $success,
        'message' => $message
    ], $data));
    exit;
}

// ── HELPER: Input sanitize ───────────────────────────────
function clean($val) {
    return htmlspecialchars(strip_tags(trim($val)), ENT_QUOTES, 'UTF-8');
}

// ── HELPER: DB connect ───────────────────────────────────
function getDB() {
    static $pdo = null;
    if ($pdo === null) {
        try {
            $dsn = "mysql:host=" . DB_HOST . ";dbname=" . DB_NAME . ";charset=" . DB_CHARSET;
            $pdo = new PDO($dsn, DB_USER, DB_PASS, [
                PDO::ATTR_ERRMODE            => PDO::ERRMODE_EXCEPTION,
                PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
                PDO::ATTR_EMULATE_PREPARES   => false,
            ]);
        } catch (PDOException $e) {
            respond(false, 'Database connection failed. Please try again later.');
        }
    }
    return $pdo;
}

// ── CREATE TABLES (auto on first run) ───────────────────
function createTables() {
    $db = getDB();
    $db->exec("
        CREATE TABLE IF NOT EXISTS users (
            id          INT AUTO_INCREMENT PRIMARY KEY,
            name        VARCHAR(100) NOT NULL,
            email       VARCHAR(191) NOT NULL UNIQUE,
            phone       VARCHAR(30)  NOT NULL DEFAULT '',
            password    VARCHAR(255) NOT NULL,
            created_at  DATETIME DEFAULT CURRENT_TIMESTAMP,
            updated_at  DATETIME DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
    ");
    $db->exec("
        CREATE TABLE IF NOT EXISTS password_resets (
            id         INT AUTO_INCREMENT PRIMARY KEY,
            email      VARCHAR(191) NOT NULL,
            token      VARCHAR(64)  NOT NULL,
            expires_at DATETIME NOT NULL,
            used       TINYINT(1) DEFAULT 0,
            created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
            INDEX idx_email (email),
            INDEX idx_token (token)
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
    ");
}

// ── ONLY ACCEPT POST ─────────────────────────────────────
if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
    respond(false, 'Method not allowed.');
}

$action = clean($_POST['action'] ?? '');

// Create tables on first call
try {
    createTables();
} catch (Exception $e) {
    // DB not configured — demo mode
    demoMode($action);
}

// ════════════════════════════════════════════════════════
// ACTION: LOGIN
// ════════════════════════════════════════════════════════
if ($action === 'login') {
    $email    = clean($_POST['email']    ?? '');
    $password = $_POST['password'] ?? '';

    // Validate inputs
    if (empty($email)) {
        respond(false, 'Email is required.');
    }
    if (!filter_var($email, FILTER_VALIDATE_EMAIL)) {
        respond(false, 'Enter a valid email address.');
    }
    if (empty($password)) {
        respond(false, 'Password is required.');
    }

    $db = getDB();
    $stmt = $db->prepare("SELECT id, name, email, password FROM users WHERE email = ? LIMIT 1");
    $stmt->execute([$email]);
    $user = $stmt->fetch();

    if (!$user || !password_verify($password, $user['password'])) {
        respond(false, 'Invalid email or password.');
    }

    // Success — in production you'd set session/JWT here
    session_start();
    $_SESSION['user_id']   = $user['id'];
    $_SESSION['user_name'] = $user['name'];
    $_SESSION['user_email']= $user['email'];

    respond(true, 'Login successful!', [
        'name'  => $user['name'],
        'email' => $user['email']
    ]);
}

// ════════════════════════════════════════════════════════
// ACTION: SIGNUP
// ════════════════════════════════════════════════════════
if ($action === 'signup') {
    $name     = clean($_POST['name']     ?? '');
    $email    = clean($_POST['email']    ?? '');
    $phone    = clean($_POST['phone']    ?? '');
    $password = $_POST['password'] ?? '';

    // Validate
    $errors = [];
    if (empty($name))  $errors[] = 'Full name is required.';
    if (empty($email)) $errors[] = 'Email is required.';
    elseif (!filter_var($email, FILTER_VALIDATE_EMAIL)) $errors[] = 'Enter a valid email address.';
    if (empty($phone)) $errors[] = 'Phone number is required.';
    if (empty($password)) $errors[] = 'Password is required.';
    elseif (strlen($password) < 8) $errors[] = 'Password must be at least 8 characters.';

    if (!empty($errors)) {
        respond(false, implode(' ', $errors));
    }

    $db = getDB();

    // Check duplicate email
    $check = $db->prepare("SELECT id FROM users WHERE email = ? LIMIT 1");
    $check->execute([$email]);
    if ($check->fetch()) {
        respond(false, 'An account with this email already exists. Try logging in.');
    }

    // Hash password and insert
    $hash = password_hash($password, PASSWORD_BCRYPT, ['cost' => 12]);
    $stmt = $db->prepare("
        INSERT INTO users (name, email, phone, password) VALUES (?, ?, ?, ?)
    ");
    $stmt->execute([$name, $email, $phone, $hash]);
    $userId = $db->lastInsertId();

    // Auto-login after signup
    session_start();
    $_SESSION['user_id']    = $userId;
    $_SESSION['user_name']  = $name;
    $_SESSION['user_email'] = $email;

    respond(true, 'Account created successfully!', [
        'name'  => $name,
        'email' => $email
    ]);
}

// ════════════════════════════════════════════════════════
// ACTION: FORGOT PASSWORD
// ════════════════════════════════════════════════════════
if ($action === 'forgot') {
    $email = clean($_POST['email'] ?? '');

    if (empty($email)) {
        respond(false, 'Email is required.');
    }
    if (!filter_var($email, FILTER_VALIDATE_EMAIL)) {
        respond(false, 'Enter a valid email address.');
    }

    $db = getDB();
    $stmt = $db->prepare("SELECT id, name FROM users WHERE email = ? LIMIT 1");
    $stmt->execute([$email]);
    $user = $stmt->fetch();

    // Always respond success (don't reveal if email exists)
    if ($user) {
        $token   = bin2hex(random_bytes(32));
        $expires = date('Y-m-d H:i:s', strtotime('+1 hour'));

        $db->prepare("
            INSERT INTO password_resets (email, token, expires_at)
            VALUES (?, ?, ?)
        ")->execute([$email, $token, $expires]);

        // ── Send Email (configure your mail settings below) ──
        $resetLink = "https://yourdomain.com/reset-password.php?token=" . $token;
        $subject   = "Reset your Lovable password";
        $body      = "Hi {$user['name']},\n\nClick the link below to reset your password:\n{$resetLink}\n\nThis link expires in 1 hour.\n\nIf you didn't request this, ignore this email.";
        $headers   = "From: noreply@yourdomain.com\r\nX-Mailer: PHP/" . phpversion();

        // Uncomment to actually send emails:
        // mail($email, $subject, $body, $headers);
    }

    respond(true, "If {$email} is registered, a reset link has been sent. Check your inbox.");
}

// ════════════════════════════════════════════════════════
// DEMO MODE (if DB not configured)
// ════════════════════════════════════════════════════════
function demoMode($action) {
    if ($action === 'login') {
        $email = clean($_POST['email'] ?? '');
        $pass  = $_POST['password'] ?? '';
        if (empty($email) || empty($pass)) {
            respond(false, 'Email and password are required.');
        }
        // Demo: accept any valid email + password
        respond(true, 'Demo login successful!', [
            'name'  => 'Demo User',
            'email' => $email
        ]);
    }
    if ($action === 'signup') {
        $name  = clean($_POST['name']  ?? '');
        $email = clean($_POST['email'] ?? '');
        if (empty($name) || empty($email)) {
            respond(false, 'Name and email are required.');
        }
        respond(true, 'Demo account created!', [
            'name'  => $name,
            'email' => $email
        ]);
    }
    if ($action === 'forgot') {
        $email = clean($_POST['email'] ?? '');
        respond(true, "If {$email} is registered, a reset link has been sent.");
    }
    respond(false, 'Unknown action.');
}

respond(false, 'Unknown action.');
