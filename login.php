<?php
include('db.php');
session_start();


// Encryption key
define("ENC_KEY", "mysecretkey123");

// Encrypt data (username/email)
function encryptData($data) {
    return base64_encode(openssl_encrypt($data, 'AES-128-ECB', ENC_KEY));
}

// Decrypt data (username/email)
function decryptData($data) {
    return openssl_decrypt(base64_decode($data), 'AES-128-ECB', ENC_KEY);
}

// Pretty XML save
function saveXMLFormatted($xml, $filePath) {
    $dom = new DOMDocument("1.0");
    $dom->preserveWhiteSpace = false;
    $dom->formatOutput = true;
    $dom->loadXML($xml->asXML());
    $dom->save($filePath);
}


$xmlFile = "users.xml";

if (!file_exists($xmlFile)) {
    file_put_contents($xmlFile, "<?xml version=\"1.0\"?><users></users>");
}

$xml = simplexml_load_file($xmlFile);

/* -----------------------------
   REGISTRATION PROCESS
------------------------------*/
if (isset($_POST['register'])) {

    $username = trim($_POST['reg_username']);
    $email = trim($_POST['reg_email']);
    $password = trim($_POST['reg_password']);

    $encUsername = encryptData($username);
    $encEmail = encryptData($email);

    // Auto-increment ID
    $lastId = 0;
    foreach ($xml->user as $u) {
        if (isset($u->id) && intval($u->id) > $lastId) {
            $lastId = intval($u->id);
        }
    }
    $newId = $lastId + 1;

    // Check duplicates (decrypt to compare)
    foreach ($xml->user as $u) {
        if (decryptData((string)$u->username) === $username) {
            $error = "Username already exists!";
            break;
        }
        if (decryptData((string)$u->email) === $email) {
            $error = "Email already exists!";
            break;
        }
    }

    // If no errors, register user
    if (!isset($error)) {

        $hashedPassword = password_hash($password, PASSWORD_DEFAULT);

        // Save to XML
        $newUser = $xml->addChild("user");
        $newUser->addChild("id", $newId);
        $newUser->addChild("username", $encUsername);
        $newUser->addChild("email", $encEmail);
        $newUser->addChild("password", $hashedPassword);
        saveXMLFormatted($xml, $xmlFile);

        // Save to MySQL
        $stmt = $conn->prepare("INSERT INTO users (username_encrypted, password_hashed, email_encrypted) VALUES (?, ?, ?)");
        $stmt->bind_param("sss", $encUsername, $hashedPassword, $encEmail);
        $stmt->execute();

        $success = "Registration successful! You may now login.";
    }

}

/* -----------------------------
   LOGIN PROCESS
------------------------------*/
if (isset($_POST['login'])) {

    $username = $_POST['log_username'];
    $password = $_POST['log_password'];

    $found = false;

    foreach ($xml->user as $user) {

        $decUsername = decryptData((string)$user->username);

        if ($decUsername === $username) {

            if (password_verify($password, (string)$user->password)) {

                // ADMIN REDIRECT
                if ($username === "admin") {
                    $_SESSION['user_id'] = intval($user->id);
                    $_SESSION['username'] = $username;
                    $stmt = $conn->prepare("INSERT INTO activity_log (user_id, action, timestamp) VALUES (?, 'logged in', NOW())");
                    $stmt->bind_param("i", $_SESSION['user_id']);
                    $stmt->execute();
                    $stmt->close();
                    header("Location: admin_dashboard.php");
                    exit;
                }

                // NORMAL USER LOGIN
                $_SESSION['user_id'] = intval($user->id);
                $_SESSION['username'] = $decUsername;
                $_SESSION['email'] = decryptData((string)$user->email);
                $stmt = $conn->prepare("INSERT INTO activity_log (user_id, action, timestamp) VALUES (?, 'logged in', NOW())");
                $stmt->bind_param("i", $_SESSION['user_id']);
                $stmt->execute();
                $stmt->close();

                header("Location: user_complaints.php");
                exit;
            }

            $error = "Incorrect password!";
            $found = true;
            break;
        }
    }

    if (!$found) {
        $error = "Username not found!";
    }
}

?>

<!DOCTYPE html>
<html>
<head>
    <title>Login & Register</title>
</head>
<body>

<h2>User Authentication (XML)</h2>

<!-- Show messages -->
<?php if (isset($error)) echo "<p style='color:red;'>$error</p>"; ?>
<?php if (isset($success)) echo "<p style='color:green;'>$success</p>"; ?>

<hr>

<h3>Register</h3>
<form method="POST">
    <input type="text" name="reg_username" placeholder="Username" required><br><br>
    <input type="email" name="reg_email" placeholder="Email" required><br><br>
    <input type="password" name="reg_password" placeholder="Password" required><br><br>
    <button type="submit" name="register">Register</button>
</form>

<hr>

<h3>Login</h3>
<form method="POST">
    <input type="text" name="log_username" placeholder="Username" required><br><br>
    <input type="password" name="log_password" placeholder="Password" required><br><br>
    <button type="submit" name="login">Login</button>
</form>

</body>
</html>