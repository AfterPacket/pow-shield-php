<?php
declare(strict_types=1);

/**
 * examples/login.php  -  per-request proof-of-work on a login form (plain PHP, no framework).
 *
 * @version 3.0.0-main
 *
 * Copy next to your own login handler.  It shows the complete pattern:
 *
 *   1. render the form with pow_action_form_attrs() + pow_action_form_fields()  -> action.js fetches a FRESH challenge when
 *      the user presses "Sign in", solves it in a Web Worker and fills pow_token / pow_counter
 *   2. on POST: pow_action_verify('login', ...) BEFORE looking at the password (single use, bound to action/IP prefix/cookie id)
 *   3. check the credentials with a constant-shape code path (same work for unknown users), then
 *        pow_action_record_failure('login', $username)   <- for existing AND unknown accounts alike
 *        pow_action_record_success('login', $username)
 *   4. show ONE generic message for every failure (PowAction::MESSAGE / "Invalid username or password"), never "no such user"
 *
 * Switch it on:   AB_ACTION_MODE_LOGIN=enforce   (default is `monitor`: log what would have been rejected, reject nothing)
 * The demo account below is for illustration only: alice / "correct horse battery staple".
 */
require_once __DIR__ . '/../__ab/lib/bootstrap.php';

header('Content-Type: text/html; charset=utf-8');
header('Cache-Control: no-store');

const DEMO_USER = 'alice';
// bcrypt hash of the demo password and a decoy hash that matches nothing (so unknown users cost the same CPU as known ones)
const DEMO_HASH = '$2y$10$Y2UJHBWrVrYwhtJ/KVr2fOSmVtOpANs2SLjjRICKpYiDgeiN.xgm.';
const DECOY_HASH = '$2y$10$zUFePn0p9FSPI7b45B7gmethFT6osNB0T59QWTt6dH/jhh0P3tRoa';

$h = static fn(string $s): string => htmlspecialchars($s, ENT_QUOTES, 'UTF-8');
$message = '';

if (($_SERVER['REQUEST_METHOD'] ?? 'GET') === 'POST') {
    $username = isset($_POST['username']) && is_string($_POST['username']) ? $_POST['username'] : '';
    $password = isset($_POST['password']) && is_string($_POST['password']) ? $_POST['password'] : '';

    // (2) the work comes first: a request without valid, fresh work is not even looked at
    $pow = pow_action_verify(
        'login',
        isset($_POST['pow_token']) && is_string($_POST['pow_token']) ? $_POST['pow_token'] : '',
        isset($_POST['pow_counter']) && is_string($_POST['pow_counter']) ? $_POST['pow_counter'] : '',
        $username
    );
    if (!$pow['ok']) {
        http_response_code(403);
        $message = $pow['message'];                               // same text whatever the reason
        if (getenv('AB_EXAMPLE_DEBUG') === '1') {
            $message .= ' [reason=' . $pow['reason'] . ' retry_bits=' . $pow['retry_bits'] . ']';   // demo/tests only
        }
    } else {
        // (3) constant-shape credential check: the same work for known and unknown users
        $valid = password_verify($password, $username === DEMO_USER ? DEMO_HASH : DECOY_HASH) && $username === DEMO_USER;
        if ($valid) {
            pow_action_record_success('login', $username);
            echo '<!doctype html><title>Signed in</title><p>LOGIN-OK user=' . $h($username) . '</p>';
            exit;
        }
        pow_action_record_failure('login', $username);            // counted for unknown accounts too: no enumeration oracle
        http_response_code(401);
        $message = 'Invalid username or password.';              // (4) one generic message
    }
}
?>
<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><title>Sign in</title><meta name="viewport" content="width=device-width, initial-scale=1"></head>
<body>
<h1>Sign in</h1>
<?php if ($message !== ''): ?><p role="alert">LOGIN-FAILED: <?= $h($message) ?></p><?php endif; ?>
<form method="post"<?= pow_action_form_attrs('login', 'username') ?>>
  <p><label>Username <input name="username" autocomplete="username" required></label></p>
  <p><label>Password <input name="password" type="password" autocomplete="current-password" required></label></p>
  <?= pow_action_form_fields('login') ?>
  <p><button type="submit">Sign in</button></p>
</form>
</body>
</html>
