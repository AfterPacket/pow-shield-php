<?php
/**
 * Demo "site" used by the integration tests: a tiny front controller.
 * The gate (auto_prepend_file) has already run before this file executes,
 * exactly as it would in front of a real application.
 */
$uri = $_SERVER['REQUEST_URI'] ?? '/';
$path = parse_url($uri, PHP_URL_PATH) ?: '/';

if ($path === '/login') {
    require __DIR__ . '/examples/login.php';          // the shipped non-WordPress example (copied by the harness)
    return;
}
if ($path === '/prestatus') {
    // a host application (WordPress) that has ALREADY sent an explicit status line before the library answers
    header('HTTP/1.1 404 Not Found', true, 404);
    PowUtil::status((int)($_GET['to'] ?? 200));
    echo 'PRESTATUS-OK';
    return;
}
if ($path === '/missing-page') {
    http_response_code(404);
    echo 'NOT FOUND PAGE';
    return;
}
header('Content-Type: text/html; charset=utf-8');
echo '<!doctype html><html><head><title>demo</title></head><body>APP-OK method='
    . htmlspecialchars($_SERVER['REQUEST_METHOD']) . ' path=' . htmlspecialchars($path) . '</body></html>';
