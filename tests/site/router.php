<?php
/**
 * Router for the integration test server (php -S).
 *
 * `php -S` answers requests for NON-EXISTENT static-looking paths (/.env, /backup.sql, ...) itself and never runs PHP.  A real web server
 * is told to route honeypot decoys to /__ab/honeypot.php (Apache `RewriteRule ... [PT]`, nginx `rewrite ... last`, see the shipped examples);
 * this router does exactly that.  It also loads the gate first, as auto_prepend_file would, because php -S does not prepend for a router.
 * Every other request returns false: php -S then handles it normally, WITH auto_prepend_file=gate.php.
 */
$path = rawurldecode((string)(parse_url($_SERVER['REQUEST_URI'] ?? '/', PHP_URL_PATH) ?: '/'));
if (preg_match('#^/+(\.env|\.env\.local|\.env\.production|\.env\.bak|\.git|\.aws|\.ssh|backup\.sql|dump\.sql|internal-backup)(/|$)#i', $path)) {
    require_once __DIR__ . '/__ab/gate.php';
    require __DIR__ . '/__ab/honeypot.php';
    return true;
}
return false;
