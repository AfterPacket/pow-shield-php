<?php
declare(strict_types=1);

/**
 * /__ab/gate.php  -  authoritative pow-shield gate.
 *
 * @version 3.0.0-main
 *
 * Load it for every PHP request with auto_prepend_file, e.g.
 *
 *   php-fpm pool :  php_admin_value[auto_prepend_file] = /var/www/site/__ab/gate.php
 *   nginx        :  fastcgi_param PHP_VALUE "auto_prepend_file=/var/www/site/__ab/gate.php";
 *   mod_php      :  php_value auto_prepend_file /var/www/site/__ab/gate.php
 *   .user.ini    :  auto_prepend_file = /var/www/site/__ab/gate.php
 *
 * It verifies the HMAC pass cookie on every gated request, so web-server rules
 * only need to be a cheap pre-filter.  See docs/ARCHITECTURE.md.
 */
if (defined('AB_GATE_DONE')) {
    return;
}
define('AB_GATE_DONE', 1);

require_once __DIR__ . '/lib/bootstrap.php';

if (defined('AB_GATE_NO_RUN') || PHP_SAPI === 'cli' || PHP_SAPI === 'phpdbg') {
    return;   // unit tests / CLI tools & cron are not web requests
}

pow_gate_run();
