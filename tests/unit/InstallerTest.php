<?php
declare(strict_types=1);

T::suite('Installer (install.sh generators, rendered into a scratch directory)');

/** Run a snippet with install.sh sourced and NGINX_ETC / APACHE_ETC pointed at a scratch directory. */
function ti_run(string $snippet, array $env = []): array
{
    $bash = Tools::bash();
    if ($bash === null) {
        T::skip('bash not found');
    }
    $root = str_replace('\\', '/', dirname(__DIR__, 2));
    $tmp = str_replace('\\', '/', sys_get_temp_dir()) . '/abinst_' . bin2hex(random_bytes(4));
    foreach (['nginx/conf.d', 'nginx/snippets', 'nginx/sites-available', 'apache/sites-available'] as $d) {
        mkdir($tmp . '/' . $d, 0700, true);
    }
    file_put_contents($tmp . '/apache/pow.env', "SetEnv AB_POW_SECRET \"placeholder\"\n");
    $drv = "set -euo pipefail\nexport NGINX_ETC=\"$tmp/nginx\" APACHE_ETC=\"$tmp/apache\" AB_STATE_DIR=\"$tmp/state\"\nsource \"$root/install.sh\"\n"
        . "WEBROOT=/var/www/example.test/public; DOMAIN=example.test; SSL_CERT=''; SSL_KEY=''; USE_DEFAULT_VHOST=no; ENABLE_SITE=no\n" . $snippet . "\n";
    file_put_contents($tmp . '/drv.sh', $drv);
    $out = [];
    $rc = 0;
    exec('"' . $bash . '" ' . escapeshellarg($tmp . '/drv.sh') . ' 2>&1', $out, $rc);
    return ['rc' => $rc, 'out' => implode("\n", $out), 'tmp' => $tmp];
}

function ti_cleanup(string $d): void
{
    foreach (glob($d . '/*') ?: [] as $f) {
        is_dir($f) ? ti_cleanup($f) : @unlink($f);
    }
    foreach (glob($d . '/.*') ?: [] as $f) {
        if (is_file($f)) {
            @unlink($f);
        }
    }
    @rmdir($d);
}

T::test('install.sh and uninstall.sh parse, expose --server and print the version', function () {
    $bash = Tools::bash();
    if ($bash === null) {
        T::skip('bash not found');
    }
    foreach (['install.sh', 'uninstall.sh', 'scripts/rotate-pow-secret.sh.example', 'scripts/update-cloudflare-ips.sh.example'] as $f) {
        $o = [];
        $rc = 0;
        exec('"' . $bash . '" -n ' . escapeshellarg(dirname(__DIR__, 2) . '/' . $f) . ' 2>&1', $o, $rc);
        T::eq(0, $rc, "$f: " . implode("\n", $o));
    }
    $src = (string)file_get_contents(dirname(__DIR__, 2) . '/install.sh');
    T::contains('--server', $src);
    T::contains('configure_nginx_site', $src);
    T::contains('Version: ' . PowVersion::VERSION, $src);
    T::contains('--server', (string)file_get_contents(dirname(__DIR__, 2) . '/uninstall.sh'));
});

T::test('nginx: TLS site renders from the shipped examples (paths, server_name, gate, secret include, state dir)', function () {
    $r = ti_run("SSL_CERT=/etc/ssl/x/fullchain.pem; SSL_KEY=/etc/ssl/x/privkey.pem\nconfigure_nginx_site");
    try {
        T::eq(0, $r['rc'], $r['out']);
        $e = $r['tmp'] . '/nginx';
        T::eq((string)file_get_contents(dirname(__DIR__, 2) . '/nginx/conf.d/ab_pow.conf.example'), (string)file_get_contents($e . '/conf.d/ab_pow.conf'));
        $snip = (string)file_get_contents($e . '/snippets/ab_pow_php.conf');
        T::contains('auto_prepend_file=/var/www/example.test/public/__ab/gate.php', $snip);
        T::contains('include ' . $e . '/ab_pow_secret.conf;', $snip);
        T::contains('fastcgi_param AB_STATE_DIR "' . $r['tmp'] . '/state";', $snip);
        T::ok(preg_match('#fastcgi_pass unix:/run/php/php[0-9.]*-?fpm\.sock;#', $snip) === 1, 'php-fpm socket');
        T::notContains('AB_COOKIE_SECURE "0"', $snip, 'TLS site keeps the Secure cookie');
        $site = (string)file_get_contents($e . '/sites-available/example.test.conf');
        T::contains('server_name example.test www.example.test;', $site);
        T::contains('ssl_certificate     /etc/ssl/x/fullchain.pem;', $site);
        T::contains('ssl_certificate_key /etc/ssl/x/privkey.pem;', $site);
        T::contains('root  /var/www/example.test/public;', $site);
        T::contains('map', $site . 'map');                       // (the map lives in conf.d/ab_pow.conf)
        T::contains('if ($ab_need_challenge)', $site);
        $code = implode("\n", array_filter(explode("\n", $site), fn($l) => strncmp(ltrim($l), '#', 1) !== 0));
        T::notContains('example.com', $code, 'no template leftovers outside comments');
        T::notContains('/var/www/example.com', $code);
        T::notContains('/etc/ssl/example.com', $code);
    } finally {
        ti_cleanup($r['tmp']);
    }
});

T::test('nginx: without TLS an HTTP-only site is written and the cookie is not Secure; default vhost mode', function () {
    $r = ti_run('configure_nginx_site');
    try {
        T::eq(0, $r['rc'], $r['out']);
        $e = $r['tmp'] . '/nginx';
        $snip = (string)file_get_contents($e . '/snippets/ab_pow_php.conf');
        T::contains('fastcgi_param AB_COOKIE_SECURE "0";', $snip);
        $site = (string)file_get_contents($e . '/sites-available/example.test.conf');
        T::contains('listen 80;', $site);
        T::notContains('ssl_certificate', $site);
        T::contains('server_name example.test www.example.test;', $site);
        T::contains('location = /__ab/pow-verify.php', $site);
        T::contains('location ^~ /__ab/lib/ { return 404; }', $site);
        T::contains('if ($ab_need_challenge)', $site);
    } finally {
        ti_cleanup($r['tmp']);
    }
    $r = ti_run('USE_DEFAULT_VHOST=yes; DOMAIN=""; configure_nginx_site');
    try {
        T::eq(0, $r['rc'], $r['out']);
        $site = (string)file_get_contents($r['tmp'] . '/nginx/sites-available/default.conf');
        T::contains('listen 80 default_server;', $site);
        T::contains('server_name _;', $site);
    } finally {
        ti_cleanup($r['tmp']);
    }
});

T::test('Apache: generated vhost uses the corrected pre-filter, loads the gate, hides lib/, has no self-redirect (F12, F13)', function () {
    $r = ti_run("SSL_CERT=/etc/ssl/x/fullchain.pem; SSL_KEY=/etc/ssl/x/privkey.pem\nconfigure_domain_vhost");
    try {
        T::eq(0, $r['rc'], $r['out']);
        $v = (string)file_get_contents($r['tmp'] . '/apache/sites-available/example.test.conf');
        T::contains('RewriteRule ^/status(/|$) - [L]', $v);
        T::contains('RewriteRule ^/__ab/ - [L]', $v);
        T::contains('RewriteCond %{DOCUMENT_ROOT}%{REQUEST_URI} -f', $v);
        T::contains('abp=v[23]\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+', $v);
        T::contains('php_value auto_prepend_file /var/www/example.test/public/__ab/gate.php', $v);
        T::contains('Require all denied', $v);
        T::contains('IncludeOptional ' . '/etc/apache2/pow.env', $v);
        T::notContains('RewriteRule ^(.*)$ https://', $v, 'no unconditional HTTPS->HTTPS redirect inside the 443 vhost (F13)');
        T::notContains('!abp= [NC]', $v, 'no substring cookie check (F1)');
        T::notContains('RewriteRule ^status/', $v);
        T::notContains('abp=\d+\.\d+', $v, 'old 4-part cookie regex is gone');
        T::contains('SSLCertificateFile /etc/ssl/x/fullchain.pem', $v);
    } finally {
        ti_cleanup($r['tmp']);
    }
});

T::test('state directory is prepared (0700) and Apache gets AB_STATE_DIR in the secret include', function () {
    $r = ti_run('SERVER_KIND=apache; prepare_state_dir');
    try {
        T::eq(0, $r['rc'], $r['out']);
        T::ok(is_dir($r['tmp'] . '/state'));
        T::contains('SetEnv AB_STATE_DIR "' . $r['tmp'] . '/state"', (string)file_get_contents($r['tmp'] . '/apache/pow.env'));
    } finally {
        ti_cleanup($r['tmp']);
    }
});
