<?php
declare(strict_types=1);

require_once __DIR__ . '/../lib/NginxServer.php';

T::suite('nginx glue (real nginx + php-cgi, shipped example configs)');

function t_ngx(array $params, callable $fn, bool $peerIsCloudflare = true): void
{
    $s = new NginxServer($params, null, $peerIsCloudflare);
    try {
        $fn($s);
    } finally {
        $s->stop();
        t_cleanup_ngx($s->dir);
    }
}

function t_cleanup_ngx(string $d): void
{
    usleep(200000);
    foreach (glob($d . '/*') ?: [] as $f) {
        is_dir($f) ? t_cleanup_ngx($f) : @unlink($f);
    }
    foreach (glob($d . '/.*') ?: [] as $f) {
        if (is_file($f)) {
            @unlink($f);
        }
    }
    @rmdir($d);
}

function t_ngx_skip(): void
{
    if (NginxServer::binaries() === null) {
        T::skip('nginx and php-cgi not found (set AB_TEST_NGINX=/path/to/nginx)');
    }
}

T::test('shipped nginx examples pass `nginx -t` (after the same substitutions install.sh does)', function () {
    t_ngx_skip();
    t_ngx([], function (NginxServer $s) {
        [$nginx] = NginxServer::binaries();
        [$ok, $out] = NginxServer::syntaxCheck($s->dir . '/conf', $s->dir, $nginx);
        T::ok($ok, $out);
        T::contains('map $http_cookie $ab_has_pass', (string)file_get_contents(dirname(__DIR__, 2) . '/nginx/conf.d/ab_pow.conf.example'));
    });
});

T::test('nginx + php-cgi: pre-filter shape check AND the authoritative PHP gate, end to end', function () {
    t_ngx_skip();
    t_ngx([], function (NginxServer $s) {
        $c = new Client($s->port);
        // 1. no cookie: pre-filter rewrites to pow.php, the prepended gate renders the challenge for the ORIGINAL url
        $r = $c->get('/shop?id=7');
        T::eq(200, $r['status']);
        T::ok(strpos($r['body'], '/pow-verify.php') !== false, 'challenge page via nginx');
        T::contains('"/shop?id=7"', $r['body']);               // post-solve target is the page that was asked for
        // 2. solve + verify through nginx
        $v = $c->solve($r['body'], '/shop?id=7');
        T::contains('"ok":true', $v['body']);
        T::ok(strncmp($c->jar['abp'] ?? '', 'v3.', 3) === 0, 'v3 cookie set through nginx/FastCGI');
        $page = $c->get('/shop?id=7');
        T::ok(strpos($page['body'], 'APP-OK') !== false, 'application served after the pass (try_files -> index.php)');
        T::contains('path=/shop', $page['body']);
        // 3. a FORGED cookie passes nginx's shape pre-filter but is rejected by the PHP gate (F1)
        $f = new Client($s->port);
        $f->jar['abp'] = 'v3.' . PowUtil::b64e('{"v":3,"alg":"HS256","typ":"pass"}') . '.' . PowUtil::b64e(random_bytes(32));
        $r = $f->get('/shop');
        T::ok(strpos($r['body'], 'APP-OK') === false && strpos($r['body'], '/pow-verify.php') !== false, 'forged cookie of valid SHAPE is challenged by the gate');
        // 4. wrong shape never reaches PHP's cookie logic: pre-filter
        $g = new Client($s->port);
        $g->jar['abp'] = '1';
        T::ok(strpos($g->get('/shop')['body'], 'APP-OK') === false);
        // 5. POST: the pre-filter skips it, the gate refuses it
        $h = new Client($s->port);
        $p = $h->post('/anything', ['a' => 'b']);
        T::eq(403, $p['status']);
        T::contains('pow-required', $p['body']);
        // 6. curl-style GET (no text/html) -> 403 JSON from the gate (the pre-filter rewrote it to pow.php)
        $k = new Client($s->port);
        $k->accept = '*/*';
        T::eq(403, $k->get('/')['status']);
    });
});

T::test('nginx location rules: library hidden, gate.php not served as source, missing static is 404, /status excluded', function () {
    t_ngx_skip();
    t_ngx([], function (NginxServer $s) {
        $c = new Client($s->port);
        foreach (['/__ab/lib/Gate.php', '/__ab/lib/', '/__ab/ext/README.md', '/__ab/gate.php', '/__ab/pow_tier.php', '/__ab/lib/Keys.php'] as $u) {
            $r = $c->get($u);
            T::eq(404, $r['status'], "$u must be hidden");
            T::notContains('class PowGate', $r['body']);
            T::notContains('<?php', $r['body']);
        }
        T::eq(404, $c->get('/x/wp-login.php.jpg')['status'], 'non-existent static-looking file: 404, PHP never runs');
        T::eq(404, $c->get('/xmlrpc.php')['status'], 'non-existent .php: 404 (try_files $uri =404)');
        $r = $c->get('/__ab/solver.js');
        T::eq(200, $r['status']);
        T::contains('SHA-256', $r['body']);
        $r = $c->get('/status/health');            // excluded in BOTH layers (nginx location + AB_EXCLUDE_PATHS)
        T::ok(strpos($r['body'], 'APP-OK') !== false, '/status/ is open');
        T::ok(strpos($c->get('/statusx')['body'], 'APP-OK') === false, '/statusx is gated');
        T::ok(strpos($c->get('/?x=/status/')['body'], 'APP-OK') === false, 'query string never excludes');
    });
});

T::test('nginx edge rate limit (limit_req zones from the shipped example) answers 429 before PHP', function () {
    t_ngx_skip();
    t_ngx([], function (NginxServer $s) {
        $c = new Client($s->port);
        $codes = [];
        for ($i = 0; $i < 14; $i++) {                          // zone ab_pow_verify: 15 r/min, burst 5 => ~6 pass, rest 429
            $codes[] = $c->post('/__ab/pow-verify.php', ['token' => 'x', 'counter' => '1'])['status'];
        }
        T::ok(in_array(429, $codes, true), 'limit_req kicked in: ' . implode(',', $codes));
        T::ok(in_array(400, $codes, true), 'the first requests reached PHP (bad token => 400): ' . implode(',', $codes));
    });
});

T::test('nginx forwards TLS fingerprints to PHP ONLY when the TCP peer is Cloudflare, blanks inbound copies otherwise', function () {
    t_ngx_skip();
    $ja4a = 't13d1516h2_8daaf6152771_b186095e22b0';
    $ja4b = 't13d3112h2_e8f1e7e78f70_6c4e0c0f9e53';
    // peer IS a Cloudflare address (shipped geo/map): fingerprint reaches PHP as AB_TLS_JA4, cookie is bound
    t_ngx(['AB_TLS_BIND' => 'enforce'], function (NginxServer $s) use ($ja4a, $ja4b) {
        $a = new Client($s->port);
        $a->ja4 = $ja4a;
        $a->passGate('/');
        [$ok, $p] = PowToken::parse($a->jar['abp'], 'pass');
        T::eq('ja4', $p['fk'] ?? null, 'cookie is bound to the fingerprint nginx forwarded');
        $b = new Client($s->port);
        $b->jar['abp'] = $a->jar['abp'];
        $b->ja4 = $ja4b;
        T::ok(strpos($b->get('/x')['body'], 'APP-OK') === false, 'other TLS stack => re-challenged through nginx too');
        $c = new Client($s->port);
        $c->jar['abp'] = $a->jar['abp'];
        $c->ja4 = $ja4a;
        T::ok(strpos($c->get('/x')['body'], 'APP-OK') !== false, 'same fingerprint passes');
    }, true);
    // peer is NOT Cloudflare: nginx blanks the headers, PHP never sees a fingerprint (no binding, strict limits only)
    t_ngx(['AB_TLS_BIND' => 'enforce'], function (NginxServer $s) use ($ja4a, $ja4b) {
        $a = new Client($s->port);
        $a->ja4 = $ja4a;
        $a->passGate('/');
        [$ok, $p] = PowToken::parse($a->jar['abp'], 'pass');
        T::ok(!isset($p['fk']), 'forged/untrusted fingerprint header is never bound');
        $b = new Client($s->port);
        $b->jar['abp'] = $a->jar['abp'];
        $b->ja4 = $ja4b;
        T::ok(strpos($b->get('/x')['body'], 'APP-OK') !== false, 'nothing to compare => IP-prefix binding only, no hard failure');
    }, false);
});

T::test('nginx: honeypot decoys are routed to PHP (regex location before the generic rules) and enforced', function () {
    t_ngx_skip();
    t_ngx(['AB_HONEYPOT_MODE' => 'enforce', 'AB_HONEYPOT_BLOCK_IP' => '1'], function (NginxServer $s) {
        $c = new Client($s->port, '198.51.100.7');
        $r = $c->get('/.env');
        T::eq(404, $r['status']);
        T::eq('Not Found.', $r['body']);
        $after = $c->get('/');
        T::eq(403, $after['status'], 'the address is blocked after the hit');
        $log = $s->log();
        T::ok(count(array_filter($log, fn($e) => ($e['ev'] ?? '') === 'honeypot')) >= 1, 'hit recorded through nginx -> php-cgi');
        $other = new Client($s->port, '203.0.113.9');
        T::ok(strpos($other->get('/')['body'], '/pow-verify.php') !== false, 'other addresses still get the challenge');
        T::eq(404, (new Client($s->port, '203.0.113.10'))->get('/.git/config')['status']);
        T::eq(404, (new Client($s->port, '203.0.113.11'))->get('/internal-backup/old/dump')['status']);
    });
});
