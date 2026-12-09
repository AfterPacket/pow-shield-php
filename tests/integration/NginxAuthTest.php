<?php
declare(strict_types=1);

require_once __DIR__ . '/../lib/NginxAuthServer.php';

T::suite('nginx auth_request layouts (real nginx + php-cgi): pow-check.php');

/*
 * nginx asks /__ab/pow-check.php about every request; the answer is a status code only.  Two layouts are exercised:
 *   shipped   nginx/sites-available/example.com-auth-request.conf.example: public tier 1 (auth_request + proxy_pass) + loopback tier 2 (files, php-fpm)
 *   replica   a sanitised CloudPanel / Varnish-style production vhost with the edits we recommend for it (tests/site/nginx-two-tier.conf.tpl)
 */

function na_skip(): void
{
    if (NginxServer::binaries() === null) {
        T::skip('nginx and php-cgi not found (set AB_TEST_NGINX=/path/to/nginx)');
    }
}

function na_run(string $layout, array $params, callable $fn): void
{
    $s = new NginxAuthServer($layout, $params);
    try {
        $fn($s);
    } finally {
        $s->stop();
        t_cleanup_ngx($s->dir);
    }
}

function na_is_challenge(array $r): bool
{
    return $r['status'] === 200 && strpos($r['body'], '/pow-verify.php') !== false && strpos($r['body'], 'APP-OK') === false;
}

T::test('both auth_request layouts pass `nginx -t`', function () {
    na_skip();
    foreach (['shipped', 'replica'] as $layout) {
        na_run($layout, [], function (NginxAuthServer $s) use ($layout) {
            [$ok, $out] = $s->syntaxCheck();
            T::ok($ok, "$layout: $out");
        });
    }
    $ex = (string)file_get_contents(dirname(__DIR__, 2) . '/nginx/sites-available/example.com-auth-request.conf.example');
    T::contains('auth_request /__ab/pow-check.php;', $ex);
    T::contains('error_page 401 = @pow_challenge;', $ex);
});

T::test('auth_request: challenge for everything incl. STATIC html/pdf, solve through nginx, then pages, static files and the app are served (both layouts)', function () {
    na_skip();
    foreach (['shipped', 'replica'] as $layout) {
        na_run($layout, [], function (NginxAuthServer $s) use ($layout) {
            $c = new Client($s->port);
            // 1. no cookie: every non-asset URL gets the challenge - the static HTML page and the PDF as well (the PHP-only gate could not see them)
            foreach (['/', '/resume.html', '/download.pdf', '/shop?id=7'] as $u) {
                $r = $c->get($u);
                T::ok(na_is_challenge($r), "[$layout] $u is challenged (status {$r['status']})");
                T::notContains('STATIC-', $r['body']);
            }
            $r = $c->get('/resume.html');
            T::ok(isset($r['headers']['content-security-policy']), "[$layout] nonce CSP");
            T::ok(strpos(implode(' ', $r['headers']['cache-control'] ?? []), 'no-transform') !== false, "[$layout] Cache-Control: no-transform keeps Cloudflare Rocket Loader / auto-minify away");
            T::contains('data-cfasync="false"', $r['body']);
            // 2. solve: the pass cookie is v3, issued by the NEW pow-verify.php
            $v = $c->solve($r['body'], '/resume.html');
            T::contains('"ok":true', $v['body']);
            T::ok(strncmp($c->jar['abp'] ?? '', 'v3.', 3) === 0, "[$layout] v3 cookie");
            // 3. with the pass: static html, pdf, the front controller and the app all work
            T::contains('STATIC-RESUME-OK', $c->get('/resume.html')['body']);
            T::contains('STATIC-PDF-OK', $c->get('/download.pdf')['body']);
            $app = $c->get('/shop?id=7');
            T::contains('APP-OK', $app['body']);
            T::contains('path=/shop', $app['body']);
            T::contains('APP-OK', $c->get('/')['body']);
            // 4. the log shows the ORIGINAL path (REQUEST_URI of the main request), never /__ab/pow-check.php
            $paths = array_column(array_filter($s->log(), static fn($e) => ($e['ev'] ?? '') === 'gate'), 'path');
            T::ok(in_array('/resume.html', $paths, true) && !in_array('/__ab/pow-check.php', $paths, true), "[$layout] the check saw the original URI: " . implode(',', array_unique($paths)));
        });
    }
});

T::test('auth_request: forged, legacy (1.x / 2.x shapes) and tampered cookies never pass; exempt paths, assets, ACME and the solver need no pass (both layouts)', function () {
    na_skip();
    foreach (['shipped', 'replica'] as $layout) {
        na_run($layout, [], function (NginxAuthServer $s) use ($layout) {
            $good = new Client($s->port);
            $good->passGate('/');
            [$v, $p64, $sig] = explode('.', $good->jar['abp']);
            $forged = [
                'random mac' => 'v3.' . $p64 . '.' . PowUtil::b64e(random_bytes(32)),
                // what the pre-3.0 pow-check.php accepted: issued.until.uaHash.sig (4 parts, 43-char base64url)
                'pre-3.0 cookie' => time() . '.' . (time() + 3600) . '.' . PowUtil::b64e(random_bytes(32)) . '.' . PowUtil::b64e(random_bytes(32)),
                'v2 shape' => 'v2.' . $p64 . '.' . $sig,
                'alg none' => 'v3.' . PowUtil::b64e('{"v":3,"alg":"none","typ":"pass"}') . '.',
                'garbage' => 'abc',
            ];
            foreach ($forged as $name => $val) {
                $f = new Client($s->port);
                $f->jar['abp'] = $val;
                T::ok(na_is_challenge($f->get('/resume.html')), "[$layout] '$name' is challenged");
            }
            T::contains('STATIC-RESUME-OK', $good->get('/resume.html')['body'], "[$layout] the genuine cookie works");

            $anon = new Client($s->port);
            $css = $anon->get('/assets/site.css');
            T::contains('STATIC-CSS-OK', $css['body'], "[$layout] static assets need no pass");
            T::contains('ACME-OK', $anon->get('/.well-known/acme-challenge/token')['body'], "[$layout] ACME http-01");
            $solver = $anon->get('/__ab/solver.js');
            T::eq(200, $solver['status']);
            T::contains('SHA-256', $solver['body']);
            T::contains('max-age=3600', implode(' ', $solver['headers']['cache-control'] ?? []), "[$layout] the solver is not cached for ten years (expires max would pin it)");
            T::ok(!isset($solver['headers']['expires']) || strpos(implode(' ', $solver['headers']['expires']), '2037') === false);
            foreach (['/__ab/pow-check.php', '/__ab/lib/Gate.php', '/__ab/gate.php', '/__ab/pow_tier.php', '/__ab/lib/', '/__ab/honeypot.php'] as $u) {
                $r = $anon->get($u);
                T::eq(404, $r['status'], "[$layout] $u is not reachable");
                T::notContains('<?php', $r['body']);
            }
        });
    }
    na_run('replica', [], function (NginxAuthServer $s) {
        $c = new Client($s->port);
        T::contains('STATUS-OK', $c->get('/status/')['body'], '/status stays outside the challenge (the old vhost rule is unchanged)');
        T::contains('API-OK', $c->get('/api/ping.php')['body'], '/api too');
    });
});

T::test('auth_request: the check sees the ORIGINAL method and URI (AB_GATE_METHODS, AB_EXCLUDE_PATHS), not the subrequest\'s', function () {
    na_skip();
    foreach (['shipped', 'replica'] as $layout) {
        na_run($layout, ['AB_GATE_METHODS' => 'GET,HEAD'], function (NginxAuthServer $s) use ($layout) {
            $c = new Client($s->port);
            $p = $c->post('/anything', ['a' => 'b']);
            T::contains('APP-OK method=POST', $p['body'], "[$layout] POST is not a gated method: the check saw POST, not the subrequest's GET");
            T::ok(na_is_challenge($c->get('/anything')), "[$layout] GET is gated");
        });
        na_run($layout, [], function (NginxAuthServer $s) use ($layout) {
            $p = (new Client($s->port))->post('/anything', ['a' => 'b']);
            T::ok(na_is_challenge($p), "[$layout] by default every method is gated: a POST without a pass gets the challenge");
        });
    }
    na_run('shipped', ['AB_EXCLUDE_PATHS' => '/status,/hooks'], function (NginxAuthServer $s) {
        $c = new Client($s->port);
        T::contains('STATUS-OK', $c->get('/status/')['body'], 'excluded prefix');
        T::contains('APP-OK', $c->get('/hooks/stripe')['body'], 'excluded prefix (front controller)');
        T::ok(na_is_challenge($c->get('/statusx')), '/statusx is not /status');
        T::ok(na_is_challenge($c->get('/?x=/status/')), 'the query string never excludes');
    });
});

T::test('auth_request: network binding uses the REAL visitor address (realip): a cookie replayed from another network is refused; solving gives that network its own pass (both layouts)', function () {
    na_skip();
    foreach (['shipped', 'replica'] as $layout) {
        na_run($layout, [], function (NginxAuthServer $s) use ($layout) {
            $a = new Client($s->port, '198.51.100.7');
            $a->passGate('/');
            $same = new Client($s->port, '198.51.100.201');
            $same->jar['abp'] = $a->jar['abp'];
            T::contains('APP-OK', $same->get('/')['body'], "[$layout] same /24");
            $other = new Client($s->port, '203.0.113.9');
            $other->jar['abp'] = $a->jar['abp'];
            $r = $other->get('/');
            T::ok(na_is_challenge($r), "[$layout] other network: the cookie is refused (REMOTE_ADDR is the visitor, not the proxy)");
            T::eq(8, Client::parseChallenge($r['body'])['bits'], "[$layout] a normal challenge: the one-tier escalation needs the PHP gate (documented limit of this layout)");
            T::contains('"ok":true', $other->solve($r['body'], '/')['body']);
            T::contains('APP-OK', $other->get('/')['body'], "[$layout] solving re-binds the pass");
            T::ok(count($s->logWhy('ipb-mismatch')) >= 1);
        });
    }
});

T::test('auth_request: honeypot decoys and blocks answer 403, an empty User-Agent too; the per-cookie rate limit answers 403', function () {
    na_skip();
    na_run('shipped', ['AB_HONEYPOT_MODE' => 'enforce', 'AB_UA_MODE' => 'enforce'], function (NginxAuthServer $s) {
        $scanner = new Client($s->port, '198.51.100.50');
        T::eq(403, $scanner->get('/.env')['status'], 'decoy hit');
        T::eq(403, $scanner->get('/')['status'], 'the address is blocked for the TTL');
        T::ok(na_is_challenge((new Client($s->port, '198.51.100.51'))->get('/')), 'other addresses are unaffected');
        T::ok(count($s->logWhy('hit')) >= 1, 'honeypot hit logged');
        T::eq(403, (new Client($s->port, '198.51.100.52', ''))->get('/')['status'], 'empty User-Agent (enforce)');
    });
    na_run('shipped', ['AB_CID_RATE' => '5'], function (NginxAuthServer $s) {
        $c = new Client($s->port);
        $c->passGate('/');
        $codes = [];
        for ($i = 0; $i < 8; $i++) {
            $codes[] = $c->get('/p' . $i)['status'];
        }
        T::eq([200, 200, 200, 200, 200, 403, 403, 403], $codes, 'five requests per minute and cookie, then refused (auth_request knows only 2xx/401/403)');
    });
});

T::test('auth_request: signals that need the response (beacon, 404 ratio) are switched off, so they can never revoke a visitor here', function () {
    na_skip();
    na_run('shipped', ['AB_BEACON_MODE' => 'enforce', 'AB_BEACON_MIN_LOADS' => '3', 'AB_RATIO404_MODE' => 'enforce', 'AB_RATIO404_MIN' => '5', 'AB_REVOKE_SCORE' => '30'], function (NginxAuthServer $s) {
        $c = new Client($s->port);
        $c->passGate('/');
        for ($i = 1; $i <= 8; $i++) {
            T::contains('APP-OK', $c->get('/page' . $i)['body'], "load $i: not revoked although the beacon never loaded");
        }
        T::eq([], array_values(array_filter($s->log(), static fn($e) => ($e['ev'] ?? '') === 'revoke')));
        T::ok(!isset($c->get('/page9')['headers']['link']), 'no Link header: a subrequest cannot send one');
    });
});

T::test('auth_request: a weak secret FAILS CLOSED (500) unless AB_FAIL_OPEN=1 (explicit opt-in, for the first hours of a roll-out)', function () {
    na_skip();
    na_run('shipped', ['AB_POW_SECRET' => 'short'], function (NginxAuthServer $s) {
        $r = (new Client($s->port))->get('/resume.html');
        T::eq(500, $r['status'], 'nginx answers 500 when the check is misconfigured');
        T::notContains('STATIC-RESUME-OK', $r['body']);
    });
    na_run('shipped', ['AB_POW_SECRET' => 'short', 'AB_FAIL_OPEN' => '1'], function (NginxAuthServer $s) {
        T::contains('STATIC-RESUME-OK', (new Client($s->port))->get('/resume.html')['body'], 'fail open: the site is served');
    });
    na_run('replica', ['AB_GATE_MODE' => 'off'], function (NginxAuthServer $s) {
        T::contains('STATIC-RESUME-OK', (new Client($s->port))->get('/resume.html')['body'], 'AB_GATE_MODE=off: the soft rollback');
    });
    na_run('replica', ['AB_GATE_MODE' => 'monitor'], function (NginxAuthServer $s) {
        $c = new Client($s->port);
        T::contains('STATIC-RESUME-OK', $c->get('/resume.html')['body'], 'monitor: nothing is ever challenged ...');
        $w = array_values(array_filter($s->log(), static fn($e) => ($e['ev'] ?? '') === 'gate' && ($e['mode'] ?? '') === 'monitor'));
        T::ok(count($w) >= 1, '... but the would-be decision is logged');
    });
});
