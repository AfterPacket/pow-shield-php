<?php
declare(strict_types=1);

T::suite('Embedder hooks (integration)');

T::test('challenge page: CDN no-store headers, Vary: Cookie, nonce CSP with optional extra origins', function () {
    t_srv(['AB_CSP_ORIGINS' => 'https://www.example.test https://cdn.example.test:8443 javascript:alert(1) https://evil.test/x', 'AB_MEME_SRC' => '/assets/img/clank.jpg', 'AB_FOOTER_GIF' => 'none'], function (Server $s) {
        $r = (new Client($s->port))->get('/');
        T::eq(200, $r['status']);
        $h = $r['headers'];
        T::eq('no-store', $h['cdn-cache-control'][0] ?? '');
        T::eq('no-store', $h['cloudflare-cdn-cache-control'][0] ?? '');
        T::eq('no-store', $h['surrogate-control'][0] ?? '');
        T::eq('Cookie', $h['vary'][0] ?? '');
        $csp = $h['content-security-policy'][0] ?? '';
        T::contains("img-src 'self' data: https://www.example.test https://cdn.example.test:8443;", $csp);
        T::contains("connect-src 'self' https://www.example.test https://cdn.example.test:8443", $csp);
        T::notContains('javascript:', $csp);
        T::notContains('evil.test', $csp, 'only plain scheme://host[:port] origins are accepted');
        T::ok(preg_match("/script-src 'nonce-[A-Za-z0-9+\\/=]{20,}'/", $csp) === 1 && strpos($csp, 'unsafe-inline') === false);
    });
});

T::test('AB_COOKIE_DOMAIN makes the pass valid for www and non-www; invalid values are ignored', function () {
    t_srv(['AB_COOKIE_DOMAIN' => '.example.test'], function (Server $s) {
        $c = new Client($s->port);
        $v = $c->passGate('/');
        T::ok(stripos($v['headers']['set-cookie'][0] ?? '', 'domain=.example.test') !== false, $v['headers']['set-cookie'][0] ?? '');
    });
    foreach (['evil.com; path=/x', '.a b', "x\r\nSet-Cookie: y=1"] as $bad) {
        t_srv(['AB_COOKIE_DOMAIN' => $bad], function (Server $s) use ($bad) {
            $v = (new Client($s->port))->passGate('/');
            T::ok(stripos($v['headers']['set-cookie'][0] ?? '', 'domain=') === false, "invalid AB_COOKIE_DOMAIN ignored: $bad");
        });
    }
});

T::test('AB_VERIFY_URL / AB_SOLVER_URL change where the page posts its solution (the contract the WordPress plugin relies on)', function () {
    t_srv(['AB_VERIFY_URL' => '/pow-verify-alias.php', 'AB_SOLVER_URL' => '/__ab/solver.js'], function (Server $s) {
        $r = (new Client($s->port))->get('/');
        T::contains('const VERIFY_URL = "/pow-verify-alias.php";', $r['body']);
    });
});

T::test('PowUtil::status overrides an explicit status LINE set earlier (WordPress status_header() on 404 pages)', function () {
    t_srv([], function (Server $s) {
        $c = new Client($s->port);
        $c->passGate('/');
        foreach ([200, 403, 429, 503] as $code) {
            $r = $c->get('/prestatus?to=' . $code);
            T::eq($code, $r['status'], "PowUtil::status($code) after header('HTTP/1.1 404 ...', true, 404)");
            T::eq('PRESTATUS-OK', $r['body']);
        }
    });
});
