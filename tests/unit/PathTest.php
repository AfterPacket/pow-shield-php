<?php
declare(strict_types=1);

T::suite('Path/exclusions');

T::test('canonicalisation table', function () {
    $cases = [
        '/'                         => '/',
        ''                          => '/',
        '/?x=/wp-json/'             => '/',                  // query string is never inspected
        '/a/b?x=1#frag'             => '/a/b',
        '//wp-json'                 => '/wp-json',           // slashes collapsed
        '///a////b///'              => '/a/b',
        '/WP-JSON/'                 => '/wp-json',           // case folded
        '/a/./b/../c'               => '/a/c',               // dot segments
        '/a/%2e%2e/b'               => '/b',                 // %2e decoded once, then resolved
        '/a/%2E%2E/%2e%2e/b'        => '/b',                 // never above root
        '/%252e%252e/x'             => '/%2e%2e/x',          // double-encoding decoded only once
        '/a%2fb'                    => '/a/b',
        '/a\\b'                     => '/a/b',               // backslash is a separator
        'http://evil.example/p?q'   => '/p',                 // absolute-form target
        '/x/wp-login.php.jpg'       => '/x/wp-login.php.jpg',
    ];
    foreach ($cases as $in => $out) {
        T::eq($out, PowPath::normalize((string)$in), 'normalize(' . $in . ')');
    }
});

T::test('hostile input is rejected (never matches an exclusion)', function () {
    T::eq(null, PowPath::normalize("/a%00b"));
    T::eq(null, PowPath::normalize("/a\x00b"));
    T::eq(null, PowPath::normalize("/a%0d%0ab"));
    T::eq(null, PowPath::normalize('/' . str_repeat('a', 9000)));
    T::ok(!PowPath::isExcluded("/status%00", ['/status']));
});

T::test('segment boundary matching', function () {
    $ex = ['/status', '/.well-known/acme-challenge'];
    T::ok(PowPath::isExcluded('/status', $ex));
    T::ok(PowPath::isExcluded('/status/', $ex));
    T::ok(PowPath::isExcluded('/status/api/x', $ex));
    T::ok(PowPath::isExcluded('/.well-known/acme-challenge/tok', $ex));
    T::ok(!PowPath::isExcluded('/statusx', $ex), '/statusx');
    T::ok(!PowPath::isExcluded('/status.php', $ex), '/status.php');
    T::ok(!PowPath::isExcluded('/x/status', $ex), '/x/status');
    T::ok(!PowPath::isExcluded('/.well-known/other', $ex));
    T::ok(!PowPath::isExcluded('/', $ex));
});

T::test('exclusion bypass attempts stay gated (finding F7 class)', function () {
    // exclusions an operator might configure; none of the attempts below may match them
    $ex = ['/wp-json', '/wp-login.php', '/xmlrpc.php', '/status'];
    $attempts = [
        '/?x=/wp-json/'                 => 'query string must not count',
        '/?next=/wp-login.php'          => 'query string must not count',
        '/search?q=/status/x'           => 'query string must not count',
        '/x/wp-login.php.jpg'           => 'extension trick',
        '/wp-login.php.jpg'             => 'suffix',
        '/wp-json.evil'                 => 'prefix without boundary',
        '/wp-jsonx/'                    => 'prefix without boundary',
        '/a/wp-json'                    => 'excluded name deeper in the path',
        '/x/../a/wp-json'               => 'resolves to /a/wp-json',
        '/status/..%2fadmin'            => 'decoded + resolved to /admin',
        '/status/%2e%2e/admin'          => 'decoded + resolved to /admin',
        '/status/../admin'              => 'resolved to /admin',
        '/%2e%2e/%2e%2e/etc/passwd'     => 'traversal',
        '/wp-json%00.jpg'               => 'NUL injection',
    ];
    foreach ($attempts as $uri => $why) {
        T::ok(!PowPath::isExcluded((string)$uri, $ex), "$uri must stay gated ($why)");
    }
    // and the real thing still matches, in every equivalent spelling the app router would treat alike
    foreach (['/wp-json', '/wp-json/', '/WP-JSON/wp/v2/posts', '//wp-json', '/a/../wp-json/x', '/%77p-json'] as $uri) {
        T::ok(PowPath::isExcluded($uri, $ex), "$uri is the excluded route");
    }
});

T::test('root is never a valid exclusion', function () {
    T::ok(!PowPath::isExcluded('/anything', ['/']));
    T::ok(!PowPath::isExcluded('/anything', ['//', '/./', '/a/..']));
});

T::test('bot paths use whole segments (no more /admin substring hits)', function () {
    foreach (['/admin', '/admin/', '/admin/users', '/.env', '/.git/config', '/phpmyadmin/index.php', '/wp-login.php', '/ADMIN'] as $p) {
        T::ok(PowPath::hitsBotPath(PowPath::normalize($p)), "$p should be a bot path");
    }
    foreach (['/administrator-guide', '/blog/admin-tips', '/admins', '/my/admin', '/.environment', '/gitlab', '/phpmyadmin-docs', '/?path=/admin'] as $p) {
        T::ok(!PowPath::hitsBotPath(PowPath::normalize($p)), "$p must NOT be a bot path");
    }
});

T::test('safeRel blocks open redirects (backslash trick, //host, control chars, endpoint dir)', function () {
    T::eq('/', PowChallenge::safeRel('//evil.example/x'));
    T::eq('/', PowChallenge::safeRel('/\\evil.example'));
    T::eq('/', PowChallenge::safeRel('\\\\evil.example'));
    T::eq('/', PowChallenge::safeRel('https://evil.example'));
    T::eq('/', PowChallenge::safeRel("/a\r\nSet-Cookie: x=1"));
    T::eq('/', PowChallenge::safeRel('/__ab/pow.php'));
    T::eq('/', PowChallenge::safeRel('/x/../__ab/pow.php'));
    T::eq('/shop?id=1&x=%2F', PowChallenge::safeRel('/shop?id=1&x=%2F'));
    T::eq('/a/b', PowChallenge::safeRel('/a/b'));
});
