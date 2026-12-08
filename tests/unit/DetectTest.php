<?php
declare(strict_types=1);

T::suite('Detection');

function td_cfg(array $extra = []): void
{
    PowConfig::override(array_merge(['AB_POW_SECRET' => T::$secret, 'AB_LOG_LEVEL' => 'off'], $extra));
    PowKeys::resetCache();
}

function td_req(string $ip = '198.51.100.7', string $ua = 'Mozilla/5.0 (X11; Linux x86_64) Firefox/128.0', string $uri = '/', array $headers = [], string $cookie = ''): PowRequest
{
    return PowRequest::fromServer(array_merge(['REMOTE_ADDR' => $ip, 'REQUEST_URI' => $uri, 'HTTP_USER_AGENT' => $ua, 'REQUEST_METHOD' => 'GET', 'HTTP_ACCEPT' => 'text/html'], $headers), $cookie !== '' ? ['abp' => $cookie] : []);
}

T::test('User-Agent classes: default tools and headless browsers are scored; real browsers (incl. LibreWolf, mobile) are not', function () {
    td_cfg();
    foreach (['python-requests/2.31.0', 'Go-http-client/1.1', 'Go-http-client/2.0', 'Nuclei - Open-source project (github.com/projectdiscovery/nuclei)', 'sqlmap/1.7.11#stable (https://sqlmap.org)',
              'curl/8.5.0', 'Wget/1.21.4', 'ffuf/2.1.0', 'gobuster/3.6', 'Mozilla/5.0 (compatible; Nikto/2.5.0)', 'python-urllib3/2.2', 'aiohttp/3.9', 'Scrapy/2.11 (+https://scrapy.org)'] as $ua) {
        $c = PowDetect::uaClass($ua);
        T::ok(strncmp($c['class'], 'tool:', 5) === 0 && $c['pts'] === 30, "$ua => " . $c['class']);
    }
    foreach (['Mozilla/5.0 (X11; Linux x86_64; rv:128.0) Gecko/20100101 Firefox/128.0 LibreWolf', 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36',
              'Mozilla/5.0 (iPhone; CPU iPhone OS 17_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.5 Mobile/15E148 Safari/604.1', 'Mozilla/5.0 (Android 14; Mobile; rv:128.0) Gecko/128.0 Firefox/128.0',
              'Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)'] as $ua) {
        T::eq('browser', PowDetect::uaClass($ua)['class'], $ua);
    }
    T::eq('headless:headlesschrome', PowDetect::uaClass('Mozilla/5.0 HeadlessChrome/126.0.0.0 Safari/537.36')['class']);
    T::eq(20, PowDetect::uaClass('Mozilla/5.0 HeadlessChrome/126.0')['pts']);
    T::eq('empty', PowDetect::uaClass('')['class']);
    T::eq('empty', PowDetect::uaClass("   ")['class']);
    td_cfg(['AB_UA_TOOLS' => 'mybot,evilscan']);
    T::eq('tool:mybot', PowDetect::uaClass('MyBot/1.0')['class'], 'configurable list');
    T::eq('browser', PowDetect::uaClass('python-requests/2.31')['class'], 'the configured list REPLACES the default');
});

T::test('UA risk points only count in enforce mode and feed the tier (score, do not block)', function () {
    $tool = td_req('198.51.100.7', 'python-requests/2.31');
    td_cfg(['AB_UA_MODE' => 'monitor']);
    T::eq(0, PowRisk::score($tool)['score'], 'monitor: nothing added');
    td_cfg(['AB_UA_MODE' => 'enforce']);
    $s = PowRisk::score($tool);
    T::eq(30, $s['score']);
    T::eq(1, PowRisk::tierFromScore($s['score']), 'a tool UA alone gets a tier-1 challenge, no block');
    T::eq(0, PowRisk::score(td_req('198.51.100.9'))['score'], 'real browsers unaffected');
});

T::test('honeypot paths: segment-aware, configurable, never shadow a real file', function () {
    td_cfg();
    $isDecoy = fn(string $uri) => PowHoneypot::isDecoy(td_req('198.51.100.7', 'x', $uri));
    foreach (['/.env', '/.ENV', '//.env', '/.env.local', '/.env.production', '/.git', '/.git/config', '/.git/HEAD', '/.git/logs/HEAD', '/backup.sql', '/dump.sql', '/.aws/credentials', '/.ssh/id_rsa', '/internal-backup', '/internal-backup/', '/internal-backup/x/y', '/%2eenv', '/.env?x=1'] as $u) {
        T::ok($isDecoy($u), "$u is a decoy");
    }
    foreach (['/', '/environment', '/.envx', '/a/.env', '/backup.sql.txt', '/backups', '/.gitignore', '/.github/workflows', '/wp-admin/', '/?next=/.env', '/shop/internal-backup'] as $u) {
        T::ok(!$isDecoy($u), "$u is NOT a decoy");
    }
    td_cfg(['AB_HONEYPOT_PATHS' => '/secret-admin, /old-site/db.sql, relative-ignored, /']);
    T::ok($isDecoy('/secret-admin/login'));
    T::ok($isDecoy('/old-site/db.sql'));
    T::ok(!$isDecoy('/.env'), 'the configured list replaces the default');
    T::eq(['/secret-admin', '/old-site/db.sql'], PowHoneypot::rawPaths(), 'relative paths and "/" are refused');
    // a real file is never treated as a decoy
    $root = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'abhp_' . bin2hex(random_bytes(4));
    mkdir($root);
    file_put_contents($root . '/.env', 'REAL=1');
    $save = $_SERVER['DOCUMENT_ROOT'] ?? null;
    $_SERVER['DOCUMENT_ROOT'] = $root;
    td_cfg();
    T::ok(!$isDecoy('/.env'), 'an existing file is never a decoy');
    T::ok($isDecoy('/backup.sql'), 'other decoys still are');
    if ($save === null) {
        unset($_SERVER['DOCUMENT_ROOT']);
    } else {
        $_SERVER['DOCUMENT_ROOT'] = $save;
    }
    @unlink($root . '/.env');
    @rmdir($root);
});

T::test('hidden link: invisible to humans, unreachable by keyboard and screen readers; robots.txt Disallow decoys', function () {
    td_cfg();
    $a = PowHoneypot::linkHtml();
    T::contains('aria-hidden="true"', $a);
    T::contains('tabindex="-1"', $a);
    T::contains('rel="nofollow noindex"', $a);
    T::contains('left:-10000px', $a, 'visually hidden off-screen (not display:none, which some crawlers skip)');
    T::contains('overflow:hidden', $a);
    T::contains('href="/internal-backup/"', $a);
    T::notContains('onclick', $a);
    T::ok(PowPath::matchesAny(PowPath::normalize(PowHoneypot::linkPath()), PowHoneypot::paths()), 'the link target is itself a decoy');
    td_cfg(['AB_HONEYPOT_LINK' => '//evil.example/x']);
    T::eq('/internal-backup/', PowHoneypot::linkPath(), 'cannot be pointed off-site');
    td_cfg();
    $r = PowHoneypot::robotsLines();
    T::eq('User-agent: *', $r[0]);
    T::ok(in_array('Disallow: /internal-backup', $r, true));
    T::ok(in_array('Disallow: /.git', $r, true));
    // injection only into HTML, before </body>
    $html = '<html><body><p>x</p></body></html>';
    $out = PowHoneypot::inject($html);
    T::ok(strpos($out, 'aria-hidden') < strpos($out, '</body>'));
    T::eq('{"a":1}', PowHoneypot::inject('{"a":1}'), 'non-HTML untouched');
});

T::test('beacon token: signed, typ=bcn, carries no visitor data, identical for every visitor within the hour (cache-safe)', function () {
    td_cfg();
    PowTime::set(1_700_000_000);
    $t1 = PowBeacon::token();
    $t2 = PowBeacon::token();
    T::eq($t1, $t2);
    PowTime::set(1_700_000_000 + 1800);
    T::eq(intdiv(1_700_000_000, 3600), intdiv(1_700_000_000 + 1800, 3600), 'same hour bucket (precondition)');
    T::eq($t1, PowBeacon::token(), 'byte-identical for every visitor within the hour');
    PowTime::set(1_700_000_000 + 3600);
    T::ok(PowBeacon::token() !== $t1, 'rotates with the hour');
    T::ok(PowToken::parse($t1, 'bcn', 1_700_000_000 + 3600)[0], 'previous hour\'s token is still valid (2 h lifetime)');
    [$ok, $p] = PowToken::parse($t1, 'bcn', 1_700_000_100);
    T::ok($ok);
    $keys = array_keys($p);
    sort($keys);
    T::eq(['alg', 'b', 'exp', 'iat', 'kid', 'typ', 'v'], $keys, 'no cid, no IP, no UA in the token');
    T::eq('typ', PowToken::parse($t1, 'pass', 1_700_000_100)[2]);
    PowTime::set(null);
    T::contains('rel=preload; as=image', PowBeacon::linkHeader());
    T::eq(43, strlen(PowBeacon::GIF), 'a 43-byte transparent GIF');
});

T::test('beacon credit goes to the PASS COOKIE the browser sends, never to a token; garbage/foreign/forged inputs credit nobody', function () {
    td_cfg();
    PowStores::use(new PowMemoryStore());
    $r0 = td_req();
    $cid = PowUtil::id();
    $cookie = PowPass::mint($r0, $cid, 0);
    $with = td_req('198.51.100.7', 'Mozilla/5.0 Firefox/128.0', '/__ab/beacon.php', [], $cookie);
    $token = PowBeacon::token();
    T::ok(PowBeacon::record($with, $token));
    T::ok(PowBeacon::record($with, $token), 'the same URL may be fetched on every page load (each load counts)');
    T::eq(2, PowState::count('beacons', $cid));
    T::ok(!PowBeacon::record(td_req(), $token), 'no cookie: nobody to credit');
    T::ok(!PowBeacon::record($with, 'garbage'));
    T::ok(!PowBeacon::record($with, PowToken::issue('pass', ['cid' => $cid], 60)), 'a pass cookie is not a beacon token');
    $forged = PowBeacon::token();
    [$v, $p64, $s64] = explode('.', $forged);
    T::ok(!PowBeacon::record($with, 'v3.' . $p64 . '.' . PowUtil::b64e(random_bytes(32))));
    $expired = td_req('198.51.100.7', 'Mozilla/5.0 Firefox/128.0', '/', [], PowPass::mint($r0, PowUtil::id(), 0));
    PowTime::advance(PowPass::ttl() + 10);
    T::ok(!PowBeacon::record($expired, PowBeacon::token()), 'expired cookie credits nobody');
    PowTime::set(null);
    T::eq(2, PowState::count('beacons', $cid), 'nothing else was credited');
});

T::test('signals: modes off | monitor | enforce - monitor sums points separately, enforce counts, off is silent', function () {
    PowStores::use(new PowMemoryStore());
    $cid = PowUtil::id();
    $nav = td_req('198.51.100.7', 'python-requests/2.31');
    // velocity: > 3 requests in the window fires (25 pts)
    td_cfg(['AB_VELOCITY_MODE' => 'enforce', 'AB_VELOCITY_MAX' => '3', 'AB_BEACON_MODE' => 'off', 'AB_RATIO404_MODE' => 'off', 'AB_UA_MODE' => 'off']);
    $last = null;
    for ($i = 0; $i < 4; $i++) {
        $last = PowDetect::assess($nav, $cid);
    }
    T::eq(['enforced' => 25, 'all' => 25, 'enf' => ['velocity'], 'names' => ['velocity']], $last);

    PowStores::use(new PowMemoryStore());
    td_cfg(['AB_VELOCITY_MODE' => 'monitor', 'AB_VELOCITY_MAX' => '3', 'AB_BEACON_MODE' => 'off', 'AB_RATIO404_MODE' => 'off', 'AB_UA_MODE' => 'off']);
    for ($i = 0; $i < 4; $i++) {
        $last = PowDetect::assess($nav, $cid);
    }
    T::eq(0, $last['enforced'], 'monitor never enforces');
    T::eq(25, $last['all'], 'but is accounted for ("would have")');

    PowStores::use(new PowMemoryStore());
    td_cfg(['AB_VELOCITY_MODE' => 'off', 'AB_VELOCITY_MAX' => '3', 'AB_BEACON_MODE' => 'off', 'AB_RATIO404_MODE' => 'off', 'AB_UA_MODE' => 'off']);
    for ($i = 0; $i < 6; $i++) {
        $last = PowDetect::assess($nav, $cid);
    }
    T::eq(['enforced' => 0, 'all' => 0, 'enf' => [], 'names' => []], $last);

    // all enforced: tool UA (30) + zero beacons after MIN loads (30) + velocity (25) = 85 >= default threshold 80
    PowStores::use(new PowMemoryStore());
    td_cfg(['AB_VELOCITY_MODE' => 'enforce', 'AB_VELOCITY_MAX' => '5', 'AB_BEACON_MODE' => 'enforce', 'AB_BEACON_MIN_LOADS' => '3', 'AB_RATIO404_MODE' => 'enforce', 'AB_UA_MODE' => 'enforce']);
    $seen = [];
    for ($i = 0; $i < 7; $i++) {
        $a = PowDetect::assess($nav, $cid);
        $seen[] = $a['enforced'];
    }
    T::eq([30, 30, 60, 60, 60, 85, 85], $seen, 'points accumulate as signals fire: ua-tool 30, + beacon-missing at load 3, + velocity after 5');
    T::ok(end($seen) >= PowDetect::threshold());
    T::ok($seen[4] < PowDetect::threshold(), 'two signals alone stay below the threshold (60 < 80)');
});

T::test('404 ratio and beacon-ratio rules', function () {
    PowStores::use(new PowMemoryStore());
    $cid = PowUtil::id();
    $r = td_req();
    td_cfg(['AB_RATIO404_MODE' => 'enforce', 'AB_RATIO404_MIN' => '10', 'AB_RATIO404_PCT' => '50', 'AB_VELOCITY_MODE' => 'off', 'AB_BEACON_MODE' => 'off', 'AB_UA_MODE' => 'off']);
    for ($i = 0; $i < 9; $i++) {
        PowDetect::recordResponse($cid, 404);
    }
    T::eq(0, PowDetect::assess($r, $cid)['enforced'], 'below the minimum number of requests');
    PowDetect::recordResponse($cid, 404);
    T::eq(35, PowDetect::assess($r, $cid)['enforced'], '10 of 10 are 404s');
    $cid2 = PowUtil::id();
    for ($i = 0; $i < 12; $i++) {
        PowDetect::recordResponse($cid2, $i < 4 ? 404 : 200);
    }
    T::eq(0, PowDetect::assess($r, $cid2)['enforced'], '4 of 12 (33%) is normal browsing noise');
    // beacon ratio: many loads, few beacons
    PowStores::use(new PowMemoryStore());
    td_cfg(['AB_BEACON_MODE' => 'enforce', 'AB_BEACON_MIN_LOADS' => '5', 'AB_VELOCITY_MODE' => 'off', 'AB_RATIO404_MODE' => 'off', 'AB_UA_MODE' => 'off']);
    $cid3 = PowUtil::id();
    $res = [];
    for ($i = 0; $i < 4; $i++) {
        $res[] = PowDetect::assess($r, $cid3)['enforced'];
    }
    T::eq([0, 0, 0, 0], $res, 'under the minimum number of loads nothing fires');
    T::eq(30, PowDetect::assess($r, $cid3)['enforced'], 'zero beacons after MIN loads');
    PowState::bump('beacons', $cid3, 600);
    T::eq(0, PowDetect::assess($r, $cid3)['enforced'], 'one beacon load is enough to be "a browser" at this volume');
    for ($i = 0; $i < 40; $i++) {
        PowDetect::assess($r, $cid3);
    }
    T::eq(15, PowDetect::assess($r, $cid3)['enforced'], 'ratio rule: 1 beacon for 40+ loads');
    // non-navigation requests do not count as page loads
    PowStores::use(new PowMemoryStore());
    $xhr = td_req('198.51.100.7', 'Mozilla/5.0 Firefox/128.0', '/api', ['HTTP_ACCEPT' => 'application/json']);
    for ($i = 0; $i < 20; $i++) {
        T::eq(0, PowDetect::assess($xhr, PowUtil::id())['enforced']);
    }
    $cid4 = PowUtil::id();
    for ($i = 0; $i < 20; $i++) {
        PowDetect::assess($xhr, $cid4);
    }
    T::eq(0, PowState::count('loads', $cid4), 'XHR/fetch calls are not HTML loads');
});

T::test('threshold + revoke action: configurable, default 80, tier3 or block', function () {
    td_cfg();
    T::eq(80, PowDetect::threshold());
    td_cfg(['AB_REVOKE_SCORE' => '5']);
    T::eq(10, PowDetect::threshold(), 'lower bound 10');
    td_cfg(['AB_REVOKE_SCORE' => '500']);
    T::eq(100, PowDetect::threshold());
});

T::test('logging: one line per (cookie, signal) per window, pseudonymous ids only', function () {
    $dir = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'abdet_' . bin2hex(random_bytes(4));
    td_cfg(['AB_LOG_LEVEL' => 'decisions', 'AB_LOG_DIR' => $dir, 'AB_VELOCITY_MODE' => 'enforce', 'AB_VELOCITY_MAX' => '3', 'AB_BEACON_MODE' => 'off', 'AB_RATIO404_MODE' => 'off', 'AB_UA_MODE' => 'off']);
    PowStores::use(new PowMemoryStore());
    $cid = 'CID-' . PowUtil::id();
    $r = td_req('198.51.100.77', 'SuperSecretAgent/9');
    for ($i = 0; $i < 12; $i++) {
        PowDetect::assess($r, $cid);
    }
    $recs = PowLog::readDay($dir);
    T::eq(1, count($recs), 'a flood of requests writes ONE signal line');
    T::eq('signal', $recs[0]['ev']);
    T::eq('velocity', $recs[0]['why']);
    T::eq(25, $recs[0]['pts']);
    $raw = (string)file_get_contents($dir . '/decisions-' . gmdate('Ymd') . '.jsonl');
    foreach (['198.51.100.77', 'SuperSecretAgent', $cid] as $leak) {
        T::notContains($leak, $raw, "leaks $leak");
    }
    foreach (glob($dir . '/*') ?: [] as $f) {
        @unlink($f);
    }
    @rmdir($dir);
});
