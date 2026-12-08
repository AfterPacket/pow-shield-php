<?php
declare(strict_types=1);

T::suite('Net/binding');

T::test('IP normalisation and CIDR matching (v4, v6, mapped)', function () {
    T::eq('1.2.3.4', PowNet::normalizeIp('1.2.3.4'));
    T::eq('1.2.3.4', PowNet::normalizeIp('::ffff:1.2.3.4'));
    T::eq('2001:db8::1', PowNet::normalizeIp('2001:0db8:0:0:0:0:0:1'));
    foreach (['', 'abc', '1.2.3', '1.2.3.4.5', '1.2.3.4/24', 'fe80::1%eth0', '1.2.3.4 5', '999.1.1.1'] as $bad) {
        T::eq(null, PowNet::normalizeIp($bad), "invalid: $bad");
    }
    T::ok(PowNet::inCidr('173.245.48.9', '173.245.48.0/20'));
    T::ok(!PowNet::inCidr('173.245.64.1', '173.245.48.0/20'));
    T::ok(PowNet::inCidr('2606:4700::1234', '2606:4700::/32'));
    T::ok(!PowNet::inCidr('2606:4701::1', '2606:4700::/32'));
    T::ok(PowNet::inCidr('10.0.0.1', '10.0.0.1'));
    T::ok(!PowNet::inCidr('10.0.0.2', '10.0.0.1'));
    T::ok(!PowNet::inCidr('1.2.3.4', '2001:db8::/32'), 'families never mix');
    T::ok(!PowNet::inCidr('1.2.3.4', '1.2.3.0/33'));
});

T::test('prefix binding: /24 and /56 by default, configurable', function () {
    T::eq(PowNet::prefix('198.51.100.7'), PowNet::prefix('198.51.100.250'));
    T::ok(PowNet::prefix('198.51.100.7') !== PowNet::prefix('198.51.101.7'));
    T::eq(PowNet::prefix('2001:db8:1:ff::1'), PowNet::prefix('2001:db8:1:ff:aaaa:bbbb:cccc:dddd'));
    T::eq(PowNet::prefix('2001:db8:1:ff00::1'), PowNet::prefix('2001:db8:1:ffff::1'), '/56 keeps the first 7 bytes');
    T::ok(PowNet::prefix('2001:db8:1:ff00::1') !== PowNet::prefix('2001:db8:1:fe00::1'));
    PowConfig::override(['AB_POW_SECRET' => T::$secret, 'AB_BIND_V4_BITS' => '16']);
    T::eq(PowNet::prefix('198.51.100.7'), PowNet::prefix('198.51.101.7'), '/16 configured');
    T::eq(PowNet::prefix('::ffff:198.51.100.7'), PowNet::prefix('198.51.100.7'), 'mapped v4 == v4');
});

T::test('ipb tag never contains the address and is rotation safe', function () {
    $tag = PowBind::ipb('198.51.100.7');
    T::notContains('198', $tag);
    T::ok(PowBind::ipMatches($tag, '198.51.100.99'));
    T::ok(!PowBind::ipMatches($tag, '203.0.113.9'));
    T::ok(!PowBind::ipMatches('', '198.51.100.7'));
    $new = bin2hex(random_bytes(32));
    PowConfig::override(['AB_POW_SECRET' => $new, 'AB_POW_SECRET_PREV' => T::$secret]);
    T::ok(PowBind::ipMatches($tag, '198.51.100.7'), 'tag minted under the previous secret still matches');
});

T::test('client IP: forwarded header honoured ONLY from a trusted proxy (F6 class)', function () {
    $srv = ['REMOTE_ADDR' => '203.0.113.50', 'HTTP_CF_CONNECTING_IP' => '198.51.100.9', 'REQUEST_URI' => '/'];
    PowConfig::override(['AB_POW_SECRET' => T::$secret, 'AB_REALIP_HEADER' => 'CF-Connecting-IP', 'AB_TRUSTED_PROXIES' => '173.245.48.0/20']);
    T::eq('203.0.113.50', PowRequest::fromServer($srv, [])->ip, 'untrusted peer cannot spoof');
    $srv['REMOTE_ADDR'] = '173.245.48.10';
    T::eq('198.51.100.9', PowRequest::fromServer($srv, [])->ip, 'Cloudflare peer is believed');
    $srv['HTTP_CF_CONNECTING_IP'] = 'not-an-ip';
    T::eq('173.245.48.10', PowRequest::fromServer($srv, [])->ip, 'garbage header ignored');
    // X-Forwarded-For: right-most untrusted address wins, never the left-most (client controlled)
    PowConfig::override(['AB_POW_SECRET' => T::$secret, 'AB_REALIP_HEADER' => 'X-Forwarded-For', 'AB_TRUSTED_PROXIES' => '10.0.0.0/8']);
    $srv = ['REMOTE_ADDR' => '10.0.0.5', 'HTTP_X_FORWARDED_FOR' => '6.6.6.6, 198.51.100.9, 10.0.0.2', 'REQUEST_URI' => '/'];
    T::eq('198.51.100.9', PowRequest::fromServer($srv, [])->ip);
    // no trusted proxies configured => header is never used
    PowConfig::override(['AB_POW_SECRET' => T::$secret, 'AB_REALIP_HEADER' => 'CF-Connecting-IP']);
    $srv = ['REMOTE_ADDR' => '203.0.113.50', 'HTTP_CF_CONNECTING_IP' => '198.51.100.9', 'REQUEST_URI' => '/'];
    T::eq('203.0.113.50', PowRequest::fromServer($srv, [])->ip);
});

T::test('trusted proxy list can be loaded from a file (Cloudflare ranges updater)', function () {
    $f = tempnam(sys_get_temp_dir(), 'cf');
    file_put_contents($f, "# cloudflare\n173.245.48.0/20\n\n2606:4700::/32\n");
    PowConfig::override(['AB_POW_SECRET' => T::$secret, 'AB_TRUSTED_PROXIES_FILE' => $f]);
    T::ok(PowNet::isTrusted('173.245.48.1'));
    T::ok(PowNet::isTrusted('2606:4700::1'));
    T::ok(!PowNet::isTrusted('1.1.1.1'));
    @unlink($f);
});
