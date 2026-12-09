<?php
declare(strict_types=1);

T::suite('Challenge page pictures (integration)');

const CI_MEME = 'https://raw.githubusercontent.com/AfterPacket/pow-shield-php/main/assets/img/clank.jpg';
const CI_GIF = 'https://lassiter.eu/assets/img/5465.gif';
const CI_DEFAULT_IMG_SRC = "'self' data: https://raw.githubusercontent.com https://lassiter.eu";

/** The img-src directive of the page's Content-Security-Policy. */
function ci_img_src(array $r): string
{
    return preg_match('/img-src ([^;]*);/', $r['headers']['content-security-policy'][0] ?? '', $m) === 1 ? $m[1] : '';
}

T::test('defaults: the meme is hot-linked from the repository on GitHub, the footer GIF from lassiter.eu; the CSP allows exactly those two origins', function () {
    t_srv([], function (Server $s) {
        $r = (new Client($s->port))->get('/');
        T::ok(t_is_challenge($r));
        T::contains('<img src="' . CI_MEME . '" alt="">', $r['body'], 'meme: raw.githubusercontent.com');
        T::contains('class="gifmark" src="' . CI_GIF . '"', $r['body'], 'footer: the live GIF');
        T::contains('referrerpolicy="no-referrer"', $r['body'], 'the footer request does not carry the page URL');
        T::eq(CI_DEFAULT_IMG_SRC, ci_img_src($r), 'img-src: two exact origins, no wildcard');
        $csp = $r['headers']['content-security-policy'][0];
        T::contains("connect-src 'self'", $csp);
        T::notContains('raw.githubusercontent.com', substr($csp, strpos($csp, 'connect-src')), 'connect-src is untouched');
        T::contains("script-src 'nonce-", $csp);
        T::contains('no-referrer', $r['headers']['referrer-policy'][0] ?? '');
    });
});

T::test('the hot-linked asset exists at the path the default points to, is a real image, and git treats pictures as binary', function () {
    $root = dirname(__DIR__, 2);
    T::ok(is_file($root . '/assets/img/clank.jpg'), 'assets/img/clank.jpg is in the repository');
    $head = (string)file_get_contents($root . '/assets/img/clank.jpg', false, null, 0, 12);
    T::ok(strncmp($head, "\xFF\xD8\xFF", 3) === 0 || (strncmp($head, 'RIFF', 4) === 0 && substr($head, 8, 4) === 'WEBP'), 'a real image (JPEG, or WebP kept under its historical .jpg name)');
    $attr = (string)file_get_contents($root . '/.gitattributes');
    T::ok(preg_match('/^\*\.jpg\s+binary/m', $attr) === 1 && preg_match('/^\*\.gif\s+binary/m', $attr) === 1, 'git never rewrites the pictures (binary attribute)');
    T::contains('/main/assets/img/clank.jpg', PowChallenge::DEFAULT_MEME, 'the default points at the path above on the main branch');
});

T::test('AB_MEME_SRC / AB_FOOTER_GIF: a local path needs no CSP entry, `none` hides a picture, an https URL adds only its origin, bad values fall back', function () {
    t_srv(['AB_MEME_SRC' => '/assets/img/clank.jpg', 'AB_FOOTER_GIF' => '/assets/img/5465.gif'], function (Server $s) {
        $r = (new Client($s->port))->get('/');
        T::contains('<img src="/assets/img/clank.jpg"', $r['body']);
        T::contains('class="gifmark" src="/assets/img/5465.gif"', $r['body']);
        T::notContains('githubusercontent', $r['body']);
        T::eq("'self' data:", ci_img_src($r), 'same-origin pictures: img-src stays \'self\' (no third-party request at all)');
    });
    t_srv(['AB_FOOTER_GIF' => 'none', 'AB_MEME_SRC' => 'NONE'], function (Server $s) {
        $r = (new Client($s->port))->get('/');
        T::ok(t_is_challenge($r), 'the page still works without pictures');
        T::notContains('class="gifmark"', $r['body']);
        T::notContains('class="meme"', $r['body']);
        T::eq("'self' data:", ci_img_src($r));
    });
    t_srv(['AB_MEME_SRC' => 'https://cdn.example.org:8443/m.jpg', 'AB_FOOTER_GIF' => 'none', 'AB_CSP_ORIGINS' => 'https://other.example.org'], function (Server $s) {
        $r = (new Client($s->port))->get('/');
        T::eq("'self' data: https://other.example.org https://cdn.example.org:8443", ci_img_src($r), 'each origin once, in the CSP');
        T::contains('<img src="https://cdn.example.org:8443/m.jpg"', $r['body']);
    });
    t_srv(['AB_MEME_SRC' => 'https://cdn.example.org/m.jpg', 'AB_FOOTER_GIF' => 'none', 'AB_CSP_ORIGINS' => 'https://cdn.example.org'], function (Server $s) {
        T::eq(1, substr_count(ci_img_src((new Client($s->port))->get('/')), 'https://cdn.example.org'), 'an origin already allowed through AB_CSP_ORIGINS is not repeated');
    });
    foreach (['javascript:alert(1)', '"><script>alert(1)</script>', 'http://insecure.example.org/x.gif', '//evil.example.org/x.gif', 'assets/relative.gif', "/ok.gif\r\nX: y"] as $bad) {
        t_srv(['AB_FOOTER_GIF' => $bad, 'AB_MEME_SRC' => $bad], function (Server $s) use ($bad) {
            $r = (new Client($s->port))->get('/');
            T::ok(t_is_challenge($r));
            T::notContains('alert(1)', $r['body'], json_encode($bad));
            T::notContains('evil.example.org', $r['body'] . json_encode($r['headers']));
            T::notContains('insecure.example.org', $r['body'] . json_encode($r['headers']), 'a plain-http picture is refused, never put into the CSP');
            T::eq(CI_DEFAULT_IMG_SRC, ci_img_src($r), 'falls back to the defaults: ' . json_encode($bad));
            T::contains('<img src="' . CI_MEME . '"', $r['body']);
            T::contains('src="' . CI_GIF . '"', $r['body']);
        });
    }
});
