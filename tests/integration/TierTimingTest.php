<?php
declare(strict_types=1);

T::suite('Solve time per tier');

T::test('(j) solve time is measured per tier with the real browser solver (18/20/22/24 bits)', function () {
    if (Tools::node() === null) {
        T::skip('node not found (needed to run the real solver.js)');
    }
    $rate = Tools::nodeRate();
    T::ok($rate !== null && $rate > 50000, 'solver hash rate measured: ' . var_export($rate, true));
    $rows = [];
    $token = static fn() => 'v3.' . PowUtil::b64e(random_bytes(150)) . '.' . PowUtil::b64e(random_bytes(32));
    foreach ([0 => [18, 5], 1 => [20, 3], 2 => [22, 2]] as $tier => [$bits, $n]) {
        $ms = [];
        for ($i = 0; $i < $n; $i++) {
            $tok = $token();
            [$counter, $t] = Tools::solve($tok, $bits);
            T::ok(PowWork::meets(PowHashes::get('sha256'), $tok, (string)$counter, $bits), 'server accepts the solution');
            $ms[] = $t;
        }
        $expected = (2 ** $bits) / $rate * 1000;
        $rows[] = sprintf("tier %d  %2d bits  measured mean %8.0f ms (n=%d, min %.0f / max %.0f)   expected %8.0f ms", $tier, $bits, array_sum($ms) / count($ms), $n, min($ms), max($ms), $expected);
    }
    $expected3 = (2 ** 24) / $rate * 1000;
    if (defined('AB_TEST_FULL_TIERS') && AB_TEST_FULL_TIERS) {
        $tok = $token();
        [$counter, $t] = Tools::solve($tok, 24);
        T::ok(PowWork::meets(PowHashes::get('sha256'), $tok, (string)$counter, 24));
        $rows[] = sprintf("tier 3  24 bits  measured      %8.0f ms (n=1)                              expected %8.0f ms", $t, $expected3);
    } else {
        $rows[] = sprintf("tier 3  24 bits  not solved (use --full-tiers)                                expected %8.0f ms", $expected3);
    }
    $rows[] = sprintf("solver hash rate on this machine: %.2f MH/s (Node/V8).  A mid-range phone is typically 3-8x slower:", $rate / 1e6);
    $rows[] = sprintf("  => tier 0 ~ %.1f-%.1f s, tier 1 ~ %.1f-%.1f s, tier 2 ~ %.0f-%.0f s, tier 3 ~ %.0f-%.0f s (estimates, not measurements)",
        (2 ** 18) / $rate * 3, (2 ** 18) / $rate * 8, (2 ** 20) / $rate * 3, (2 ** 20) / $rate * 8, (2 ** 22) / $rate * 3, (2 ** 22) / $rate * 8, $expected3 / 1000 * 3, $expected3 / 1000 * 8);
    T::$report['Solve time per tier'] = implode("\n", $rows);
    // tier 0 must be comfortably interactive even on a slow machine
    T::ok((2 ** 18) / $rate < 2.0, 'tier-0 expected solve time < 2 s on this machine');
});
