<?php
declare(strict_types=1);

T::suite('JS solver (node)');

function t_node(): ?string
{
    $out = [];
    @exec((DIRECTORY_SEPARATOR === '\\' ? 'where node 2>NUL' : 'command -v node 2>/dev/null'), $out);
    return $out[0] ?? null;
}

T::test('browser solver == server rule: SHA-256 cross-check at every block boundary + solutions verify in PHP', function () {
    $node = t_node();
    if ($node === null) {
        T::skip('node not found');
    }
    $out = [];
    $rc = 0;
    exec('"' . $node . '" ' . escapeshellarg(__DIR__ . '/../js/solver-check.js') . ' 2>&1', $out, $rc);
    $j = json_decode(implode("\n", $out), true);
    T::ok(is_array($j), 'node output: ' . implode("\n", $out));
    T::eq(0, $j['digestMismatches'], 'JS SHA-256 identical to hash() for all prefix/counter lengths');
    foreach ($j['solutions'] as $s) {
        T::ok(PowWork::meets(PowHashes::get('sha256'), $s['token'], (string)$s['counter'], $s['bits']), 'PHP accepts the JS solution for ' . $s['bits'] . ' bits');
    }
});
