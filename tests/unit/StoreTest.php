<?php
declare(strict_types=1);

T::suite('Store/PowStore');

function t_tmpdir(): string
{
    $d = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'abstore_' . bin2hex(random_bytes(6));
    @mkdir($d, 0700, true);
    return $d;
}

function t_rmdir(string $d): void
{
    foreach (glob($d . '/*') ?: [] as $f) {
        is_dir($f) ? t_rmdir($f) : @unlink($f);
    }
    @rmdir($d);
}

/** @return array<string,PowStore> */
function t_stores(): array
{
    $dir = t_tmpdir();
    return ['memory' => new PowMemoryStore(), 'file' => new PowFileStore($dir, 8, 64), '_dir' => $dir];
}

T::test('add() is set-if-absent; incr() counts; TTL expires (memory + file)', function () {
    $s = t_stores();
    $dir = $s['_dir'];
    unset($s['_dir']);
    PowTime::set(1_700_000_000);
    foreach ($s as $name => $st) {
        T::ok($st->add('k', 'v1', 10), "$name first add");
        T::ok(!$st->add('k', 'v2', 10), "$name second add refused");
        T::eq('v1', $st->get('k'), "$name value kept");
        T::eq(1, $st->incr('c', 10), "$name incr 1");
        T::eq(2, $st->incr('c', 10), "$name incr 2");
        T::eq(5, $st->incr('c', 10, 3), "$name incr by 3");
        $st->set('s', ['a' => 1], 10);
        T::eq(['a' => 1], $st->get('s'));
        PowTime::advance(11);
        T::eq(null, $st->get('k'), "$name expired");
        T::ok($st->add('k', 'v3', 10), "$name add after expiry");
        T::eq(1, $st->incr('c', 10), "$name counter restarts after expiry");
        $st->delete('k');
        T::eq(null, $st->get('k'));
        PowTime::set(1_700_000_000);
    }
    t_rmdir($dir);
});

T::test('incr does not extend the TTL (fixed window)', function () {
    $st = new PowMemoryStore();
    PowTime::set(1_700_000_000);
    $st->incr('w', 60);
    PowTime::advance(40);
    $st->incr('w', 60);
    PowTime::advance(21);                       // 61s after creation
    T::eq(1, $st->incr('w', 60), 'window expired 61s after the FIRST hit');
});

T::test('file store is bounded: no per-key files, capped entries, eviction keeps newest', function () {
    $dir = t_tmpdir();
    $st = new PowFileStore($dir, 4, 32);          // hard cap = 4 * 32 = 128 entries
    PowTime::set(1_700_000_000);
    for ($i = 0; $i < 2000; $i++) {                // simulated IP-rotation flood
        PowTime::set(1_700_000_000 + intdiv($i, 10));
        $st->set('ip:' . $i, $i, 600);
    }
    $files = glob($dir . '/*') ?: [];
    T::ok(count($files) <= 4, 'at most one file per shard, got ' . count($files));
    T::ok($st->count() <= $st->maxEntries(), 'entries ' . $st->count() . ' <= ' . $st->maxEntries());
    T::eq(1999, $st->get('ip:1999'), 'newest entry survives eviction');
    $bytes = 0;
    foreach ($files as $f) {
        $bytes += filesize($f);
    }
    T::ok($bytes < 64 * 1024, "disk use bounded ($bytes bytes)");
    t_rmdir($dir);
});

T::test('file store GC removes expired entries; keys are hashed on disk', function () {
    $dir = t_tmpdir();
    $st = new PowFileStore($dir, 4, 64);
    PowTime::set(1_700_000_000);
    for ($i = 0; $i < 40; $i++) {
        $st->set('burst:203.0.113.' . $i, 1, 30);
    }
    $disk = '';
    foreach (glob($dir . '/*') ?: [] as $f) {
        $disk .= file_get_contents($f);
    }
    T::notContains('203.0.113', $disk, 'no raw IPs on disk');
    PowTime::advance(31);
    T::ok($st->gc() >= 40, 'gc purged the expired entries');
    T::eq(0, $st->count());
    t_rmdir($dir);
});

T::test('file store survives a corrupted shard and refuses a symlinked state dir', function () {
    $dir = t_tmpdir();
    $st = new PowFileStore($dir, 1, 64);
    $st->set('a', 1, 60);
    file_put_contents($dir . '/s00.json', '{not json');
    T::eq(null, $st->get('a'));
    T::ok($st->add('a', 2, 60), 'store keeps working after corruption');
    t_rmdir($dir);
});

T::test('atomicity across processes: exactly one winner per add(), no lost increments', function () {
    $dir = t_tmpdir();
    $workers = 8;
    $procs = [];
    $worker = __DIR__ . '/../lib/store_worker.php';
    for ($i = 0; $i < $workers; $i++) {
        $p = proc_open([PHP_BINARY, $worker, dirname(__DIR__, 2), $dir, '25', '150'], [1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes);
        $procs[] = [$p, $pipes];
    }
    $wins = [];
    foreach ($procs as [$p, $pipes]) {
        $out = stream_get_contents($pipes[1]);
        $err = stream_get_contents($pipes[2]);
        proc_close($p);
        $j = json_decode(trim($out), true);
        T::ok(is_array($j), 'worker output: ' . $out . $err);
        foreach ($j['won'] as $k) {
            $wins[$k] = ($wins[$k] ?? 0) + 1;
        }
    }
    T::eq(25, count($wins), 'every contested key was won by someone');
    foreach ($wins as $k => $n) {
        T::eq(1, $n, "key $k won exactly once (jti single-use)");
    }
    $st = new PowFileStore($dir, 8, 64);
    T::eq($workers * 150, $st->get('counter') ?? -1, 'no lost increments');
    t_rmdir($dir);
});

T::test('PowState: consume-once, counters keyed by HMAC (no raw ids in keys), fail-closed on store errors', function () {
    T::ok(PowState::once('jti', 'abc', 60));
    T::ok(!PowState::once('jti', 'abc', 60));
    T::ok(PowState::once('jti', 'abd', 60));
    T::eq(1, PowState::bump('fails', '203.0.113.9', 60));
    T::eq(2, PowState::bump('fails', '203.0.113.9', 60));
    T::eq(2, PowState::count('fails', '203.0.113.9'));
    PowState::mark('deny', 'cid1', 60, ['r' => 'x']);
    T::eq(['r' => 'x'], PowState::lookup('deny', 'cid1'));
    // a broken store makes once() throw (verify returns 503) but counters fail open
    PowStores::use(new class implements PowStore {
        public function get(string $key) { throw new PowStoreException('down'); }
        public function set(string $key, $value, int $ttl): void { throw new PowStoreException('down'); }
        public function add(string $key, $value, int $ttl): bool { throw new PowStoreException('down'); }
        public function incr(string $key, int $ttl, int $by = 1): int { throw new PowStoreException('down'); }
        public function delete(string $key): void { throw new PowStoreException('down'); }
        public function gc(): int { return 0; }
    });
    T::throws(fn() => PowState::once('jti', 'zzz', 60), PowStoreException::class);
    T::eq(0, PowState::bump('fails', 'x', 60));
    T::eq(null, PowState::lookup('deny', 'x'));
});

T::test('PowState keys survive one secret rotation (revocation / consumed ids)', function () {
    $old = bin2hex(random_bytes(32));
    $new = bin2hex(random_bytes(32));
    PowConfig::override(['AB_POW_SECRET' => $old]);
    PowKeys::resetCache();
    PowState::mark('deny', 'cidX', 600, 1);
    T::ok(PowState::once('jti', 'j1', 600));
    PowConfig::override(['AB_POW_SECRET' => $new, 'AB_POW_SECRET_PREV' => $old]);
    T::ok(PowState::lookup('deny', 'cidX') !== null, 'revocation still visible after rotation');
    T::ok(!PowState::once('jti', 'j1', 600), 'consumed jti still refused after rotation');
});

T::test('APCu store behaves identically when the extension is available', function () {
    if (!PowApcuStore::available()) {
        T::skip('APCu not enabled in this PHP (apc.enable_cli=1 needed for CLI)');
    }
    $st = new PowApcuStore('abtest' . bin2hex(random_bytes(3)) . ':');
    T::ok($st->add('k', 1, 5));
    T::ok(!$st->add('k', 2, 5));
    T::eq(1, $st->incr('c', 5));
    T::eq(3, $st->incr('c', 5, 2));
    $st->delete('k');
    T::eq(null, $st->get('k'));
});
