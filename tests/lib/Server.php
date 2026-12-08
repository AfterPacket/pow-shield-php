<?php
declare(strict_types=1);

require_once __DIR__ . '/Loopback.php';

/**
 * Spawns `php -S 127.0.0.1:<port>` with the gate loaded through auto_prepend_file
 * (exactly how it is deployed under php-fpm / mod_php).  Bound to loopback only.
 */
final class Server
{
    public int $port;
    public string $stateDir;
    public string $logDir;
    public string $docroot = '';
    /** @var resource|null */
    private $proc = null;

    /** @param array<string,string> $env */
    public function __construct(array $env = [], ?string $root = null)
    {
        $root = $root ?? dirname(__DIR__, 2);
        $this->stateDir = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'abtest_' . bin2hex(random_bytes(6));
        $this->logDir = $this->stateDir . DIRECTORY_SEPARATOR . 'log';
        @mkdir($this->stateDir, 0700, true);
        $this->port = self::freePort();
        Loopback::assert('127.0.0.1');
        $base = [
            'AB_POW_SECRET' => T::$secret,
            'AB_STATE_DIR' => $this->stateDir,
            'AB_LOG_DIR' => $this->logDir,
            'AB_LOG_LEVEL' => 'all',
            'AB_TRUSTED_PROXIES' => '127.0.0.1',
            'AB_REALIP_HEADER' => 'CF-Connecting-IP',
            'AB_STORE' => 'file',
            // small difficulty so the suite is fast; real tiers are exercised in the timing tests
            'AB_BITS_MIN' => '6', 'AB_BITS_T0' => '8', 'AB_BITS_T1' => '9', 'AB_BITS_T2' => '10', 'AB_BITS_T3' => '12',
            'AB_BITS_MOBILE' => '8', 'AB_BITS_PRIVACY' => '8',
            'AB_VERIFY_RATE' => '1000',
        ];
        // Deployed layout: <docroot>/index.php (the "app") and <docroot>/__ab/ (copied, like install.sh does)
        $this->docroot = $this->stateDir . DIRECTORY_SEPARATOR . 'docroot';
        @mkdir($this->docroot, 0700, true);
        copy($root . '/tests/site/index.php', $this->docroot . '/index.php');
        copy($root . '/tests/site/router.php', $this->docroot . '/router.php');
        self::copyDir($root . '/__ab', $this->docroot . '/__ab');
        self::copyDir($root . '/examples', $this->docroot . '/examples');
        $envAll = array_merge(getenv(), $base, $env);
        $cmd = [
            PHP_BINARY, '-S', '127.0.0.1:' . $this->port,
            '-d', 'auto_prepend_file=' . $this->docroot . '/__ab/gate.php',
            '-d', 'display_errors=1',
            '-t', $this->docroot,
            $this->docroot . '/router.php',
        ];
        $log = $this->stateDir . DIRECTORY_SEPARATOR . 'server.log';
        $spec = [0 => ['pipe', 'r'], 1 => ['file', $log, 'a'], 2 => ['file', $log, 'a']];
        $this->proc = proc_open($cmd, $spec, $pipes, $this->docroot, $envAll);
        if (!is_resource($this->proc)) {
            throw new RuntimeException('cannot start php -S');
        }
        if (Ready::http($this->port)) {
            return;
        }
        throw new RuntimeException('server did not start; see ' . $log);
    }

    private static function copyDir(string $from, string $to): void
    {
        @mkdir($to, 0700, true);
        foreach (scandir($from) ?: [] as $f) {
            if ($f === '.' || $f === '..') {
                continue;
            }
            is_dir("$from/$f") ? self::copyDir("$from/$f", "$to/$f") : copy("$from/$f", "$to/$f");
        }
    }

    private static function freePort(): int
    {
        $s = stream_socket_server('tcp://127.0.0.1:0', $en, $es);
        $name = stream_socket_get_name($s, false);
        fclose($s);
        return (int)substr($name, strrpos($name, ':') + 1);
    }

    /** @return list<array<string,mixed>> decision-log records written by the server */
    public function log(): array
    {
        return PowLog::readDay($this->logDir);
    }

    /** @return list<array<string,mixed>> */
    public function logWhy(string $why): array
    {
        return array_values(array_filter($this->log(), static fn($r) => ($r['why'] ?? '') === $why));
    }

    public function stop(): void
    {
        if (is_resource($this->proc)) {
            $st = proc_get_status($this->proc);
            if (!empty($st['pid']) && DIRECTORY_SEPARATOR === '\\') {
                @exec('taskkill /F /T /PID ' . (int)$st['pid'] . ' >NUL 2>&1');
            }
            @proc_terminate($this->proc);
            @proc_close($this->proc);
            $this->proc = null;
        }
    }

    public function __destruct()
    {
        $this->stop();
    }
}
