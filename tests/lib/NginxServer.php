<?php
declare(strict_types=1);

require_once __DIR__ . '/Loopback.php';

/**
 * Runs the SHIPPED nginx examples (nginx/conf.d/ab_pow.conf.example, nginx/snippets/ab_pow_php.conf.example,
 * nginx/sites-available/example.com.conf.example) against a real nginx + php-cgi pair on loopback.
 * The example files are transformed by text substitution only (ports, paths, TLS lines removed), the way install.sh does.
 *
 * php-cgi stands in for php-fpm (same FastCGI protocol).  php-cgi has no PHP_VALUE support (an FPM feature), so the
 * gate is injected with `-d auto_prepend_file=` on its command line; everything else is the shipped nginx glue.
 */
final class NginxServer
{
    public int $port;
    public string $dir;
    public string $logDir;
    private ?string $nginx;
    private $nginxProc = null;
    private $phpProc = null;

    public static function binaries(): ?array
    {
        $nginx = getenv('AB_TEST_NGINX') ?: null;
        if ($nginx === null || $nginx === false) {
            $out = [];
            @exec((DIRECTORY_SEPARATOR === '\\' ? 'where nginx 2>NUL' : 'command -v nginx 2>/dev/null'), $out);
            $nginx = $out[0] ?? null;
        }
        $cgi = null;
        foreach ([dirname(PHP_BINARY) . DIRECTORY_SEPARATOR . 'php-cgi.exe', dirname(PHP_BINARY) . DIRECTORY_SEPARATOR . 'php-cgi', '/usr/bin/php-cgi'] as $c) {
            if (is_file($c)) {
                $cgi = $c;
                break;
            }
        }
        return ($nginx && is_file($nginx) && $cgi) ? [$nginx, $cgi] : null;
    }

    /** @param array<string,string> $params extra fastcgi_param AB_* values */
    public function __construct(array $params = [], ?string $root = null, bool $peerIsCloudflare = true)
    {
        $bins = self::binaries();
        if ($bins === null) {
            throw new RuntimeException('nginx / php-cgi not available');
        }
        [$this->nginx, $cgi] = $bins;
        $root = $root ?? dirname(__DIR__, 2);
        $this->dir = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'abngx_' . bin2hex(random_bytes(5));
        $this->logDir = $this->dir . DIRECTORY_SEPARATOR . 'ablog';
        $docroot = $this->dir . '/docroot';
        $conf = $this->dir . '/conf';
        foreach ([$this->dir . '/logs', $this->dir . '/temp', $conf, $docroot, $this->dir . '/state'] as $d) {
            @mkdir($d, 0700, true);
        }
        copy($root . '/tests/site/index.php', $docroot . '/index.php');
        self::copyDir($root . '/__ab', $docroot . '/__ab');
        $fcgiParams = dirname($this->nginx) . '/conf/fastcgi_params';
        if (is_file($fcgiParams)) {
            copy($fcgiParams, $conf . '/fastcgi_params');
        } else {
            file_put_contents($conf . '/fastcgi_params', "fastcgi_param QUERY_STRING \$query_string;\nfastcgi_param REQUEST_METHOD \$request_method;\nfastcgi_param CONTENT_TYPE \$content_type;\nfastcgi_param CONTENT_LENGTH \$content_length;\nfastcgi_param SCRIPT_NAME \$fastcgi_script_name;\nfastcgi_param REQUEST_URI \$request_uri;\nfastcgi_param DOCUMENT_URI \$document_uri;\nfastcgi_param DOCUMENT_ROOT \$document_root;\nfastcgi_param SERVER_PROTOCOL \$server_protocol;\nfastcgi_param REMOTE_ADDR \$remote_addr;\nfastcgi_param REMOTE_PORT \$remote_port;\nfastcgi_param SERVER_ADDR \$server_addr;\nfastcgi_param SERVER_PORT \$server_port;\nfastcgi_param SERVER_NAME \$server_name;\nfastcgi_param REDIRECT_STATUS 200;\n");
        }
        $this->port = self::freePort();
        $phpPort = self::freePort();
        Loopback::assert('127.0.0.1');

        // --- shipped snippet, transformed ---
        $snippet = (string)file_get_contents($root . '/nginx/snippets/ab_pow_php.conf.example');
        $snippet = preg_replace('#^fastcgi_pass .*$#m', 'fastcgi_pass 127.0.0.1:' . $phpPort . ';', $snippet);
        $snippet = preg_replace('#^fastcgi_param PHP_VALUE .*$#m', '# (PHP_VALUE is FPM only; the harness passes -d auto_prepend_file to php-cgi)', $snippet);
        $snippet = str_replace('include /etc/nginx/ab_pow_secret.conf;', 'include ' . self::fwd($this->dir) . '/ab_pow_secret.conf;', $snippet);
        $snippet = str_replace('include      fastcgi_params;', 'include      ' . self::fwd($conf) . '/fastcgi_params;', $snippet);
        file_put_contents($this->dir . '/ab_pow_php.conf', $snippet);

        $p = array_merge([
            'AB_POW_SECRET' => T::$secret, 'AB_STATE_DIR' => self::fwd($this->dir . '/state'), 'AB_LOG_DIR' => self::fwd($this->logDir),
            'AB_LOG_LEVEL' => 'all', 'AB_STORE' => 'file', 'AB_BITS_MIN' => '6', 'AB_BITS_T0' => '8', 'AB_BITS_T1' => '9', 'AB_BITS_T2' => '10',
            'AB_BITS_T3' => '12', 'AB_VERIFY_RATE' => '1000', 'AB_EXCLUDE_PATHS' => '/status', 'AB_COOKIE_SECURE' => '1',
        ], $params);
        $sec = '';
        foreach ($p as $k => $v) {
            $sec .= 'fastcgi_param ' . $k . ' "' . $v . "\";\n";
        }
        file_put_contents($this->dir . '/ab_pow_secret.conf', $sec);

        // --- shipped http-context file, verbatim ---
        $httpCtx = (string)file_get_contents($root . '/nginx/conf.d/ab_pow.conf.example');
        // the geo list of Cloudflare peers: for the test the loopback peer plays "Cloudflare" (or nobody)
        $httpCtx = str_replace('/etc/nginx/cloudflare-peers.conf', self::fwd($this->dir) . '/cloudflare-peers.conf', $httpCtx);
        file_put_contents($this->dir . '/cloudflare-peers.conf', $peerIsCloudflare ? "127.0.0.1 1;\n" : "192.0.2.0/24 1;\n");

        // --- shipped real-ip file semantics: trust loopback as the "proxy" ---
        $realip = "real_ip_header CF-Connecting-IP;\nreal_ip_recursive off;\nset_real_ip_from 127.0.0.1;\n";

        // --- shipped vhost: take the HTTPS server block, drop TLS, bind loopback ---
        $vhost = (string)file_get_contents($root . '/nginx/sites-available/example.com.conf.example');
        $parts = preg_split('/\nserver \{\n/', $vhost);
        $block = "server {\n" . end($parts);
        $block = preg_replace('/^\s*listen (\[::\]:)?443 ssl;\s*$/m', '', $block);
        $block = preg_replace('/^\s*http2 on;.*$/m', '    listen 127.0.0.1:' . $this->port . ';', $block);
        $block = preg_replace('/^\s*ssl_[a-z_]+\s+[^;]*;\s*$/m', '', $block);
        $block = str_replace('root  /var/www/example.com/public;', 'root ' . self::fwd($docroot) . ';', $block);
        $block = str_replace('include snippets/ab_pow_php.conf;', 'include ' . self::fwd($this->dir) . '/ab_pow_php.conf;', $block);
        $this->block = $block;

        $nginxConf = "worker_processes 1;\nerror_log " . self::fwd($this->dir) . "/logs/error.log info;\npid " . self::fwd($this->dir) . "/logs/nginx.pid;\n"
            . "events { worker_connections 256; }\nhttp {\n  access_log off;\n  default_type application/octet-stream;\n"
            . "  client_body_temp_path " . self::fwd($this->dir) . "/temp/body; fastcgi_temp_path " . self::fwd($this->dir) . "/temp/fcgi;\n"
            . "  proxy_temp_path " . self::fwd($this->dir) . "/temp/proxy; uwsgi_temp_path " . self::fwd($this->dir) . "/temp/uwsgi; scgi_temp_path " . self::fwd($this->dir) . "/temp/scgi;\n"
            . $httpCtx . "\n" . $realip . "\n" . $block . "\n}\n";
        file_put_contents($conf . '/nginx.conf', $nginxConf);

        // php-cgi (FastCGI) with the gate prepended
        $env = array_merge(getenv(), ['PHP_FCGI_MAX_REQUESTS' => '100000', 'PHP_FCGI_CHILDREN' => '0']);
        $this->phpProc = proc_open(
            [$cgi, '-b', '127.0.0.1:' . $phpPort, '-d', 'auto_prepend_file=' . $docroot . '/__ab/gate.php', '-d', 'display_errors=1'],
            [0 => ['pipe', 'r'], 1 => ['file', $this->dir . '/logs/php.log', 'a'], 2 => ['file', $this->dir . '/logs/php.log', 'a']],
            $pp,
            $docroot,
            $env
        );
        $t = proc_open(
            [$this->nginx, '-p', $this->dir . '/', '-c', $conf . '/nginx.conf'],
            [0 => ['pipe', 'r'], 1 => ['file', $this->dir . '/logs/out.log', 'a'], 2 => ['file', $this->dir . '/logs/out.log', 'a']],
            $np
        );
        $this->nginxProc = $t;
        if (Ready::http($this->port, '/status/ready', 80, 200)) {      // goes through nginx AND php-cgi
            return;
        }
        throw new RuntimeException('nginx did not start: ' . @file_get_contents($this->dir . '/logs/out.log') . @file_get_contents($this->dir . '/logs/error.log'));
    }

    public string $block = '';

    /** Syntax-check the generated configuration with `nginx -t`. @return array{0:bool,1:string} */
    public static function syntaxCheck(string $confDir, string $prefix, string $nginx): array
    {
        $out = [];
        $rc = 0;
        exec('"' . $nginx . '" -t -p ' . escapeshellarg($prefix . '/') . ' -c ' . escapeshellarg($confDir . '/nginx.conf') . ' 2>&1', $out, $rc);
        return [$rc === 0, implode("\n", $out)];
    }

    public function log(): array
    {
        return PowLog::readDay($this->logDir);
    }

    private static function fwd(string $p): string
    {
        return str_replace('\\', '/', $p);
    }

    private static function copyDir(string $from, string $to): void
    {
        @mkdir($to, 0700, true);
        foreach (scandir($from) ?: [] as $f) {
            if ($f !== '.' && $f !== '..') {
                is_dir("$from/$f") ? self::copyDir("$from/$f", "$to/$f") : copy("$from/$f", "$to/$f");
            }
        }
    }

    private static function freePort(): int
    {
        $s = stream_socket_server('tcp://127.0.0.1:0', $en, $es);
        $name = stream_socket_get_name($s, false);
        fclose($s);
        return (int)substr($name, strrpos($name, ':') + 1);
    }

    public function stop(): void
    {
        foreach ([&$this->nginxProc, &$this->phpProc] as &$p) {
            if (is_resource($p)) {
                $st = proc_get_status($p);
                if (!empty($st['pid']) && DIRECTORY_SEPARATOR === '\\') {
                    @exec('taskkill /F /T /PID ' . (int)$st['pid'] . ' >NUL 2>&1');
                }
                @proc_terminate($p);
                @proc_close($p);
                $p = null;
            }
        }
        unset($p);
        if (DIRECTORY_SEPARATOR === '/' && is_file($this->dir . '/logs/nginx.pid')) {
            @exec('kill ' . (int)file_get_contents($this->dir . '/logs/nginx.pid') . ' 2>/dev/null');
        }
    }

    public function __destruct()
    {
        $this->stop();
    }
}
