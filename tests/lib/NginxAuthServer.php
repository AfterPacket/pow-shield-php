<?php
declare(strict_types=1);

require_once __DIR__ . '/Loopback.php';
require_once __DIR__ . '/NginxServer.php';

/**
 * nginx `auth_request` layouts against a real nginx + php-cgi on loopback:
 *
 *   'shipped'   the SHIPPED example (nginx/sites-available/example.com-auth-request.conf.example: public tier 1 with auth_request + proxy_pass, loopback tier 2
 *               with the files and php-fpm) after the same text substitutions install.sh does
 *   'replica'   a sanitised production vhost (CloudPanel + Varnish-style) with the edits we recommend for it: tests/site/nginx-two-tier.conf.tpl
 *
 * php-cgi is started WITHOUT auto_prepend_file: in this layout nginx asks /__ab/pow-check.php about every request.
 * The settings reach PHP through the shipped snippet nginx/snippets/ab_pow_env.conf.example (+ the test's own fastcgi_param lines).
 */
final class NginxAuthServer
{
    public int $port;
    public string $dir;
    public string $logDir;
    public string $docroot;
    private ?string $nginx;
    private $nginxProc = null;
    private $phpProc = null;

    /** @param array<string,string> $params extra fastcgi_param AB_* values */
    public function __construct(string $layout = 'shipped', array $params = [])
    {
        $bins = NginxServer::binaries();
        if ($bins === null) {
            throw new RuntimeException('nginx / php-cgi not available');
        }
        [$this->nginx, $cgi] = $bins;
        $root = dirname(__DIR__, 2);
        $this->dir = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'abauth_' . bin2hex(random_bytes(5));
        $this->logDir = $this->dir . DIRECTORY_SEPARATOR . 'ablog';
        $this->docroot = $this->dir . '/docroot';
        $conf = $this->dir . '/conf';
        foreach ([$this->dir . '/logs', $this->dir . '/temp', $conf, $this->docroot, $this->dir . '/state'] as $d) {
            @mkdir($d, 0700, true);
        }
        Loopback::assert('127.0.0.1');
        $this->site($root);

        $fcgiParams = dirname($this->nginx) . '/conf/fastcgi_params';
        if (is_file($fcgiParams)) {
            copy($fcgiParams, $conf . '/fastcgi_params');
        } else {
            file_put_contents($conf . '/fastcgi_params', "fastcgi_param QUERY_STRING \$query_string;\nfastcgi_param REQUEST_METHOD \$request_method;\nfastcgi_param CONTENT_TYPE \$content_type;\nfastcgi_param CONTENT_LENGTH \$content_length;\nfastcgi_param SCRIPT_NAME \$fastcgi_script_name;\nfastcgi_param REQUEST_URI \$request_uri;\nfastcgi_param DOCUMENT_URI \$document_uri;\nfastcgi_param DOCUMENT_ROOT \$document_root;\nfastcgi_param SERVER_PROTOCOL \$server_protocol;\nfastcgi_param REMOTE_ADDR \$remote_addr;\nfastcgi_param REMOTE_PORT \$remote_port;\nfastcgi_param SERVER_ADDR \$server_addr;\nfastcgi_param SERVER_PORT \$server_port;\nfastcgi_param SERVER_NAME \$server_name;\n");
        }
        $this->port = self::freePort();
        $backend = self::freePort();
        $phpPort = self::freePort();

        // ---- secret + the SHIPPED env snippet, transformed ----
        file_put_contents($this->dir . '/ab_pow_secret.conf', 'fastcgi_param AB_POW_SECRET "' . T::$secret . "\";\n");
        $env = (string)file_get_contents($root . '/nginx/snippets/ab_pow_env.conf.example');
        $env = str_replace('include /etc/nginx/ab_pow_secret.conf;', 'include ' . self::fwd($this->dir) . '/ab_pow_secret.conf;', $env);
        $env = str_replace('"/var/lib/ab_pow"', '"' . self::fwd($this->dir . '/state') . '"', $env);
        $p = array_merge([
            'AB_LOG_DIR' => self::fwd($this->logDir), 'AB_LOG_LEVEL' => 'all', 'AB_BITS_MIN' => '6', 'AB_BITS_T0' => '8', 'AB_BITS_T1' => '9',
            'AB_BITS_T2' => '10', 'AB_BITS_T3' => '12', 'AB_VERIFY_RATE' => '1000', 'AB_COOKIE_SECURE' => '1',
        ], $params);
        foreach ($p as $k => $v) {
            $env .= 'fastcgi_param ' . $k . ' "' . $v . "\";\n";
        }
        file_put_contents($this->dir . '/ab_pow_env.conf', $env);

        // ---- server blocks ----
        if ($layout === 'shipped') {
            $servers = $this->shippedLayout($root, $phpPort, $backend, $conf);
        } else {
            $servers = strtr((string)file_get_contents($root . '/tests/site/nginx-two-tier.conf.tpl'), [
                '@PORT@' => (string)$this->port, '@BACKEND_PORT@' => (string)$backend, '@PHP_PORT@' => (string)$phpPort,
                '@ROOT@' => self::fwd($this->docroot), '@ENV@' => self::fwd($this->dir) . '/ab_pow_env.conf',
                '@FASTCGI@' => self::fwd($conf) . '/fastcgi_params', '@LOGDIR@' => self::fwd($this->dir . '/logs'),
            ]);
        }
        $d = self::fwd($this->dir);
        $mime = dirname($this->nginx) . '/conf/mime.types';
        file_put_contents($conf . '/nginx.conf', "worker_processes 1;\nerror_log $d/logs/error.log info;\npid $d/logs/nginx.pid;\n"
            . "events { worker_connections 256; }\nhttp {\n  access_log off;\n  default_type application/octet-stream;\n"
            . (is_file($mime) ? '  include ' . self::fwd($mime) . ";\n" : '')
            . "  client_body_temp_path $d/temp/body; fastcgi_temp_path $d/temp/fcgi;\n  proxy_temp_path $d/temp/proxy; uwsgi_temp_path $d/temp/uwsgi; scgi_temp_path $d/temp/scgi;\n"
            . $servers . "\n}\n");

        $penv = array_merge(getenv(), ['PHP_FCGI_MAX_REQUESTS' => '100000', 'PHP_FCGI_CHILDREN' => '0']);
        $this->phpProc = proc_open([$cgi, '-b', '127.0.0.1:' . $phpPort, '-d', 'display_errors=0', '-d', 'error_log=' . $this->dir . '/logs/php.log'],
            [0 => ['pipe', 'r'], 1 => ['file', $this->dir . '/logs/php-out.log', 'a'], 2 => ['file', $this->dir . '/logs/php-out.log', 'a']], $pp, $this->docroot, $penv);
        $this->nginxProc = proc_open([$this->nginx, '-p', $this->dir . '/', '-c', $conf . '/nginx.conf'],
            [0 => ['pipe', 'r'], 1 => ['file', $this->dir . '/logs/out.log', 'a'], 2 => ['file', $this->dir . '/logs/out.log', 'a']], $np);
        if (!Ready::http($this->port, '/__ab/solver.js', 80, 200)) {
            throw new RuntimeException('nginx (auth_request layout) did not start: ' . @file_get_contents($this->dir . '/logs/out.log') . @file_get_contents($this->dir . '/logs/error.log'));
        }
    }

    /** The document root: the new __ab, the demo app and a few static / exempt paths. */
    private function site(string $root): void
    {
        self::copyDir($root . '/__ab', $this->docroot . '/__ab');
        copy($root . '/tests/site/index.php', $this->docroot . '/index.php');
        file_put_contents($this->docroot . '/index.html', '<!doctype html><title>static</title>STATIC-INDEX');
        file_put_contents($this->docroot . '/resume.html', '<!doctype html><title>resume</title>STATIC-RESUME-OK');
        file_put_contents($this->docroot . '/download.pdf', "%PDF-1.4 STATIC-PDF-OK");
        @mkdir($this->docroot . '/status', 0700, true);
        file_put_contents($this->docroot . '/status/index.php', '<?php echo "STATUS-OK";');
        @mkdir($this->docroot . '/api', 0700, true);
        file_put_contents($this->docroot . '/api/ping.php', '<?php echo "API-OK method=" . $_SERVER["REQUEST_METHOD"];');
        @mkdir($this->docroot . '/assets', 0700, true);
        file_put_contents($this->docroot . '/assets/site.css', 'body{color:#111}/* STATIC-CSS-OK */');
        @mkdir($this->docroot . '/.well-known/acme-challenge', 0700, true);
        file_put_contents($this->docroot . '/.well-known/acme-challenge/token', 'ACME-OK');
    }

    /** The SHIPPED two-tier example (tier 1 + loopback tier 2), transformed by text substitution only. */
    private function shippedLayout(string $root, int $phpPort, int $backend, string $conf): string
    {
        $vhost = (string)file_get_contents($root . '/nginx/sites-available/example.com-auth-request.conf.example');
        $parts = preg_split('/\nserver \{\n/', $vhost);          // [comments, port 80, tier 1, tier 2]
        $tier1 = "server {\n" . $parts[2];
        $tier2 = "server {\n" . $parts[3];
        $tier1 = preg_replace('/^\s*listen (\[::\]:)?443 ssl;\s*$/m', '', $tier1);
        $tier1 = preg_replace('/^\s*http2 on;.*$/m', '    listen 127.0.0.1:' . $this->port . ";\n    set_real_ip_from 127.0.0.1;\n    real_ip_header CF-Connecting-IP;\n    real_ip_recursive off;", $tier1);
        $tier1 = preg_replace('/^\s*ssl_[a-z_]+\s+[^;]*;\s*$/m', '', $tier1);
        $tier2 = str_replace('listen 127.0.0.1:8080;', 'listen 127.0.0.1:' . $backend . ';', $tier2);
        $out = '';
        foreach ([$tier1, $tier2] as $block) {
            $block = str_replace('http://127.0.0.1:8080', 'http://127.0.0.1:' . $backend, $block);
            $block = str_replace('root  /var/www/example.com/public;', 'root ' . self::fwd($this->docroot) . ';', $block);
            $block = str_replace('fastcgi_pass unix:/run/php/php-fpm-example.sock;', 'fastcgi_pass 127.0.0.1:' . $phpPort . ';', $block);
            $block = str_replace('include snippets/ab_pow_env.conf;', 'include ' . self::fwd($this->dir) . '/ab_pow_env.conf;', $block);
            $block = str_replace('include fastcgi_params;', 'include ' . self::fwd($conf) . '/fastcgi_params;', $block);
            $out .= $block . "\n";
        }
        return $out;
    }

    /** Syntax-check the generated configuration with `nginx -t`. @return array{0:bool,1:string} */
    public function syntaxCheck(): array
    {
        $out = [];
        $rc = 0;
        exec('"' . $this->nginx . '" -t -p ' . escapeshellarg($this->dir . '/') . ' -c ' . escapeshellarg($this->dir . '/conf/nginx.conf') . ' 2>&1', $out, $rc);
        return [$rc === 0, implode("\n", $out)];
    }

    /** @return list<array<string,mixed>> */
    public function log(): array
    {
        return PowLog::readDay($this->logDir);
    }

    /** @return list<array<string,mixed>> */
    public function logWhy(string $why): array
    {
        return array_values(array_filter($this->log(), static fn($r) => ($r['why'] ?? '') === $why));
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
