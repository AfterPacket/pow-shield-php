# Test fixture: a CloudPanel-style TWO-TIER layout with nginx `auth_request` (a real production vhost, sanitised: no TLS, no Varnish,
# loopback ports, test paths).  Tier 1 (frontend) asks pow-check.php about every request and proxies to tier 2 (backend, which serves the
# files and talks to PHP-FPM).  This is the layout the auth_request mode of pow-shield-php was built for; the fixture exists so the
# exact edits we recommend for it are exercised against a real nginx.  Placeholders: @PORT@ @BACKEND_PORT@ @PHP_PORT@ @ROOT@ @ENV@ @FASTCGI@ @LOGDIR@
#
# The two edits that the upgrade needs on top of the old (pre-3.0) vhost:
#   (1) `include @ENV@;`  in the three locations that run a /__ab script (secret + state dir + settings reach PHP)
#   (2) `location = /__ab/solver.js`  (the browser solver is a static file the 3.0 challenge page loads)

server {
  listen 127.0.0.1:@PORT@;
  server_name lassiter.example;
  root @ROOT@;

  error_log @LOGDIR@/frontend-error.log;

  index index.php index.html;

  # Internal signed-cookie validation.
    location = /__ab/pow-check.php {
        internal;

        include @FASTCGI@;
        fastcgi_param SCRIPT_FILENAME $document_root/__ab/pow-check.php;
        fastcgi_param HTTPS on;
        fastcgi_param SERVER_PORT 443;
        fastcgi_param HTTP_X_ORIGINAL_METHOD $request_method;

        fastcgi_pass_request_body off;
        fastcgi_param CONTENT_LENGTH "";

        fastcgi_pass 127.0.0.1:@PHP_PORT@;
        include @ENV@;
        fastcgi_param PHP_VALUE "
 error_log=@LOGDIR@/php-error.log;
 memory_limit=256M;
 max_execution_time=60;
 date.timezone=UTC;
 display_errors=off;";
    }

    # Challenge and verifier: direct to PHP, never through Varnish.
    location ~ ^/__ab/(pow|pow-verify)\.php$ {
        include @FASTCGI@;
        fastcgi_param SCRIPT_FILENAME $document_root$fastcgi_script_name;
        fastcgi_param HTTPS on;
        fastcgi_param SERVER_PORT 443;

        try_files $uri =404;
        fastcgi_pass 127.0.0.1:@PHP_PORT@;
        include @ENV@;
        fastcgi_param PHP_VALUE "
 error_log=@LOGDIR@/php-error.log;
 memory_limit=256M;
 max_execution_time=60;
 date.timezone=UTC;
 display_errors=off;";

        add_header Cache-Control "no-store" always;
    }

    # The 3.0 challenge page loads its Web Worker from here.
    location = /__ab/solver.js {
        add_header Cache-Control "public, max-age=3600";
        try_files $uri =404;
    }

    # Do not expose other files in this directory.
    # Keep this AFTER the allowed PoW PHP location above.
    location /__ab/ {
        return 404;
    }

    # Keep authentication/dashboard and JSON feeds outside the challenge.
    location ~ ^/(status|api)(/|$) {
        proxy_pass http://127.0.0.1:@BACKEND_PORT@;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-Proto https;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;

        proxy_cache off;
        add_header Cache-Control "no-store" always;
    }

    # Serve the challenge without redirect/query-string encoding problems.
    # After successful completion, this version returns the visitor home.
    location @pow_challenge {
        include @FASTCGI@;
        fastcgi_param SCRIPT_FILENAME $document_root/__ab/pow.php;
        fastcgi_param SCRIPT_NAME /__ab/pow.php;
        fastcgi_param QUERY_STRING "next=/";
        fastcgi_param HTTPS on;
        fastcgi_param SERVER_PORT 443;

        fastcgi_pass 127.0.0.1:@PHP_PORT@;
        include @ENV@;
        fastcgi_param PHP_VALUE "
 error_log=@LOGDIR@/php-error.log;
 memory_limit=256M;
 max_execution_time=60;
 date.timezone=UTC;
 display_errors=off;";

        add_header Cache-Control "no-store" always;
    }

   location ~ /.well-known {
     auth_basic off;
     allow all;
   }

   # SECURITY: Block data and includes directories (NOT install - needed for setup)
   location ~* ^/blog/(data|includes)/ {
     deny all;
   }

   # SECURITY: Block sensitive file types
   location ~* \.(bak|old|tmp|log|swp)$ {
     deny all;
   }

   # SECURITY: Block config files
   location ~* /blog/includes/config\.php$ {
     deny all;
   }

   # Pretty URL rewrites
     # (production: include /etc/nginx/cloudflare/ips;  - the Cloudflare ranges + real_ip_header CF-Connecting-IP)
     set_real_ip_from 127.0.0.1;
     real_ip_header CF-Connecting-IP;
     real_ip_recursive off;

   if ($http_cf_connecting_ip ~ "^(45.148.10.62)$") {
     return 403;
   }
   rewrite ^/blog/post/(.+)$ /blog/post.php?slug=$1 last;
   rewrite ^/blog/category/(.+)$ /blog/index.php?category=$1 last;

   location / {
    auth_request /__ab/pow-check.php;
    error_page 401 = @pow_challenge;
     proxy_pass http://127.0.0.1:@BACKEND_PORT@;
     proxy_set_header Host $host;
     proxy_set_header X-Forwarded-Host $host;
     proxy_set_header X-Real-IP $remote_addr;
     proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
     proxy_hide_header X-Varnish;
     proxy_redirect off;
     proxy_max_temp_file_size 0;
     proxy_connect_timeout      720;
     proxy_send_timeout         720;
     proxy_read_timeout         720;
     proxy_buffer_size          128k;
     proxy_buffers              4 256k;
     proxy_busy_buffers_size    256k;
     proxy_temp_file_write_size 256k;
   }

   location ~* ^.+\.(css|js|jpg|jpeg|gif|png|ico|gz|svg|svgz|ttf|otf|woff|woff2|eot|mp4|ogg|ogv|webm|webp|zip|swf|map|mjs)$ {
     add_header Access-Control-Allow-Origin "*";
     expires max;
     access_log off;
   }

   location ~ /\.(ht|svn|git) {
     deny all;
   }

   if (-f $request_filename) {
     break;
   }
}

server {
  listen 127.0.0.1:@BACKEND_PORT@;
  server_name lassiter.example;
  root @ROOT@;

  index index.php index.html;

  # Pretty URL rewrites (backend PHP-FPM)
  rewrite ^/blog/post/(.+)$ /blog/post.php?slug=$1 last;

  location / {
    try_files $uri $uri/ /index.php?$args;
  }

  location ~ \.php$ {
    include @FASTCGI@;
    fastcgi_intercept_errors on;
    fastcgi_index index.php;
    fastcgi_param SCRIPT_FILENAME $document_root$fastcgi_script_name;
    try_files $uri =404;
    fastcgi_read_timeout 3600;
    fastcgi_send_timeout 3600;
    fastcgi_param HTTPS "on";
    fastcgi_param SERVER_PORT 443;
    fastcgi_pass 127.0.0.1:@PHP_PORT@;
    fastcgi_param PHP_VALUE "
 error_log=@LOGDIR@/php-error.log;
 memory_limit=256M;
 max_execution_time=60;
 date.timezone=UTC;
 display_errors=off;";
  }

  # Block sensitive directories
  location ~* ^/blog/(data|includes)/ {
    deny all;
  }

  if (-f $request_filename) {
    break;
  }
}
