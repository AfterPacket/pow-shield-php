#!/bin/bash
#
# pow-shield-php Installation Script
# https://github.com/AfterPacket/pow-shield-php
# Version: 3.0.0-main
#
# This script automates the installation and configuration of pow-shield-php
# with interactive prompts and safe deployment options.
#

set -euo pipefail

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m' # No Color

# Default values
DOMAIN=""
WEBROOT=""
SSL_CERT=""
SSL_KEY=""
ENABLE_SITE="no"
SKIP_MODSEC="no"
USE_LETSENCRYPT="no"
LETSENCRYPT_EMAIL=""
USE_DEFAULT_VHOST="no"
SERVER_KIND="auto"          # apache | nginx | auto
APACHE_ETC="${APACHE_ETC:-/etc/apache2}"   # overridable so the generators can be tested in a scratch dir
NGINX_ETC="${NGINX_ETC:-/etc/nginx}"
STATE_DIR="${AB_STATE_DIR:-/var/lib/ab_pow}"
INTERACTIVE=1

# Script directory
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# Functions
log_info() {
    echo -e "${BLUE}[INFO]${NC} $1"
}

log_success() {
    echo -e "${GREEN}[SUCCESS]${NC} $1"
}

log_warn() {
    echo -e "${YELLOW}[WARN]${NC} $1"
}

log_error() {
    echo -e "${RED}[ERROR]${NC} $1"
}

show_banner() {
    cat << "EOF"
╔═══════════════════════════════════════════════════════════╗
║                  pow-shield-php Installer                 ║
║           https://github.com/AfterPacket/pow-shield-php   ║
╚═══════════════════════════════════════════════════════════╝
EOF
    echo "                        Version: $(tr -d '[:space:]' < "$SCRIPT_DIR/VERSION" 2>/dev/null || echo unknown)"
}

usage() {
    cat << EOF
Usage: $0 [OPTIONS]

Interactive Installation Script for pow-shield-php

OPTIONS:
    -d, --domain DOMAIN         Domain name (e.g., example.com) [optional]
    -w, --webroot PATH          Web root directory path
    -c, --cert PATH             SSL certificate path (optional)
    -k, --key PATH              SSL key path (optional)
    -l, --letsencrypt EMAIL     Use Let's Encrypt with email
    -e, --enable                Enable site with a2ensite after install
    -s, --skip-modsec           Skip ModSecurity installation (Apache only; nginx uses limit_req)
    --server apache|nginx       Web server to configure (default: auto-detect, Apache if both/none)
    --default-vhost             Install to default Apache vhost (no domain needed)
    -n, --non-interactive       Run without prompts (requires all flags)
    -h, --help                  Show this help message

EXAMPLES:
    # Interactive mode (recommended)
    sudo ./install.sh

    # Install to default vhost (VPS with IP only)
    sudo ./install.sh --default-vhost -w /var/www/html

    # Non-interactive with existing SSL
    sudo ./install.sh -d example.com -w /var/www/html -c /path/to/cert.pem -k /path/to/key.pem -e

    # Non-interactive with Let's Encrypt
    sudo ./install.sh -d example.com -w /var/www/html -l admin@example.com -e

    # nginx + php-fpm instead of Apache
    sudo ./install.sh --server nginx -d example.com -w /var/www/html -l admin@example.com -e

    # Non-interactive without SSL (will be configured for HTTP redirect only)
    sudo ./install.sh -d example.com -w /var/www/html -n

EOF
}

check_root() {
    if [[ $EUID -ne 0 ]]; then
        log_error "This script must be run as root"
        exit 1
    fi
}

detect_server() {
    if [[ "$SERVER_KIND" != "auto" ]]; then
        return
    fi
    local have_apache=0 have_nginx=0
    command -v apache2 &> /dev/null && have_apache=1
    command -v nginx &> /dev/null && have_nginx=1
    if [[ $have_nginx -eq 1 && $have_apache -eq 0 ]]; then
        SERVER_KIND="nginx"
    elif [[ $have_nginx -eq 1 && $have_apache -eq 1 && $INTERACTIVE -eq 1 ]]; then
        read -p "Both Apache and nginx are installed. Configure which one? (apache/nginx) [apache]: " SERVER_KIND
        SERVER_KIND=${SERVER_KIND:-apache}
        [[ "$SERVER_KIND" == "nginx" ]] || SERVER_KIND="apache"
    else
        SERVER_KIND="apache"
    fi
    log_info "Web server: $SERVER_KIND"
}

check_dependencies() {
    log_info "Checking dependencies..."

    local missing_deps=()
    local pkg_deps=()

    if [[ "$SERVER_KIND" == "nginx" ]]; then
        if ! command -v nginx &> /dev/null; then
            missing_deps+=("nginx")
            pkg_deps+=("nginx")
        fi
        if ! command -v php &> /dev/null; then
            missing_deps+=("php")
            pkg_deps+=("php-cli")
        fi
        if ! ls /usr/sbin/php-fpm* &> /dev/null; then
            missing_deps+=("php-fpm")
            pkg_deps+=("php-fpm")
        fi
    else
        if ! command -v apache2 &> /dev/null; then
            missing_deps+=("apache2")
            pkg_deps+=("apache2")
        fi
        if ! command -v php &> /dev/null; then
            missing_deps+=("php")
            pkg_deps+=("php" "libapache2-mod-php")
        fi
    fi

    if ! command -v openssl &> /dev/null; then
        missing_deps+=("openssl")
        pkg_deps+=("openssl")
    fi

    if [[ ${#missing_deps[@]} -gt 0 ]]; then
        log_warn "Missing dependencies: ${missing_deps[*]}"

        if [[ $INTERACTIVE -eq 1 ]]; then
            read -p "Install missing dependencies now? (y/n) [y]: " install_deps
            install_deps=${install_deps:-y}

            if [[ "$install_deps" =~ ^[Yy]$ ]]; then
                log_info "Installing dependencies..."
                apt-get update
                apt-get install -y "${pkg_deps[@]}"
                log_success "Dependencies installed"
            else
                log_error "Cannot proceed without dependencies"
                exit 1
            fi
        else
            log_info "Auto-installing dependencies..."
            apt-get update
            apt-get install -y "${pkg_deps[@]}"
            log_success "Dependencies installed"
        fi
    else
        log_success "All dependencies found"
    fi
}

parse_args() {
    while [[ $# -gt 0 ]]; do
        case $1 in
            -d|--domain)
                DOMAIN="$2"
                shift 2
                ;;
            -w|--webroot)
                WEBROOT="$2"
                shift 2
                ;;
            -c|--cert)
                SSL_CERT="$2"
                shift 2
                ;;
            -k|--key)
                SSL_KEY="$2"
                shift 2
                ;;
            -l|--letsencrypt)
                USE_LETSENCRYPT="yes"
                LETSENCRYPT_EMAIL="$2"
                shift 2
                ;;
            -e|--enable)
                ENABLE_SITE="yes"
                shift
                ;;
            -s|--skip-modsec)
                SKIP_MODSEC="yes"
                shift
                ;;
            --default-vhost)
                USE_DEFAULT_VHOST="yes"
                shift
                ;;
            --server)
                SERVER_KIND="$2"
                if [[ "$SERVER_KIND" != "apache" && "$SERVER_KIND" != "nginx" ]]; then
                    log_error "--server must be apache or nginx"
                    exit 1
                fi
                shift 2
                ;;
            -n|--non-interactive)
                INTERACTIVE=0
                shift
                ;;
            -h|--help)
                usage
                exit 0
                ;;
            *)
                log_error "Unknown option: $1"
                usage
                exit 1
                ;;
        esac
    done
}

prompt_config() {
    if [[ $INTERACTIVE -eq 0 ]]; then
        # Validate required parameters in non-interactive mode
        if [[ "$USE_DEFAULT_VHOST" != "yes" ]] && [[ -z "$DOMAIN" ]] && [[ -z "$WEBROOT" ]]; then
            log_error "Non-interactive mode requires --domain and --webroot OR --default-vhost"
            usage
            exit 1
        fi
        if [[ -z "$WEBROOT" ]]; then
            WEBROOT="/var/www/html"
        fi
        return
    fi
    
    echo ""
    log_info "Starting interactive configuration..."
    echo ""
    
    # Ask about default vhost first
    if [[ -z "$DOMAIN" ]]; then
        echo "You can install pow-shield-php to:"
        echo "  1) A specific domain (requires domain name)"
        echo "  2) Default Apache vhost (for VPS IP access)"
        echo ""
        read -p "Choose installation type (1/2) [2]: " install_type
        install_type=${install_type:-2}
        
        if [[ "$install_type" == "2" ]]; then
            USE_DEFAULT_VHOST="yes"
            log_info "Using default Apache vhost (IP-based access)"
        else
            # Domain
            while [[ -z "$DOMAIN" ]]; do
                read -p "Enter your domain name (e.g., example.com): " DOMAIN
                if [[ -z "$DOMAIN" ]]; then
                    log_error "Domain cannot be empty"
                fi
            done
        fi
    fi
    
    # Webroot
    if [[ -z "$WEBROOT" ]]; then
        if [[ "$USE_DEFAULT_VHOST" == "yes" ]]; then
            read -p "Enter web root path [/var/www/html]: " WEBROOT
            WEBROOT=${WEBROOT:-/var/www/html}
        else
            read -p "Enter web root path [/var/www/html]: " WEBROOT
            WEBROOT=${WEBROOT:-/var/www/html}
        fi
    fi
    
    # SSL Configuration (skip for default vhost unless they want it)
    if [[ "$USE_DEFAULT_VHOST" == "yes" ]]; then
        echo ""
        log_info "SSL Configuration"
        echo "Note: Default vhost typically doesn't need SSL for IP access"
        read -p "Do you want to configure SSL anyway? (y/n) [n]: " want_ssl
        want_ssl=${want_ssl:-n}
        
        if [[ ! "$want_ssl" =~ ^[Yy]$ ]]; then
            log_info "Skipping SSL configuration for default vhost"
        else
            prompt_ssl_config
        fi
    else
        echo ""
        log_info "SSL Configuration"
        prompt_ssl_config
    fi
    
    # Enable site (not needed for default vhost)
    echo ""
    if [[ "$USE_DEFAULT_VHOST" != "yes" ]]; then
        read -p "Enable site with a2ensite after installation? (y/n) [n]: " enable_choice
        if [[ "$enable_choice" =~ ^[Yy]$ ]]; then
            ENABLE_SITE="yes"
        fi
    else
        log_info "Using default vhost (no need to enable with a2ensite)"
        ENABLE_SITE="no"
    fi
    
    # ModSecurity (Apache only - nginx uses limit_req_zone from nginx/conf.d/ab_pow.conf.example)
    echo ""
    if [[ "$SERVER_KIND" == "nginx" ]]; then
        SKIP_MODSEC="yes"
    else
        read -p "Install/configure ModSecurity? (y/n) [y]: " modsec_choice
        modsec_choice=${modsec_choice:-y}
        if [[ ! "$modsec_choice" =~ ^[Yy]$ ]]; then
            SKIP_MODSEC="yes"
        fi
    fi
}

prompt_ssl_config() {
    read -p "Do you have existing SSL certificates? (y/n) [n]: " has_ssl
    has_ssl=${has_ssl:-n}
    
    if [[ "$has_ssl" =~ ^[Yy]$ ]]; then
        read -p "Enter SSL certificate path: " SSL_CERT
        read -p "Enter SSL key path: " SSL_KEY
        
        # Validate SSL files
        if [[ ! -f "$SSL_CERT" ]]; then
            log_warn "Certificate file not found: $SSL_CERT"
            SSL_CERT=""
            SSL_KEY=""
        elif [[ ! -f "$SSL_KEY" ]]; then
            log_warn "Key file not found: $SSL_KEY"
            SSL_CERT=""
            SSL_KEY=""
        fi
    else
        # Offer Let's Encrypt only if we have a domain
        if [[ -n "$DOMAIN" ]]; then
            echo ""
            read -p "Would you like to use Let's Encrypt for free SSL? (y/n) [y]: " use_le
            use_le=${use_le:-y}
            
            if [[ "$use_le" =~ ^[Yy]$ ]]; then
                USE_LETSENCRYPT="yes"
                read -p "Enter your email for Let's Encrypt: " LETSENCRYPT_EMAIL
                
                # Validate email
                if [[ ! "$LETSENCRYPT_EMAIL" =~ ^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$ ]]; then
                    log_warn "Invalid email format"
                    USE_LETSENCRYPT="no"
                    LETSENCRYPT_EMAIL=""
                fi
            fi
        fi
    fi
}

show_config_summary() {
    echo ""
    log_info "Configuration Summary:"
    echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
    
    if [[ "$USE_DEFAULT_VHOST" == "yes" ]]; then
        echo "Mode:             Default Apache vhost (IP-based)"
        echo "Access:           http://YOUR_SERVER_IP"
    else
        echo "Domain:           $DOMAIN"
    fi
    
    echo "Web server:       $SERVER_KIND"
    echo "Web Root:         $WEBROOT"
    
    if [[ "$USE_LETSENCRYPT" = "yes" ]]; then
        echo "SSL:              Let's Encrypt ($LETSENCRYPT_EMAIL)"
    elif [[ -n "$SSL_CERT" ]]; then
        echo "SSL Certificate:  $SSL_CERT"
        echo "SSL Key:          $SSL_KEY"
    else
        echo "SSL Certificate:  Not configured"
    fi
    
    echo "Enable Site:      $ENABLE_SITE"
    echo "Install ModSec:   $([ "$SKIP_MODSEC" = "yes" ] && echo "no" || echo "yes")"
    echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
    echo ""
    
    if [[ $INTERACTIVE -eq 1 ]]; then
        read -p "Proceed with installation? (y/n) [y]: " proceed
        proceed=${proceed:-y}
        if [[ ! "$proceed" =~ ^[Yy]$ ]]; then
            log_info "Installation cancelled"
            exit 0
        fi
    fi
}

install_certbot() {
    if [[ "$USE_LETSENCRYPT" != "yes" ]]; then
        return
    fi
    
    log_info "Checking for certbot..."
    
    if ! command -v certbot &> /dev/null; then
        log_info "Installing certbot..."
        apt-get update
        if [[ "$SERVER_KIND" == "nginx" ]]; then
            apt-get install -y certbot
        else
            apt-get install -y certbot python3-certbot-apache
        fi
        log_success "Certbot installed"
    else
        log_success "Certbot already installed"
    fi
}

obtain_letsencrypt_cert_nginx() {
    log_info "Obtaining Let's Encrypt certificate for $DOMAIN (nginx, webroot)..."
    local temp_conf="$NGINX_ETC/conf.d/$DOMAIN-acme-temp.conf"
    mkdir -p "$WEBROOT/.well-known/acme-challenge"
    cat > "$temp_conf" << EOF
server {
    listen 80;
    listen [::]:80;
    server_name $DOMAIN www.$DOMAIN;
    root $WEBROOT;
    location ^~ /.well-known/acme-challenge/ { try_files \$uri =404; }
    location / { return 404; }
}
EOF
    nginx -t && systemctl reload nginx
    if certbot certonly --webroot -w "$WEBROOT" -d "$DOMAIN" -d "www.$DOMAIN" \
        --email "$LETSENCRYPT_EMAIL" --agree-tos --non-interactive; then
        SSL_CERT="/etc/letsencrypt/live/$DOMAIN/fullchain.pem"
        SSL_KEY="/etc/letsencrypt/live/$DOMAIN/privkey.pem"
        log_success "Let's Encrypt certificate obtained"
    else
        log_error "Failed to obtain Let's Encrypt certificate"
        log_warn "Continuing without SSL..."
        USE_LETSENCRYPT="no"
    fi
    rm -f "$temp_conf"
    nginx -t && systemctl reload nginx || true
}

obtain_letsencrypt_cert() {
    if [[ "$USE_LETSENCRYPT" != "yes" ]]; then
        return
    fi

    if [[ "$SERVER_KIND" == "nginx" ]]; then
        obtain_letsencrypt_cert_nginx
        return
    fi
    
    log_info "Obtaining Let's Encrypt certificate for $DOMAIN..."
    
    # Create a temporary vhost for certbot validation
    local temp_vhost="/etc/apache2/sites-available/$DOMAIN-temp.conf"
    cat > "$temp_vhost" << EOF
<VirtualHost *:80>
    ServerName $DOMAIN
    ServerAlias www.$DOMAIN
    DocumentRoot $WEBROOT
    
    <Directory $WEBROOT>
        AllowOverride All
        Require all granted
    </Directory>
</VirtualHost>
EOF
    
    # Enable temporary vhost
    a2ensite "$DOMAIN-temp.conf" > /dev/null 2>&1
    systemctl reload apache2
    
    # Run certbot
    if certbot certonly --apache -d "$DOMAIN" -d "www.$DOMAIN" \
        --email "$LETSENCRYPT_EMAIL" \
        --agree-tos \
        --non-interactive \
        --redirect; then
        
        # Set SSL paths
        SSL_CERT="/etc/letsencrypt/live/$DOMAIN/fullchain.pem"
        SSL_KEY="/etc/letsencrypt/live/$DOMAIN/privkey.pem"
        
        log_success "Let's Encrypt certificate obtained"
    else
        log_error "Failed to obtain Let's Encrypt certificate"
        log_warn "Continuing without SSL..."
        USE_LETSENCRYPT="no"
    fi
    
    # Disable temporary vhost
    a2dissite "$DOMAIN-temp.conf" > /dev/null 2>&1 || true
    rm -f "$temp_vhost"
}

install_pow_secret() {
    log_info "Setting up PoW secret..."
    
    # Create pow.env directory
    install -d -m 0755 /etc/apache2
    
    # Check if rotate script exists
    local rotate_script="$SCRIPT_DIR/scripts/rotate-pow-secret.sh.example"
    if [[ ! -f "$rotate_script" ]]; then
        rotate_script="$SCRIPT_DIR/scripts/rotate-pow-secret.sh"
    fi
    
    if [[ -f "$rotate_script" ]]; then
        log_info "Installing secret rotation script..."
        
        # Install rotation script
        install -m 0755 "$rotate_script" /usr/local/sbin/rotate-pow-secret.sh
        
        # Run it to generate initial secret (writes the Apache SetEnv include and/or the nginx fastcgi_param include)
        log_info "Generating initial secret..."
        POW_TARGET="$SERVER_KIND" /usr/local/sbin/rotate-pow-secret.sh
        
        log_success "Initial secret generated via rotation script"
    else
        # Fallback: create secret manually
        log_info "Rotation script not found, creating secret manually..."
        
        bash -c 'umask 077; SECRET="$(openssl rand -base64 64 | tr -d "\n")"; \
            printf "%s\n" "# Managed by pow-shield-php" "SetEnv AB_POW_SECRET \"$SECRET\"" \
            > /etc/apache2/pow.env'
        
        chown root:root /etc/apache2/pow.env
        chmod 600 /etc/apache2/pow.env
        
        log_success "Initial secret created manually"
    fi
    
    if [[ "$SERVER_KIND" == "nginx" ]]; then
        log_success "PoW secret configured at /etc/nginx/ab_pow_secret.conf"
    else
        log_success "PoW secret configured at /etc/apache2/pow.env"
    fi
}

# Persistent state / decision-log directory (APCu is used when available; this is the file-store fallback and the log).
prepare_state_dir() {
    log_info "Preparing state directory $STATE_DIR..."
    install -d -m 0700 "$STATE_DIR" 2>/dev/null || mkdir -p "$STATE_DIR"
    chown www-data:www-data "$STATE_DIR" 2>/dev/null || true
    chmod 700 "$STATE_DIR" 2>/dev/null || true
    if [[ "$SERVER_KIND" != "nginx" ]]; then
        # Apache: SetEnv in the secret include (rotate-pow-secret.sh keeps user-added lines)
        local env_file="$APACHE_ETC/pow.env"
        if [[ -f "$env_file" ]] && ! grep -q "AB_STATE_DIR" "$env_file"; then
            printf 'SetEnv AB_STATE_DIR "%s"\n' "$STATE_DIR" >> "$env_file"
        fi
    fi
    log_success "State directory ready"
}

deploy_pow_endpoints() {
    log_info "Deploying PoW endpoints to $WEBROOT..."

    # Ensure webroot exists
    mkdir -p "$WEBROOT"

    if [[ ! -f "$SCRIPT_DIR/__ab/pow.php" ]] || [[ ! -f "$SCRIPT_DIR/__ab/gate.php" ]] || [[ ! -d "$SCRIPT_DIR/__ab/lib" ]]; then
        log_error "pow-shield files not found in $SCRIPT_DIR/__ab/ (need pow.php, pow-verify.php, gate.php, lib/)"
        exit 1
    fi

    # Copy the whole tree (v3 = gate.php + lib/ + solver.js + endpoints), not just three files
    mkdir -p "$WEBROOT/__ab"
    cp -r "$SCRIPT_DIR/__ab/." "$WEBROOT/__ab/"

    # Set permissions
    chown -R www-data:www-data "$WEBROOT/__ab"
    find "$WEBROOT/__ab" -type d -exec chmod 755 {} \;
    find "$WEBROOT/__ab" -type f -exec chmod 644 {} \;

    # php-fpm / CGI: load the authoritative gate for every PHP request via .user.ini
    # (mod_php uses php_value in the vhost, nginx uses fastcgi_param PHP_VALUE - both are configured elsewhere)
    local user_ini="$WEBROOT/.user.ini"
    if [[ -f "$user_ini" ]] && ! grep -q "__ab/gate.php" "$user_ini"; then
        log_warn "$user_ini exists: add this line yourself:  auto_prepend_file = $WEBROOT/__ab/gate.php"
    elif [[ ! -f "$user_ini" ]]; then
        printf '; pow-shield-php authoritative gate\nauto_prepend_file = %s/__ab/gate.php\n' "$WEBROOT" > "$user_ini"
        chown www-data:www-data "$user_ini" 2>/dev/null || true
        chmod 644 "$user_ini"
    fi

    log_success "PoW endpoints deployed (gate: $WEBROOT/__ab/gate.php)"
}

deploy_assets() {
    log_info "Deploying assets..."
    
    if [[ -d "$SCRIPT_DIR/assets" ]]; then
        mkdir -p "$WEBROOT/assets"
        cp -r "$SCRIPT_DIR/assets/"* "$WEBROOT/assets/" 2>/dev/null || true
        chown -R www-data:www-data "$WEBROOT/assets" 2>/dev/null || true
        log_success "Assets deployed"
    else
        log_warn "Assets directory not found, skipping..."
    fi
}

# Apache pre-filter block shared by every generated 443 vhost.
# The PHP gate (auto_prepend_file) is the authoritative check; these rules only look at the cookie SHAPE.
emit_prefilter_block() {
    cat << 'PREFILTER'
    RewriteEngine On

    # NOTE: in <VirtualHost> context RewriteRule patterns start with "/" (not like .htaccess)
    # 0) /status/ is never challenged
    RewriteRule ^/status(/|$) - [L]

    # 1) the anti-bot endpoints themselves (prevents loops)
    RewriteRule ^/__ab/ - [L]

    # 1b) honeypot decoys (paths that do not exist on this site) go to PHP so hits are recorded (AB_HONEYPOT_PATHS)
    RewriteRule ^/(\.env|\.env\.local|\.env\.production|\.env\.bak|\.git|\.aws|\.ssh|backup\.sql|dump\.sql|internal-backup)(/|$) /__ab/honeypot.php [PT,L,NC]

    # 2) pre-filter GET/HEAD only. The PHP gate also refuses POST/PUT/DELETE without a valid cookie.
    RewriteCond %{REQUEST_METHOD} !^(GET|HEAD)$ [NC]
    RewriteRule ^ - [L]

    # 3) static assets - only if the file really exists ("/x/wp-login.php.jpg" is not an asset)
    RewriteCond %{DOCUMENT_ROOT}%{REQUEST_URI} -f
    RewriteRule \.(?:css|js|png|jpg|jpeg|gif|webp|svg|ico|woff2?|ttf|map)$ - [L,NC]

    # 4) no cookie of the right SHAPE (v3.<payload>.<mac>; v2 accepted so a rollback never loops)
    RewriteCond %{HTTP:Cookie} !(^|;\s*)abp=v[23]\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+(;|$) [NC]
    RewriteRule ^ /__ab/pow.php?next=%{REQUEST_URI}&qs=%{QUERY_STRING} [PT,L,NE]
PREFILTER
}

# Loads the authoritative gate for every PHP request (mod_php) and hides the gate's library code.
emit_gate_block() {
    cat << GATE
    # pow-shield authoritative gate (php-fpm: .user.ini / pool setting, see docs/ARCHITECTURE.md)
    <IfModule mod_php.c>
        php_value auto_prepend_file $WEBROOT/__ab/gate.php
    </IfModule>
    <LocationMatch "^/__ab/((lib|ext)(/|\$)|gate\.php\$|pow_tier\.php\$)">
        Require all denied
    </LocationMatch>
GATE
}

configure_vhost() {
    log_info "Configuring Apache virtual hosts..."
    
    if [[ "$USE_DEFAULT_VHOST" == "yes" ]]; then
        configure_default_vhost
    else
        configure_domain_vhost
    fi
}

configure_default_vhost() {
    log_info "Configuring default Apache vhost..."
    
    local default_vhost="/etc/apache2/sites-available/000-default.conf"
    local default_ssl_vhost="/etc/apache2/sites-available/default-ssl.conf"
    
    # Backup existing default vhost
    if [[ -f "$default_vhost" ]]; then
        local backup="$default_vhost.backup.$(date +%Y%m%d_%H%M%S)"
        cp "$default_vhost" "$backup"
        log_info "Backed up default vhost to: $backup"
    fi
    
    # Create HTTP default vhost with PoW
    log_info "Updating default HTTP vhost..."
    cat > "$default_vhost" << EOF
<VirtualHost *:80>
    ServerAdmin webmaster@localhost
    DocumentRoot $WEBROOT
    
    # Include PoW secret
    IncludeOptional /etc/apache2/pow.env
   # PoW Protection Rules
    RewriteEngine On
    RewriteCond %{HTTPS} off
RewriteRule ^(.*)$ https://%{HTTP_HOST}%{REQUEST_URI} [L,R=301]
    <Directory $WEBROOT>
        Options -Indexes +FollowSymLinks
        AllowOverride All
        Require all granted
    </Directory>
    
    <Directory $WEBROOT/__ab>
        Options -Indexes
        AllowOverride None
        Require all granted
    </Directory>
    
    # Security Headers
    Header always set X-Content-Type-Options "nosniff"
    Header always set X-Frame-Options "SAMEORIGIN"
    Header always set X-XSS-Protection "1; mode=block"
    Header always set Referrer-Policy "strict-origin-when-cross-origin"
    
    ErrorLog \${APACHE_LOG_DIR}/error.log
    CustomLog \${APACHE_LOG_DIR}/access.log combined
</VirtualHost>
EOF
    
    log_success "Updated default HTTP vhost"
    
    # Create SSL vhost if SSL is configured
    if [[ -n "$SSL_CERT" ]] && [[ -n "$SSL_KEY" ]]; then
        log_info "Creating default SSL vhost..."
        
        cat > "$default_ssl_vhost" << EOF
<IfModule mod_ssl.c>
    <VirtualHost _default_:443>
        ServerAdmin webmaster@localhost
        DocumentRoot $WEBROOT
        
        # SSL Configuration
        SSLEngine on
        SSLCertificateFile $SSL_CERT
        SSLCertificateKeyFile $SSL_KEY
        
$(emit_prefilter_block)

$(emit_gate_block)
        
        <Directory $WEBROOT>
            Options -Indexes +FollowSymLinks
            AllowOverride All
            Require all granted
        </Directory>
        
        <Directory $WEBROOT/__ab>
            Options -Indexes
            AllowOverride None
            Require all granted
        </Directory>
        
        # Security Headers
        Header always set X-Content-Type-Options "nosniff"
        Header always set X-Frame-Options "SAMEORIGIN"
        Header always set X-XSS-Protection "1; mode=block"
        Header always set Referrer-Policy "strict-origin-when-cross-origin"
        
        ErrorLog \${APACHE_LOG_DIR}/error.log
        CustomLog \${APACHE_LOG_DIR}/access.log combined
    </VirtualHost>
</IfModule>
EOF
        
        # Enable SSL site
        a2ensite default-ssl.conf > /dev/null 2>&1
        log_success "Created and enabled default SSL vhost"
    else
        log_info "No SSL configured for default vhost"
    fi
}

configure_domain_vhost() {
    local vhost_dir="$APACHE_ETC/sites-available"
    local vhost_ssl="$vhost_dir/$DOMAIN.conf"
    local vhost_redirect="$vhost_dir/$DOMAIN-redirect.conf"
    
    # Backup existing configs
    if [[ -f "$vhost_ssl" ]]; then
        log_warn "Existing vhost found: $vhost_ssl"
        local backup="$vhost_ssl.backup.$(date +%Y%m%d_%H%M%S)"
        cp "$vhost_ssl" "$backup"
        log_info "Backed up to: $backup"
    fi
    
    # Create HTTP redirect vhost
    log_info "Creating HTTP redirect vhost..."
    cat > "$vhost_redirect" << EOF
<VirtualHost *:80>
    ServerName $DOMAIN
    ServerAlias www.$DOMAIN
    
    # Redirect all HTTP to HTTPS
    RewriteEngine On
    RewriteCond %{HTTPS} off
    RewriteRule ^ https://%{HTTP_HOST}%{REQUEST_URI} [R=301,L]
    
    ErrorLog \${APACHE_LOG_DIR}/$DOMAIN-redirect-error.log
    CustomLog \${APACHE_LOG_DIR}/$DOMAIN-redirect-access.log combined
</VirtualHost>
EOF
    
    log_success "Created: $vhost_redirect"
    
    # Create HTTPS vhost
    log_info "Creating HTTPS vhost..."
    
    # Determine SSL configuration
    local ssl_config=""
    if [[ -n "$SSL_CERT" ]] && [[ -n "$SSL_KEY" ]]; then
        ssl_config="    SSLCertificateFile $SSL_CERT
    SSLCertificateKeyFile $SSL_KEY"
        log_info "Using SSL certificates"
    else
        ssl_config="    # SSL certificates not configured
    # SSLCertificateFile /path/to/cert.pem
    # SSLCertificateKeyFile /path/to/key.pem"
        log_warn "SSL certificates not provided - you'll need to configure them manually"
    fi
    
    cat > "$vhost_ssl" << EOF
<VirtualHost *:443>
    ServerName $DOMAIN
    ServerAlias www.$DOMAIN
    DocumentRoot $WEBROOT
    
    # SSL Configuration
    SSLEngine on
$ssl_config
    
    # Include PoW secret
    IncludeOptional /etc/apache2/pow.env
$(emit_prefilter_block)

$(emit_gate_block)

    
    <Directory $WEBROOT>
        Options -Indexes +FollowSymLinks
        AllowOverride All
        Require all granted
    </Directory>
    
    <Directory $WEBROOT/__ab>
        Options -Indexes
        AllowOverride None
        Require all granted
    </Directory>
    
    # Security Headers
    Header always set X-Content-Type-Options "nosniff"
    Header always set X-Frame-Options "SAMEORIGIN"
    Header always set X-XSS-Protection "1; mode=block"
    Header always set Referrer-Policy "strict-origin-when-cross-origin"
    
    ErrorLog \${APACHE_LOG_DIR}/$DOMAIN-error.log
    CustomLog \${APACHE_LOG_DIR}/$DOMAIN-access.log combined
</VirtualHost>
EOF
    
    log_success "Created: $vhost_ssl"
}

install_modsecurity() {
    if [[ "$SKIP_MODSEC" = "yes" ]]; then
        log_info "Skipping ModSecurity installation"
        return
    fi
    
    log_info "Installing ModSecurity..."
    
    # Check if already installed
    if apachectl -M 2>/dev/null | grep -q security; then
        log_success "ModSecurity already installed"
    else
        apt-get update
        apt-get install -y libapache2-mod-security2
        a2enmod security2
        log_success "ModSecurity installed"
    fi
    
    # Configure ModSecurity
    local modsec_conf="/etc/modsecurity/modsecurity.conf"
    if [[ -f "$modsec_conf" ]]; then
        if ! grep -q "SecRuleEngine On" "$modsec_conf"; then
            log_info "Enabling ModSecurity engine..."
            sed -i 's/SecRuleEngine DetectionOnly/SecRuleEngine On/' "$modsec_conf"
        fi
    fi
    
    # Install PoW rate limit rules
    if [[ -f "$SCRIPT_DIR/modsecurity/ab_pow_ratelimit.conf" ]]; then
        log_info "Installing PoW rate limit rules..."
        
        # Check for ID conflicts
        local has_conflict=0
        for rule_id in 910001 910002 910003 910004; do
            if grep -r "id:$rule_id" /etc/modsecurity/ 2>/dev/null | grep -v ab_pow_ratelimit.conf | grep -q .; then
                log_warn "ModSecurity rule ID $rule_id already in use"
                has_conflict=1
            fi
        done
        
        if [[ $has_conflict -eq 1 ]]; then
            log_warn "Rule ID conflicts detected, using alternative ID range..."
            # Use the simple version with different IDs
            if [[ -f "$SCRIPT_DIR/modsecurity/ab_pow_ratelimit_simple.conf" ]]; then
                mkdir -p /etc/modsecurity
                cp "$SCRIPT_DIR/modsecurity/ab_pow_ratelimit_simple.conf" \
                    /etc/modsecurity/ab_pow_ratelimit.conf
                log_success "Installed alternative rate limit rules (ID range 920001-920005)"
            else
                log_warn "Alternative rules not found, skipping rate limiting"
                log_info "You can manually configure later if needed"
                return
            fi
        else
            mkdir -p /etc/modsecurity
            cp "$SCRIPT_DIR/modsecurity/ab_pow_ratelimit.conf" \
                /etc/modsecurity/ab_pow_ratelimit.conf
            log_success "Rate limit rules installed"
        fi
    else
        log_warn "Rate limit rules not found, skipping..."
    fi
}

# ---------------------------------------------------------------------------------------------
# nginx support (nginx + php-fpm).  The authoritative check is the PHP gate (auto_prepend_file via
# fastcgi_param PHP_VALUE); the nginx rules are only a cheap cookie-SHAPE pre-filter + rate limits.
# ---------------------------------------------------------------------------------------------
detect_php_fpm_socket() {
    local sock
    for sock in /run/php/php*-fpm.sock /var/run/php/php*-fpm.sock; do
        if [[ -S "$sock" ]]; then
            echo "$sock"
            return
        fi
    done
    local v
    v="$(php -r 'echo PHP_MAJOR_VERSION.".".PHP_MINOR_VERSION;' 2>/dev/null || true)"
    if [[ -n "$v" ]]; then
        echo "/run/php/php${v}-fpm.sock"
    else
        echo "/run/php/php-fpm.sock"
    fi
}

backup_if_exists() {
    local f="$1"
    if [[ -f "$f" ]]; then
        local b="$f.backup.$(date +%Y%m%d_%H%M%S)"
        cp "$f" "$b"
        log_info "Backed up $f to $b"
    fi
}

nginx_site_http_only() {
    cat << EOF
# pow-shield-php (nginx) - HTTP only because no TLS certificate was provided.
# The pass cookie is not "Secure" in this mode (AB_COOKIE_SECURE=0 in snippets/ab_pow_php.conf).
# Add TLS (see nginx/sites-available/example.com.conf.example) before going to production.
server {
    listen 80${NGINX_DEFAULT_SERVER};
    listen [::]:80${NGINX_DEFAULT_SERVER};
    server_name ${NGINX_SERVER_NAMES};
    root  $WEBROOT;
    index index.php index.html;

    location ^~ /.well-known/acme-challenge/ { try_files \$uri =404; }

    location ^~ /__ab/lib/ { return 404; }
    location ^~ /__ab/ext/ { return 404; }
    location ~* ^/(\.env|\.env\.local|\.env\.production|\.env\.bak|\.git|\.aws|\.ssh|backup\.sql|dump\.sql|internal-backup)(/|\$) {
        rewrite ^ /__ab/honeypot.php last;
    }
    location = /__ab/pow.php        { limit_req zone=ab_pow burst=20 nodelay; limit_req_status 429; include snippets/ab_pow_php.conf; }
    location = /__ab/pow-verify.php { limit_req zone=ab_pow_verify burst=5 nodelay; limit_req_status 429; include snippets/ab_pow_php.conf; }
    location = /__ab/beacon.php     { limit_req zone=ab_pow_misc burst=60 nodelay; limit_req_status 429; include snippets/ab_pow_php.conf; }
    location = /__ab/action.php     { limit_req zone=ab_pow_misc burst=30 nodelay; limit_req_status 429; include snippets/ab_pow_php.conf; }
    location = /__ab/honeypot.php   { include snippets/ab_pow_php.conf; }
    location ^~ /__ab/ {
        location ~ \.php\$ { return 404; }
        add_header Cache-Control "public, max-age=3600";
        try_files \$uri =404;
    }

    location ~* \.(?:css|js|png|jpg|jpeg|gif|webp|svg|ico|woff2?|ttf|map)\$ {
        try_files \$uri =404;
        expires 7d;
    }
    location ~ \.php\$ {
        try_files \$uri =404;
        include snippets/ab_pow_php.conf;
    }
    location / {
        if (\$ab_need_challenge) {
            rewrite ^ /__ab/pow.php last;
        }
        try_files \$uri \$uri/ /index.php?\$query_string;
    }
    location ^~ /status/ {
        try_files \$uri \$uri/ /index.php?\$query_string;
    }
}
EOF
}

configure_nginx_site() {
    log_info "Configuring nginx..."
    local conf_d="$NGINX_ETC/conf.d"
    local snip_d="$NGINX_ETC/snippets"
    mkdir -p "$conf_d" "$snip_d"

    local sock
    sock="$(detect_php_fpm_socket)"
    log_info "php-fpm socket: $sock"

    # 1) http{}-context pre-filter map + edge rate limits
    backup_if_exists "$conf_d/ab_pow.conf"
    cp "$SCRIPT_DIR/nginx/conf.d/ab_pow.conf.example" "$conf_d/ab_pow.conf"

    # 2) php snippet: gate (auto_prepend_file), secret include, php-fpm socket
    backup_if_exists "$snip_d/ab_pow_php.conf"
    sed -e "s#/var/www/example.com/public#$WEBROOT#g" \
        -e "s#unix:/run/php/php-fpm-example.sock#unix:$sock#g" \
        -e "s#include /etc/nginx/ab_pow_secret.conf;#include $NGINX_ETC/ab_pow_secret.conf;#" \
        "$SCRIPT_DIR/nginx/snippets/ab_pow_php.conf.example" > "$snip_d/ab_pow_php.conf"
    # persistent, non-/tmp state + decision log (php-fpm's PrivateTmp / tmp cleaners would otherwise reset it)
    printf '\n# state store + decision log (created by install.sh, owned by the PHP user, mode 0700)\nfastcgi_param AB_STATE_DIR "%s";\n' "$STATE_DIR" >> "$snip_d/ab_pow_php.conf"
    if [[ -z "$SSL_CERT" ]] || [[ -z "$SSL_KEY" ]]; then
        printf '\n# no TLS configured: a Secure cookie would never come back over plain HTTP\nfastcgi_param AB_COOKIE_SECURE "0";\n' >> "$snip_d/ab_pow_php.conf"
    fi

    # 3) the site
    NGINX_DEFAULT_SERVER=""
    NGINX_SERVER_NAMES="$DOMAIN www.$DOMAIN"
    local site_name="$DOMAIN"
    if [[ "$USE_DEFAULT_VHOST" == "yes" ]] || [[ -z "$DOMAIN" ]]; then
        NGINX_DEFAULT_SERVER=" default_server"
        NGINX_SERVER_NAMES="_"
        site_name="default"
    fi
    NGINX_SITE_FILE="$NGINX_ETC/conf.d/${site_name}.conf"
    if [[ -d "$NGINX_ETC/sites-available" ]]; then
        NGINX_SITE_FILE="$NGINX_ETC/sites-available/${site_name}.conf"
    fi
    backup_if_exists "$NGINX_SITE_FILE"

    if [[ -n "$SSL_CERT" ]] && [[ -n "$SSL_KEY" ]]; then
        sed -e "s#/var/www/example.com/public#$WEBROOT#g" \
            -e "s#/etc/ssl/example.com/fullchain.pem#$SSL_CERT#g" \
            -e "s#/etc/ssl/example.com/privkey.pem#$SSL_KEY#g" \
            -e "s#server_name example\.com www\.example\.com;#server_name ${NGINX_SERVER_NAMES};#g" \
            -e "s#listen 80;#listen 80${NGINX_DEFAULT_SERVER};#; s#listen \[::\]:80;#listen [::]:80${NGINX_DEFAULT_SERVER};#" \
            -e "s#listen 443 ssl;#listen 443 ssl${NGINX_DEFAULT_SERVER};#; s#listen \[::\]:443 ssl;#listen [::]:443 ssl${NGINX_DEFAULT_SERVER};#" \
            "$SCRIPT_DIR/nginx/sites-available/example.com.conf.example" > "$NGINX_SITE_FILE"
    else
        log_warn "No TLS certificate provided: writing an HTTP-only site (add TLS before production)"
        nginx_site_http_only > "$NGINX_SITE_FILE"
    fi
    log_success "Created: $NGINX_SITE_FILE"
}

enable_nginx_site() {
    if [[ "$NGINX_SITE_FILE" == "$NGINX_ETC"/sites-available/* ]]; then
        if [[ "$ENABLE_SITE" == "yes" ]] || [[ "$USE_DEFAULT_VHOST" == "yes" ]]; then
            ln -sf "$NGINX_SITE_FILE" "$NGINX_ETC/sites-enabled/$(basename "$NGINX_SITE_FILE")"
            log_success "Site enabled"
        else
            log_info "Site not enabled (ln -s $NGINX_SITE_FILE /etc/nginx/sites-enabled/ when ready)"
        fi
    fi
}

test_nginx_config() {
    log_info "Testing nginx configuration..."
    if nginx -t 2>&1; then
        log_success "nginx configuration is valid"
        return 0
    fi
    log_error "nginx configuration test failed!"
    return 1
}

reload_nginx() {
    log_info "Reloading nginx..."
    if systemctl reload nginx; then
        log_success "nginx reloaded successfully"
    else
        log_error "Failed to reload nginx (check: systemctl status nginx)"
        exit 1
    fi
}

install_systemd_rotation() {
    log_info "Installing systemd secret rotation..."
    
    # Check if systemd files exist
    local service_file="$SCRIPT_DIR/systemd/rotate-pow-secret.service.example"
    local timer_file="$SCRIPT_DIR/systemd/rotate-pow-secret.timer.example"
    
    # Try without .example extension if not found
    if [[ ! -f "$service_file" ]]; then
        service_file="$SCRIPT_DIR/systemd/rotate-pow-secret.service"
    fi
    if [[ ! -f "$timer_file" ]]; then
        timer_file="$SCRIPT_DIR/systemd/rotate-pow-secret.timer"
    fi
    
    if [[ ! -f "$service_file" ]] || [[ ! -f "$timer_file" ]]; then
        log_warn "Systemd files not found, skipping rotation setup"
        return
    fi
    
    # Install service
    cp "$service_file" /etc/systemd/system/rotate-pow-secret.service
    
    # Install timer
    cp "$timer_file" /etc/systemd/system/rotate-pow-secret.timer
    
    # Reload systemd
    systemctl daemon-reload
    
    # Enable timer
    systemctl enable rotate-pow-secret.timer > /dev/null 2>&1
    systemctl start rotate-pow-secret.timer
    
    log_success "Systemd rotation configured and enabled"
}

enable_apache_modules() {
    log_info "Enabling required Apache modules..."
    
    local modules=(rewrite ssl headers)
    for mod in "${modules[@]}"; do
        if ! apachectl -M 2>/dev/null | grep -q "${mod}_module"; then
            a2enmod "$mod" > /dev/null 2>&1
            log_success "Enabled module: $mod"
        fi
    done
}

test_apache_config() {
    log_info "Testing Apache configuration..."
    
    if apachectl configtest 2>&1 | grep -q "Syntax OK"; then
        log_success "Apache configuration is valid"
        return 0
    else
        log_error "Apache configuration test failed!"
        apachectl configtest
        return 1
    fi
}

enable_site() {
    if [[ "$USE_DEFAULT_VHOST" == "yes" ]]; then
        log_info "Using default vhost (already enabled)"
        return
    fi
    
    if [[ "$ENABLE_SITE" != "yes" ]]; then
        log_info "Site not enabled (use a2ensite manually when ready)"
        return
    fi
    
    log_info "Enabling site configuration..."
    
    # Enable redirect vhost
    a2ensite "$DOMAIN-redirect.conf" > /dev/null 2>&1
    
    # Enable main vhost
    a2ensite "$DOMAIN.conf" > /dev/null 2>&1
    
    log_success "Site enabled"
}

reload_apache() {
    log_info "Reloading Apache..."
    
    if systemctl reload apache2; then
        log_success "Apache reloaded successfully"
    else
        log_error "Failed to reload Apache"
        log_info "Check: systemctl status apache2"
        exit 1
    fi
}

show_completion_nginx() {
    echo ""
    log_success "Installation completed successfully!"
    echo ""
    echo "Next steps (nginx):"
    echo "  * Test:           curl -sI https://${DOMAIN:-YOUR_SERVER}/__ab/pow.php"
    echo "  * Secret:         /etc/nginx/ab_pow_secret.conf (root 0600, rotated by rotate-pow-secret.timer)"
    echo "  * Gate:           PHP_VALUE auto_prepend_file in /etc/nginx/snippets/ab_pow_php.conf"
    echo "  * Site:           ${NGINX_SITE_FILE:-/etc/nginx/...}"
    echo "  * Behind Cloudflare? cp nginx/conf.d/cloudflare-realip.conf.example /etc/nginx/conf.d/cloudflare-realip.conf"
    echo "  * Docs:           docs/ARCHITECTURE.md, docs/CONFIG.md, docs/nginx.md"
    echo ""
}

show_completion() {
    if [[ "$SERVER_KIND" == "nginx" ]]; then
        show_completion_nginx
        return
    fi
    echo ""
    log_success "Installation completed successfully!"
    echo ""
    echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
    echo "Next Steps:"
    echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
    echo ""
    
    if [[ "$USE_DEFAULT_VHOST" == "yes" ]]; then
        echo "🌐 Access your site at:"
        echo "   http://YOUR_SERVER_IP"
        if [[ -n "$SSL_CERT" ]]; then
            echo "   https://YOUR_SERVER_IP"
        fi
        echo ""
        echo "🔍 Test PoW endpoint:"
        echo "   curl http://YOUR_SERVER_IP/__ab/pow.php"
    else
        if [[ "$USE_LETSENCRYPT" = "yes" ]]; then
            echo "✅ Let's Encrypt SSL configured automatically"
            echo "   Auto-renewal: certbot renew (runs automatically)"
            echo ""
        elif [[ -z "$SSL_CERT" ]]; then
            echo "⚠️  Configure SSL certificates in:"
            echo "   /etc/apache2/sites-available/$DOMAIN.conf"
            echo ""
            echo "   Or run: certbot --apache -d $DOMAIN"
            echo ""
        fi
        
        if [[ "$ENABLE_SITE" != "yes" ]]; then
            echo "📝 Enable the site when ready:"
            echo "   sudo a2ensite $DOMAIN-redirect.conf"
            echo "   sudo a2ensite $DOMAIN.conf"
            echo "   sudo systemctl reload apache2"
            echo ""
        fi
        
        echo "🔍 Test PoW endpoints:"
        echo "   https://$DOMAIN/__ab/pow.php"
        echo ""
        echo "📊 Check logs:"
        echo "   tail -f /var/log/apache2/$DOMAIN-error.log"
    fi
    
    echo ""
    echo "🔐 Secret location:"
    echo "   /etc/apache2/pow.env"
    echo ""
    echo "🔄 Secret rotation:"
    echo "   systemctl status rotate-pow-secret.timer"
    echo ""
    echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
}

# Main installation flow
main() {
    show_banner
    parse_args "$@"
    check_root
    detect_server
    check_dependencies
    prompt_config
    show_config_summary

    log_info "Starting installation..."
    echo ""

    install_certbot
    obtain_letsencrypt_cert
    install_pow_secret
    prepare_state_dir
    deploy_pow_endpoints
    deploy_assets

    if [[ "$SERVER_KIND" == "nginx" ]]; then
        configure_nginx_site
        install_systemd_rotation

        if ! test_nginx_config; then
            log_error "nginx configuration test failed. Fix errors before proceeding."
            exit 1
        fi

        enable_nginx_site
        reload_nginx
        show_completion
        return
    fi

    enable_apache_modules
    configure_vhost
    install_modsecurity
    install_systemd_rotation

    if ! test_apache_config; then
        log_error "Apache configuration test failed. Fix errors before proceeding."
        exit 1
    fi

    enable_site
    reload_apache
    show_completion
}

# Run main (not when the file is sourced, e.g. by tests/unit/InstallerTest.php)
if [[ "${BASH_SOURCE[0]}" == "${0}" ]]; then
    main "$@"
fi
