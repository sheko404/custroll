#!/usr/bin/env bash
# Custroll Self-Hosted Server Setup & Preparation Script
# Accessible, numbered interactive menu for deploying Custroll on Linux (Ubuntu/Debian).

set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SERVER_DIR="$SCRIPT_DIR/server"
SERVER_BIN="$SERVER_DIR/target/release/custroll-server"
ENV_FILE="$SERVER_DIR/.env"
SERVICE_NAME="custroll"
SERVICE_FILE="/etc/systemd/system/${SERVICE_NAME}.service"
GITHUB_REPO_DEFAULT="sheko404/custroll"

# Helper: run command with sudo if not root
run_root() {
    if [ "${EUID:-$(id -u)}" -eq 0 ]; then
        "$@"
    else
        sudo "$@"
    fi
}

pause_enter() {
    echo ""
    read -r -p "Press Enter to return to the menu..." _
}

prompt_default() {
    local prompt_text="$1"
    local default_val="$2"
    local answer=""
    read -r -p "${prompt_text} [${default_val}]: " answer
    if [ -z "$answer" ]; then
        echo "$default_val"
    else
        echo "$answer"
    fi
}

prompt_yes_no() {
    local prompt_text="$1"
    local default_yn="$2"
    local answer=""
    read -r -p "${prompt_text} [${default_yn}]: " answer
    answer="${answer:-$default_yn}"
    case "$answer" in
        [Yy]*) return 0 ;;
        *) return 1 ;;
    esac
}

load_env_value() {
    local key="$1"
    local fallback="$2"
    if [ -f "$ENV_FILE" ]; then
        local val
        val="$(grep -E "^${key}=" "$ENV_FILE" | tail -n 1 | cut -d'=' -f2- | tr -d '\r' || true)"
        if [ -n "$val" ]; then
            echo "$val"
            return 0
        fi
    fi
    echo "$fallback"
}

ensure_rust_toolchain() {
    if [ -f "$HOME/.cargo/env" ]; then
        # shellcheck disable=SC1090
        . "$HOME/.cargo/env"
    fi
    if ! command -v cargo >/dev/null 2>&1; then
        echo "Installing Rust toolchain via rustup..."
        curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal
        # shellcheck disable=SC1090
        . "$HOME/.cargo/env"
    fi
}

step_install_dependencies() {
    echo ""
    echo "=== Step 2: Install System Dependencies ==="
    if command -v apt-get >/dev/null 2>&1; then
        echo "Updating apt package list..."
        run_root apt-get update -y
        echo "Installing build-essential, pkg-config, git, curl, nginx, and certbot..."
        run_root apt-get install -y \
            build-essential pkg-config \
            git curl unzip ca-certificates \
            nginx certbot python3-certbot-nginx
        ensure_rust_toolchain
        echo "System dependencies and Rust toolchain installed successfully."
    elif command -v dnf >/dev/null 2>&1; then
        run_root dnf install -y gcc gcc-c++ make pkgconfig git curl unzip nginx certbot python3-certbot-nginx
        ensure_rust_toolchain
        echo "System dependencies and Rust toolchain installed successfully."
    else
        echo "Unsupported package manager. Please install a C linker, Rust (rustup), git, curl, nginx, and certbot manually."
        return 1
    fi

    if command -v ufw >/dev/null 2>&1; then
        if run_root ufw status 2>/dev/null | grep -qi "Status: active"; then
            if prompt_yes_no "UFW firewall is active. Allow HTTP (80) and HTTPS (443)?" "Y"; then
                run_root ufw allow 80/tcp
                run_root ufw allow 443/tcp
                echo "Allowed ports 80 and 443 in UFW."
            fi
        fi
    fi
}

step_configure_server_and_service() {
    echo ""
    echo "=== Step 4: Configure Custroll Rust Server (.env, cargo build --release, systemd) ==="

    if [ ! -d "$SERVER_DIR" ]; then
        echo "Error: server directory not found at $SERVER_DIR"
        return 1
    fi

    local cur_url cur_host cur_port cur_repo cur_geoip cur_autoupd cur_autoupd_int cur_branch cur_pair_secret
    cur_url="$(load_env_value PUBLIC_BASE_URL "https://bridge.example.com")"
    cur_host="$(load_env_value HOST "127.0.0.1")"
    cur_port="$(load_env_value PORT "8765")"
    cur_repo="$(load_env_value GITHUB_REPO "$GITHUB_REPO_DEFAULT")"
    cur_geoip="$(load_env_value TWO_FACTOR_GEOIP_ENABLED "1")"
    cur_autoupd="$(load_env_value AUTO_UPDATE_ENABLED "1")"
    cur_autoupd_int="$(load_env_value AUTO_UPDATE_INTERVAL_SECONDS "300")"
    cur_branch="$(load_env_value AUTO_UPDATE_BRANCH "main")"
    cur_pair_secret="$(load_env_value CUSTROLL_PAIRING_SECRET "")"
    if [ -z "$cur_pair_secret" ]; then
        cur_pair_secret="cpair_$(head -c 24 /dev/urandom | base64 | tr '+/' '-_' | tr -d '=\n')"
    fi

    local pub_url host port gh_repo geoip autoupd autoupd_int branch pair_secret
    pub_url="$(prompt_default "Public server URL (e.g. https://bridge.yourdomain.com)" "$cur_url")"
    pub_url="${pub_url%/}"
    host="$(prompt_default "Internal listen host (use 127.0.0.1 behind Nginx)" "$cur_host")"
    port="$(prompt_default "Internal listen port" "$cur_port")"
    gh_repo="$(prompt_default "GitHub repository for app updates" "$cur_repo")"
    geoip="$(prompt_default "Enable GeoIP city lookup for 2FA alerts (1=yes, 0=no)" "$cur_geoip")"
    autoupd="$(prompt_default "Enable automatic server self-updates from origin/main (1=on, 0=off)" "$cur_autoupd")"
    autoupd_int="$(prompt_default "Server auto-update check interval in seconds" "$cur_autoupd_int")"
    branch="$(prompt_default "Git branch to track for server auto-updates" "$cur_branch")"
    pair_secret="$(prompt_default "Server pairing secret for enrolling devices (keep private)" "$cur_pair_secret")"

    cat > "$ENV_FILE" <<EOF
PUBLIC_BASE_URL=${pub_url}
HOST=${host}
PORT=${port}
GITHUB_REPO=${gh_repo}
CUSTROLL_PAIRING_SECRET=${pair_secret}
TWO_FACTOR_GEOIP_ENABLED=${geoip}
TWO_FACTOR_ALLOW_ALWAYS_TTL_SECONDS=2592000
AUTO_UPDATE_ENABLED=${autoupd}
AUTO_UPDATE_INTERVAL_SECONDS=${autoupd_int}
AUTO_UPDATE_REMOTE=origin
AUTO_UPDATE_BRANCH=${branch}
AUTO_UPDATE_DRAIN_TIMEOUT_SECONDS=60
EOF
    chmod 600 "$ENV_FILE"
    echo "Saved configuration to $ENV_FILE."

    ensure_rust_toolchain
    echo "Building optimized Rust server binary (cargo build --release)..."
    (cd "$SERVER_DIR" && cargo build --release)
    echo "Rust server binary built at $SERVER_BIN."

    local run_user cargo_bin_dir
    run_user="${SUDO_USER:-$(whoami)}"
    cargo_bin_dir="$(dirname "$(command -v cargo)")"
    echo "Creating systemd service at $SERVICE_FILE (running as user: $run_user)..."
    local tmp_unit
    tmp_unit="$(mktemp)"
    cat > "$tmp_unit" <<EOF
[Unit]
Description=Custroll AI Bridge Server (Rust)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=${run_user}
WorkingDirectory=${SERVER_DIR}
Environment="PATH=${cargo_bin_dir}:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
EnvironmentFile=${ENV_FILE}
ExecStart=${SERVER_BIN} --host ${host} --port ${port}
Restart=always
RestartSec=2
LimitNOFILE=65536

[Install]
WantedBy=multi-user.target
EOF

    run_root mv "$tmp_unit" "$SERVICE_FILE"
    run_root chmod 644 "$SERVICE_FILE"
    run_root systemctl daemon-reload
    run_root systemctl enable "$SERVICE_NAME"
    run_root systemctl restart "$SERVICE_NAME"

    sleep 2
    if run_root systemctl is-active --quiet "$SERVICE_NAME"; then
        echo "Custroll service is running!"
        curl -fsS "http://${host}:${port}/health" && echo "" || true
    else
        echo "Warning: Custroll service did not start cleanly. Recent logs:"
        run_root journalctl -u "$SERVICE_NAME" -n 25 --no-pager || true
        return 1
    fi
}

step_configure_nginx_ssl() {
    echo ""
    echo "=== Step 3: Domain, Nginx Reverse Proxy (WebSocket) & HTTPS ==="

    local cur_url default_domain cur_port
    cur_url="$(load_env_value PUBLIC_BASE_URL "https://bridge.example.com")"
    default_domain="${cur_url#https://}"
    default_domain="${default_domain#http://}"
    default_domain="${default_domain%%/*}"
    default_domain="${default_domain%%:*}"
    cur_port="$(load_env_value PORT "8765")"

    local domain backend_port
    domain="$(prompt_default "Domain name pointing to this server (e.g. bridge.yourdomain.com)" "$default_domain")"
    backend_port="$(prompt_default "Custroll backend port" "$cur_port")"

    if [ -z "$domain" ] || [ "$domain" = "bridge.example.com" ]; then
        echo "Please enter a real domain name whose DNS A record points to this server."
        return 1
    fi

    local nginx_conf="/etc/nginx/sites-available/${SERVICE_NAME}.conf"
    local nginx_enabled="/etc/nginx/sites-enabled/${SERVICE_NAME}.conf"
    if [ ! -d "/etc/nginx/sites-available" ]; then
        nginx_conf="/etc/nginx/conf.d/${SERVICE_NAME}.conf"
        nginx_enabled=""
    fi

    local tmp_nginx
    tmp_nginx="$(mktemp)"
    cat > "$tmp_nginx" <<EOF
server {
    listen 80;
    listen [::]:80;
    server_name ${domain};

    client_max_body_size 100M;

    location / {
        proxy_pass http://127.0.0.1:${backend_port};
        proxy_http_version 1.1;
        proxy_set_header Upgrade \$http_upgrade;
        proxy_set_header Connection "upgrade";
        proxy_set_header Host \$host;
        proxy_set_header X-Real-IP \$remote_addr;
        proxy_set_header X-Forwarded-For \$proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto \$scheme;
        proxy_read_timeout 3600s;
        proxy_send_timeout 3600s;
        proxy_buffering off;
    }
}
EOF

    run_root mv "$tmp_nginx" "$nginx_conf"
    run_root chmod 644 "$nginx_conf"
    if [ -n "$nginx_enabled" ]; then
        run_root ln -sf "$nginx_conf" "$nginx_enabled"
    fi

    echo "Testing Nginx configuration..."
    run_root nginx -t
    run_root systemctl enable nginx
    run_root systemctl reload nginx
    echo "Nginx reverse proxy configured for http://${domain}."

    if prompt_yes_no "Obtain and install a free Let's Encrypt HTTPS certificate with Certbot now?" "Y"; then
        local email
        read -r -p "Email address for Let's Encrypt renewal notices (leave blank to register without email): " email
        if [ -n "$email" ]; then
            run_root certbot --nginx -d "$domain" --non-interactive --agree-tos --email "$email" --redirect
        else
            run_root certbot --nginx -d "$domain" --non-interactive --agree-tos --register-unsafely-without-email --redirect
        fi
        # Update PUBLIC_BASE_URL in .env if it exists
        if [ -f "$ENV_FILE" ]; then
            sed -i "s|^PUBLIC_BASE_URL=.*|PUBLIC_BASE_URL=https://${domain}|" "$ENV_FILE"
        fi
        echo "HTTPS configured for https://${domain}."
    fi
}

step_manage_codes() {
    echo ""
    echo "=== Step 5: Pairing Code Management ==="
    local host port
    host="$(load_env_value HOST "127.0.0.1")"
    port="$(load_env_value PORT "8765")"
    local codes_file="$SERVER_DIR/codes.json"

    echo "1. Generate a new 8-character pairing code"
    echo "2. List active pairing codes"
    echo "3. Revoke a pairing code"
    echo "0. Back to main menu"
    local sub=""
    read -r -p "Choose an option [0-3]: " sub
    case "$sub" in
        1)
            local label
            label="$(prompt_default "Label for this pairing code" "my-device")"
            if [ -x "$SERVER_BIN" ]; then
                "$SERVER_BIN" --server-dir "$SERVER_DIR" codes new "$label"
                run_root systemctl restart "$SERVICE_NAME" 2>/dev/null || true
            else
                echo "Server binary not built yet. Run Step 4 first."
            fi
            ;;
        2)
            if [ -f "$codes_file" ]; then
                cat "$codes_file"
                echo ""
            else
                echo "No codes.json file exists yet. Codes are created automatically when apps connect."
            fi
            ;;
        3)
            local code_to_revoke
            read -r -p "Enter 8-character code to revoke: " code_to_revoke
            if [ -n "$code_to_revoke" ]; then
                if [ -x "$SERVER_BIN" ]; then
                    "$SERVER_BIN" --server-dir "$SERVER_DIR" codes revoke "$code_to_revoke"
                    run_root systemctl restart "$SERVICE_NAME" 2>/dev/null || true
                else
                    echo "Server binary not built yet. Run Step 4 first."
                fi
            fi
            ;;
        0) return 0 ;;
        *) echo "Invalid option." ;;
    esac
}

step_install_build_toolchains() {
    echo ""
    echo "=== Step 6: Install Optional Build Toolchains ==="
    echo "You only need this if you want to compile Android APKs or Windows EXEs from source."
    echo "Pre-built binaries are already distributed via GitHub Releases."
    echo ""
    echo "1. Install Android build toolchain (OpenJDK 17, Gradle 8.7, Android SDK 34)"
    echo "2. Install .NET 10 SDK (for building Windows EXE)"
    echo "0. Back to main menu"
    local sub=""
    read -r -p "Choose an option [0-2]: " sub
    case "$sub" in
        1)
            run_root apt-get update -y
            run_root apt-get install -y openjdk-17-jdk unzip wget
            local sdk_dir="/opt/android-sdk"
            run_root mkdir -p "$sdk_dir/cmdline-tools"
            if [ ! -x "$sdk_dir/cmdline-tools/latest/bin/sdkmanager" ]; then
                local tmp_zip="/tmp/cmdline-tools.zip"
                wget -q -O "$tmp_zip" "https://dl.google.com/android/repository/commandlinetools-linux-11076708_latest.zip"
                run_root unzip -qo "$tmp_zip" -d "$sdk_dir/cmdline-tools"
                run_root mv "$sdk_dir/cmdline-tools/cmdline-tools" "$sdk_dir/cmdline-tools/latest"
                rm -f "$tmp_zip"
            fi
            yes | run_root "$sdk_dir/cmdline-tools/latest/bin/sdkmanager" --sdk_root="$sdk_dir" \
                "platform-tools" "platforms;android-34" "build-tools;34.0.0" || true
            if ! command -v gradle >/dev/null 2>&1; then
                wget -q -O /tmp/gradle-8.7.zip "https://services.gradle.org/distributions/gradle-8.7-bin.zip"
                run_root unzip -qo /tmp/gradle-8.7.zip -d /opt
                run_root ln -sf /opt/gradle-8.7/bin/gradle /usr/local/bin/gradle
                rm -f /tmp/gradle-8.7.zip
            fi
            echo "Android build toolchain installed at $sdk_dir."
            ;;
        2)
            echo "Installing .NET 10 SDK via official dotnet-install script..."
            curl -fsSL https://dot.net/v1/dotnet-install.sh -o /tmp/dotnet-install.sh
            bash /tmp/dotnet-install.sh --channel 10.0 --install-dir "$HOME/.dotnet"
            rm -f /tmp/dotnet-install.sh
            echo "Add \$HOME/.dotnet to your PATH to use dotnet."
            ;;
        0) return 0 ;;
        *) echo "Invalid option." ;;
    esac
}

step_build_apps() {
    echo ""
    echo "=== Step 7: Build Android APK / Windows EXE ==="
    echo "1. Build Android APK (Release, R8 minified)"
    echo "2. Build Windows EXE (.NET 10 single-file)"
    echo "0. Back to main menu"
    local sub=""
    read -r -p "Choose an option [0-2]: " sub
    case "$sub" in
        1)
            local default_srv
            default_srv="$(prompt_default "Optional default server URL to bake in (leave blank to configure inside app)" "")"
            CUSTROLL_SERVER_URL="$default_srv" bash "$SCRIPT_DIR/build_android.sh"
            ;;
        2)
            bash "$SCRIPT_DIR/build_windows.sh"
            ;;
        0) return 0 ;;
        *) echo "Invalid option." ;;
    esac
}

step_status_and_tests() {
    echo ""
    echo "=== Step 8: Service Status, Health Check & Unit Tests ==="
    local host port
    host="$(load_env_value HOST "127.0.0.1")"
    port="$(load_env_value PORT "8765")"

    echo "--- systemd status ---"
    run_root systemctl status "$SERVICE_NAME" --no-pager -l | head -n 20 || true

    echo ""
    echo "--- Local /health check ---"
    if curl -fsS "http://${host}:${port}/health"; then
        echo ""
    else
        echo "Health check failed on http://${host}:${port}/health"
    fi

    echo ""
    echo "--- Server Unit & Integration Tests (Rust) ---"
    ensure_rust_toolchain
    if command -v cargo >/dev/null 2>&1; then
        (cd "$SERVER_DIR" && cargo test -- --test-threads=1)
    else
        echo "Rust/cargo not installed yet. Run Step 2 or Step 4 first."
    fi

    echo ""
    if prompt_yes_no "Show last 30 lines of Custroll server logs?" "N"; then
        run_root journalctl -u "$SERVICE_NAME" -n 30 --no-pager || true
    fi
}

step_update_from_github() {
    echo ""
    echo "=== Step 9: Update Custroll Server from GitHub ==="
    if [ ! -d "$SCRIPT_DIR/.git" ]; then
        echo "This directory is not a git clone. Clone the repository from GitHub to use automatic updates."
        return 1
    fi
    (cd "$SCRIPT_DIR" && git pull --ff-only)
    ensure_rust_toolchain
    (cd "$SERVER_DIR" && cargo build --release)
    if run_root systemctl list-unit-files | grep -q "^${SERVICE_NAME}.service"; then
        run_root systemctl restart "$SERVICE_NAME"
        echo "Custroll Rust server rebuilt and restarted."
    else
        echo "Repository updated and Rust server rebuilt."
    fi
}

step_full_guided_setup() {
    echo ""
    echo "=== Step 1: Full Guided Server Setup ==="
    echo "This will:"
    echo "  1. Install system dependencies (Rust toolchain, Nginx, Certbot)"
    echo "  2. Configure .env, compile the Rust server (cargo build --release), and install systemd service"
    echo "  3. Configure your domain, Nginx WebSocket reverse proxy, and Let's Encrypt HTTPS"
    echo "  4. Verify health and run server tests"
    echo ""
    if ! prompt_yes_no "Proceed with full guided setup?" "Y"; then
        return 0
    fi
    step_install_dependencies
    step_configure_server_and_service
    if prompt_yes_no "Configure a domain with Nginx + Let's Encrypt HTTPS now?" "Y"; then
        step_configure_nginx_ssl
        run_root systemctl restart "$SERVICE_NAME" || true
    fi
    step_status_and_tests
    local pub_url
    pub_url="$(load_env_value PUBLIC_BASE_URL "http://localhost:8765")"
    echo ""
    echo "Setup complete!"
    echo "1. Download Custroll for Android or Windows from GitHub Releases:"
    echo "   https://github.com/$(load_env_value GITHUB_REPO "$GITHUB_REPO_DEFAULT")/releases/latest"
    echo "2. Enter your server URL in Custroll Settings (or First-Use screen):"
    echo "   ${pub_url}"
}

show_menu() {
    echo ""
    echo "=========================================="
    echo " Custroll Self-Hosted Server Setup Menu"
    echo "=========================================="
    echo " 1. Full Guided Server Setup (Recommended)"
    echo " 2. Install System Dependencies"
    echo " 3. Configure Domain, Nginx & HTTPS (SSL)"
    echo " 4. Configure Server (.env, Rust build, systemd)"
    echo " 5. Pairing Code Management"
    echo " 6. Install Optional Build Toolchains"
    echo " 7. Build Android APK / Windows EXE"
    echo " 8. Check Status, Health, Logs & Run Tests"
    echo " 9. Update Server from GitHub & Restart"
    echo " 0. Exit"
    echo "=========================================="
}

main() {
    while true; do
        show_menu
        local choice=""
        read -r -p "Enter your choice [0-9]: " choice
        case "$choice" in
            1) step_full_guided_setup; pause_enter ;;
            2) step_install_dependencies; pause_enter ;;
            3) step_configure_nginx_ssl; pause_enter ;;
            4) step_configure_server_and_service; pause_enter ;;
            5) step_manage_codes; pause_enter ;;
            6) step_install_build_toolchains; pause_enter ;;
            7) step_build_apps; pause_enter ;;
            8) step_status_and_tests; pause_enter ;;
            9) step_update_from_github; pause_enter ;;
            0)
                echo "Goodbye!"
                exit 0
                ;;
            *)
                echo "Invalid choice. Please enter a number from 0 to 9."
                ;;
        esac
    done
}

main "$@"
