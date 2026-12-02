#!/usr/bin/env bash

set -Eeuo pipefail

# ==============================================================================
# 多域名 Cloudflare DNS + acme.sh SSL 证书 + Nginx 200 测速伪装站一键部署脚本
# （100% 兼容原有 acme.sh 单域名脚本，支持自动接管/迁移旧域名并释放公网 443 端口）
# ==============================================================================

# 可选固定配置（公开仓库保持为空即可；若为空，脚本会自动读取 /root/.acme.sh/account.conf 已存 Token 或交互提示输入）
CF_API_TOKEN="${CF_API_TOKEN:-}"

# Cloudflare 是否开启小云朵代理（中转直连必须为 false）
CF_PROXIED=false

# ==============================================================================
# 基础输出函数
# ==============================================================================
GREEN="\033[32m"
YELLOW="\033[33m"
RED="\033[31m"
CYAN="\033[36m"
NC="\033[0m"

info()  { echo -e "${GREEN}[+]${NC} $*"; }
warn()  { echo -e "${YELLOW}[!]${NC} $*"; }
error() { echo -e "${RED}[×]${NC} $*" >&2; exit 1; }

if [[ $EUID -ne 0 ]]; then
    error "请使用 root 用户运行此脚本"
fi

# ==============================================================================
# 1. 安装基础组件（与原脚本保持完全一致，使用 acme.sh，不混用 certbot）
# ==============================================================================
ensure_dependencies() {
    local missing=()
    command -v nginx >/dev/null 2>&1   || missing+=("nginx")
    command -v curl >/dev/null 2>&1    || missing+=("curl")
    command -v jq >/dev/null 2>&1      || missing+=("jq")
    command -v openssl >/dev/null 2>&1 || missing+=("openssl")
    command -v crontab >/dev/null 2>&1 || missing+=("cron")
    command -v ss >/dev/null 2>&1      || missing+=("iproute2")

    if (( ${#missing[@]} > 0 )); then
        info "安装缺失组件：${missing[*]} ..."
        apt-get update -y -qq
        DEBIAN_FRONTEND=noninteractive apt-get install -y -qq \
            nginx curl jq ca-certificates openssl cron iproute2
    fi

    systemctl enable nginx >/dev/null 2>&1 || true
    systemctl enable --now cron >/dev/null 2>&1 || true
}

nginx_supports_http2_directive() {
    local ver major minor patch
    ver=$(nginx -v 2>&1 | sed -nE 's/.*nginx\/([0-9]+)\.([0-9]+)\.([0-9]+).*/\1 \2 \3/p')
    [[ -z "$ver" ]] && return 1
    read -r major minor patch <<< "$ver"
    if (( major > 1 )) || (( major == 1 && minor > 25 )) || (( major == 1 && minor == 25 && patch >= 1 )); then
        return 0
    fi
    return 1
}

ensure_dependencies

echo
echo -e "${CYAN}============================================================${NC}"
echo -e "${CYAN}  多域名 acme.sh 证书 + 网络测速伪装站 (HTTP 200) 部署工具  ${NC}"
echo -e "${CYAN}============================================================${NC}"
echo

# ==============================================================================
# 2. 输入多域名 & 选择监听模式 & 检测旧版占用 443 的站点
# ==============================================================================
read -rp "请输入要配置的域名（多个域名用空格或逗号分隔，如 de01.example.com de02.example.com）: " RAW_DOMAINS

RAW_DOMAINS="${RAW_DOMAINS//,/ }"
declare -a DOMAINS=()
declare -A SEEN_DOMAINS=()

add_domain() {
    local d="$1"
    d=$(echo "$d" | tr '[:upper:]' '[:lower:]' | xargs)
    d="${d#http://}"
    d="${d#https://}"
    d="${d%%/*}"
    [[ -z "$d" ]] && return 0

    if ! [[ "$d" =~ ^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}$ ]]; then
        error "域名格式不正确：$d"
    fi

    if [[ -z "${SEEN_DOMAINS[$d]:-}" ]]; then
        SEEN_DOMAINS[$d]=1
        DOMAINS+=("$d")
    fi
}

for item in $RAW_DOMAINS; do
    add_domain "$item"
done

echo
echo "请选择 Nginx HTTPS 监听模式："
echo "  1) 本地回源模式 127.0.0.1:10443 （推荐：将公网 443 腾给 relay-node 多 SNI 分流）"
echo "  2) 公网直连模式 0.0.0.0:443 & [::]:443 （Nginx 直接监听公网 443）"
read -rp "请输入选项 [1/2，默认 1]: " LISTEN_MODE
LISTEN_MODE="${LISTEN_MODE:-1}"

INTERNAL_HTTPS_PORT="10443"
if [[ "$LISTEN_MODE" == "1" ]]; then
    read -rp "请输入本地 HTTPS 回源监听端口 [默认 10443]: " INPUT_PORT
    INTERNAL_HTTPS_PORT="${INPUT_PORT:-10443}"
    if ! [[ "$INTERNAL_HTTPS_PORT" =~ ^[0-9]+$ ]] || (( INTERNAL_HTTPS_PORT < 1 || INTERNAL_HTTPS_PORT > 65535 )); then
        error "端口号无效：$INTERNAL_HTTPS_PORT"
    fi
    VERIFY_PORT="$INTERNAL_HTTPS_PORT"
    LISTEN_SUMMARY="127.0.0.1:${INTERNAL_HTTPS_PORT}"
elif [[ "$LISTEN_MODE" == "2" ]]; then
    VERIFY_PORT="443"
    LISTEN_SUMMARY="0.0.0.0:443, [::]:443"
else
    error "无效的监听模式选项：$LISTEN_MODE"
fi

echo
read -rp "是否将本机公网 IP 添加到 Cloudflare DNS A 记录？（入口中转机选 Y；后端落地机选 n 仅签证书不暴露落地 IP）[Y/n]: " UPDATE_DNS_A
UPDATE_DNS_A="${UPDATE_DNS_A:-Y}"

AVAILABLE_DIR="/etc/nginx/sites-available"
ENABLED_DIR="/etc/nginx/sites-enabled"
mkdir -p "$AVAILABLE_DIR" "$ENABLED_DIR"

if (( ${#DOMAINS[@]} == 0 )); then
    error "未输入任何有效域名"
fi

info "本次仅部署您指定的 ${#DOMAINS[@]} 个域名（自动忽略并停用未在列表中的旧站点）：${DOMAINS[*]}"

# 清理此前如果误装了 certbot 可能留在系统里的定时器
if command -v systemctl >/dev/null 2>&1 && systemctl list-unit-files 2>/dev/null | grep -q '^certbot\.timer'; then
    systemctl disable --now certbot.timer >/dev/null 2>&1 || true
fi

# ==============================================================================
# 3. 读取 / 校验 Cloudflare API Token（自动兼容 acme.sh 已保存的 Token！）
# ==============================================================================
ACME_HOME="/root/.acme.sh"
ACME_SH="${ACME_HOME}/acme.sh"
ACME_ACCOUNT_CONF="${ACME_HOME}/account.conf"
CF_CRED_BACKUP="/etc/letsencrypt/cloudflare.ini"

if [[ -z "$CF_API_TOKEN" || "$CF_API_TOKEN" == "这里填写你的Cloudflare_API_Token" ]]; then
    CF_API_TOKEN=""
    # 1. 优先从原脚本 acme.sh 的 account.conf 自动提取 SAVED_CF_Token
    if [[ -f "$ACME_ACCOUNT_CONF" ]]; then
        CF_API_TOKEN=$(awk -F'=' '/^SAVED_CF_Token=/ {v=$2; gsub(/^[\x27"]|[\x27"]$/, "", v); gsub(/[[:space:]]/, "", v); print v; exit}' "$ACME_ACCOUNT_CONF" || true)
    fi
    # 2. 其次尝试读取 /etc/letsencrypt/cloudflare.ini
    if [[ -z "$CF_API_TOKEN" && -f "$CF_CRED_BACKUP" ]]; then
        CF_API_TOKEN=$(awk -F'=' '/dns_cloudflare_api_token/ {gsub(/[[:space:]]/, "", $2); print $2; exit}' "$CF_CRED_BACKUP" || true)
    fi

    if [[ -n "$CF_API_TOKEN" ]]; then
        echo
        read -rp "检测到本机已保存的 Cloudflare API Token，是否直接沿用？[Y/n]: " USE_SAVED_CF
        USE_SAVED_CF="${USE_SAVED_CF:-Y}"
        if ! [[ "$USE_SAVED_CF" =~ ^[Yy]$ ]]; then
            CF_API_TOKEN=""
        fi
    fi

    if [[ -z "$CF_API_TOKEN" ]]; then
        echo
        read -rsp "请输入 Cloudflare API Token（需 Zone:Read + DNS:Edit 权限，输入不回显）: " CF_API_TOKEN
        echo
        CF_API_TOKEN=$(echo "$CF_API_TOKEN" | xargs)
    fi
fi

NEED_CF_API=1
cert_is_valid_30d() {
    local cert_file="$1"
    [[ -f "$cert_file" ]] && openssl x509 -in "$cert_file" -noout -checkend 2592000 >/dev/null 2>&1
}

CF_API="https://api.cloudflare.com/client/v4"
CF_AUTH_HEADER=(
    -H "Authorization: Bearer ${CF_API_TOKEN}"
    -H "Content-Type: application/json"
)

if (( NEED_CF_API == 1 )); then
    if [[ -z "$CF_API_TOKEN" ]]; then
        error "Cloudflare API Token 不能为空"
    fi
    info "正在验证 Cloudflare API Token ..."
    CF_VERIFY=$(curl -fsS "${CF_AUTH_HEADER[@]}" "${CF_API}/zones?per_page=1" 2>/dev/null || true)
    if [[ "$(echo "$CF_VERIFY" | jq -r '.success // false' 2>/dev/null)" != "true" ]]; then
        error "Cloudflare API Token 验证失败，请检查权限（Zone -> Zone -> Read, Zone -> DNS -> Edit）"
    fi
    info "Cloudflare API Token 验证通过"
fi

# ==============================================================================
# 4. 获取服务器公网 IPv4 并在 Cloudflare 新增 A 记录（保留其他同名 A 记录不动）
# ==============================================================================
declare -A ZONE_CACHE=()
declare -A DOMAIN_ZONE_ID=()

find_zone_id() {
    local domain="$1"
    local current="$domain"
    while [[ "$current" == *.* ]]; do
        if [[ -n "${ZONE_CACHE[$current]:-}" ]]; then
            echo "${ZONE_CACHE[$current]}"
            return 0
        fi
        local resp found_id
        resp=$(curl -fsS "${CF_AUTH_HEADER[@]}" "${CF_API}/zones?name=${current}&status=active" 2>/dev/null || true)
        found_id=$(echo "$resp" | jq -r '.result[0].id // empty' 2>/dev/null || true)
        if [[ -n "$found_id" ]]; then
            ZONE_CACHE[$current]="$found_id"
            echo "$found_id"
            return 0
        fi
        current="${current#*.}"
    done
    return 1
}

if (( NEED_CF_API == 1 )); then
    if [[ "$UPDATE_DNS_A" =~ ^[Yy]$ ]]; then
        info "获取服务器公网 IPv4..."
        SERVER_IP=""
        for ip_url in "https://api.ipify.org" "https://api4.ipify.org" "https://ipv4.icanhazip.com"; do
            SERVER_IP=$(curl -4 -fsS --max-time 10 "$ip_url" 2>/dev/null | xargs || true)
            [[ "$SERVER_IP" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]] && break
        done

        if ! [[ "$SERVER_IP" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]]; then
            error "无法获取服务器公网 IPv4"
        fi
        info "服务器公网 IP：$SERVER_IP"

        for domain in "${DOMAINS[@]}"; do
            zone_id=$(find_zone_id "$domain" || true)
            if [[ -z "$zone_id" ]]; then
                error "无法找到域名 ${domain} 对应的 Cloudflare Zone，请检查域名是否已接入 Cloudflare"
            fi
            DOMAIN_ZONE_ID[$domain]="$zone_id"

            # 完全沿用您原脚本逻辑：仅当当前服务器 IP 的 A 记录不存在时新增，绝不覆盖其他同名 A 记录
            dns_resp=$(curl -fsS "${CF_AUTH_HEADER[@]}" "${CF_API}/zones/${zone_id}/dns_records?type=A&name=${domain}")
            if [[ "$(echo "$dns_resp" | jq -r '.success')" != "true" ]]; then
                echo "$dns_resp" | jq . >&2 || true
                error "[${domain}] Cloudflare DNS 记录查询失败"
            fi

            current_ip_record_id=$(echo "$dns_resp" | jq -r --arg ip "$SERVER_IP" 'first(.result[]? | select(.content == $ip) | .id) // empty')
            if [[ -n "$current_ip_record_id" ]]; then
                info "[${domain}] 当前服务器 IP (${SERVER_IP}) 的 A 记录已存在，跳过重复新增"
            else
                dns_data=$(jq -n \
                    --arg type "A" \
                    --arg name "$domain" \
                    --arg content "$SERVER_IP" \
                    --argjson proxied "$CF_PROXIED" \
                    '{type: $type, name: $name, content: $content, ttl: 60, proxied: $proxied}')

                result=$(curl -fsS -X POST "${CF_AUTH_HEADER[@]}" "${CF_API}/zones/${zone_id}/dns_records" --data "$dns_data")
                if [[ "$(echo "$result" | jq -r '.success')" != "true" ]]; then
                    echo "$result" | jq . >&2 || true
                    error "[${domain}] Cloudflare DNS A 记录新增失败"
                fi
                info "[${domain}] DNS A 记录新增成功 -> ${SERVER_IP}（其他同名 A 记录全部保留）"
            fi
        done
    else
        info "已跳过 Cloudflare DNS A 记录写入（仅使用 DNS TXT 验证签发证书，不暴露本机 IP）"
    fi
fi

# ==============================================================================
# 5. 安装 acme.sh 并按需签发 / 沿用 SSL 证书
# ==============================================================================
ensure_acme_sh() {
    local installer="/tmp/acme-install.sh"
    if [[ ! -x "$ACME_SH" || ! -f "${ACME_HOME}/dnsapi/dns_cf.sh" ]]; then
        info "安装 acme.sh..."
        if ! curl -fsSL --retry 3 --retry-delay 2 --connect-timeout 15 --max-time 120 \
            https://raw.githubusercontent.com/acmesh-official/acme.sh/master/acme.sh -o "$installer"; then
            error "acme.sh 下载失败，请检查服务器是否能访问 raw.githubusercontent.com"
        fi
        chmod 700 "$installer"
        sh "$installer" --install-online --home "$ACME_HOME" --config-home "$ACME_HOME" --nocron --noprofile
        rm -f "$installer"
    fi
    chmod 700 "$ACME_HOME"
    "$ACME_SH" --install-cronjob --home "$ACME_HOME" --config-home "$ACME_HOME" >/dev/null
}

declare -A DOMAIN_CERT=()
declare -A DOMAIN_KEY=()

for domain in "${DOMAINS[@]}"; do
    existing_conf="${AVAILABLE_DIR}/${domain}"
    [[ -L "$existing_conf" ]] && existing_conf=$(readlink -f "$existing_conf" || echo "$existing_conf")

    cert_path=""
    key_path=""

    # 优先读取现有 Nginx 配置中的证书路径
    if [[ -f "$existing_conf" ]]; then
        cert_path=$(awk '$1 == "ssl_certificate" { v=$2; sub(/;$/, "", v); print v; exit }' "$existing_conf" || true)
        key_path=$(awk '$1 == "ssl_certificate_key" { v=$2; sub(/;$/, "", v); print v; exit }' "$existing_conf" || true)
        if [[ "$cert_path" == *'$'* || "$key_path" == *'$'* ]]; then
            cert_path=""
            key_path=""
        fi
    fi

    if [[ -z "$cert_path" || ! -f "$cert_path" ]]; then
        cert_path="/etc/letsencrypt/live/${domain}/fullchain.pem"
        key_path="/etc/letsencrypt/live/${domain}/privkey.pem"
    fi

    # 若证书已存在且剩余有效期 > 30 天，直接沿用，无需重复申请，彻底避免冲突！
    if [[ -f "$cert_path" && -f "$key_path" ]] && cert_is_valid_30d "$cert_path"; then
        info "[${domain}] 检测到有效现有证书（剩余 >30 天），直接沿用：${cert_path}"
        DOMAIN_CERT[$domain]="$cert_path"
        DOMAIN_KEY[$domain]="$key_path"
        continue
    fi

    # 需要用 acme.sh 签发新证书
    ensure_acme_sh

    zone_id="${DOMAIN_ZONE_ID[$domain]:-}"
    if [[ -z "$zone_id" ]]; then
        zone_id=$(find_zone_id "$domain" || true)
    fi
    if [[ -z "$zone_id" ]]; then
        error "[${domain}] 无法获取 Cloudflare Zone ID，无法签发证书"
    fi

    info "[${domain}] 正在通过 acme.sh (Cloudflare DNS) 申请 Let's Encrypt ECC 证书..."
    export CF_Token="$CF_API_TOKEN"
    export CF_Zone_ID="$zone_id"

    set +e
    "$ACME_SH" --issue \
        --home "$ACME_HOME" \
        --config-home "$ACME_HOME" \
        --server letsencrypt \
        --dns dns_cf \
        --dnssleep 20 \
        --keylength ec-256 \
        -d "$domain"
    acme_rc=$?
    set -e

    if [[ "$acme_rc" -ne 0 && "$acme_rc" -ne 2 ]]; then
        unset CF_Token CF_Zone_ID
        error "[${domain}] Let's Encrypt SSL 证书申请失败（退出码 ${acme_rc}）"
    fi

    # 若之前 certbot 创建过同名符号链接目录，清理该子目录内的残留软链后再由 acme.sh 写入实体文件
    cert_dir="/etc/letsencrypt/live/${domain}"
    mkdir -p "$cert_dir"
    chmod 700 "$cert_dir"
    cert_path="${cert_dir}/fullchain.pem"
    key_path="${cert_dir}/privkey.pem"
    [[ -L "$cert_path" ]] && rm -f "$cert_path"
    [[ -L "$key_path" ]]  && rm -f "$key_path"

    rm -f "/usr/local/sbin/sync-${domain}-tls-to-v2node.sh"
    rm -f "/etc/letsencrypt/renewal-hooks/deploy/sync-${domain}-tls-to-v2node.sh"

    if ! "$ACME_SH" --install-cert \
        --home "$ACME_HOME" \
        --config-home "$ACME_HOME" \
        --ecc \
        -d "$domain" \
        --key-file "$key_path" \
        --fullchain-file "$cert_path" \
        --reloadcmd "systemctl is-active --quiet nginx && systemctl reload nginx || true"; then
        unset CF_Token CF_Zone_ID
        error "[${domain}] SSL 证书安装到 ${cert_dir} 失败"
    fi

    unset CF_Token CF_Zone_ID
    chmod 600 "$key_path"
    chmod 644 "$cert_path"

    DOMAIN_CERT[$domain]="$cert_path"
    DOMAIN_KEY[$domain]="$key_path"
    info "[${domain}] SSL 证书申请并安装成功"
done

# ==============================================================================
# 6. 生成 HTTP 200 零刷流风险测速伪装页 (/var/www/edge-speedtest)
#    仅开放 <1KB 的真实 RTT 延迟 / 抖动 / 丢包探测，物理移除大体积测速块，彻底防刷流量
# ==============================================================================
WEB_ROOT="/var/www/edge-speedtest"
mkdir -p "$WEB_ROOT"
chmod 755 /var /var/www "$WEB_ROOT"

# 确保移除旧版可能留下的测速载荷大文件
rm -f "${WEB_ROOT}/chunk.bin"

cat > "${WEB_ROOT}/index.html" <<'HTML_EOF'
<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>FiberPulse · 宽带延迟与线路测速</title>
<style>
  :root {
    --fp-canvas: #f3f6f8;
    --fp-surface: #ffffff;
    --fp-subtle: #f8fafc;
    --fp-line: #e2e8f0;
    --fp-line-strong: #cbd5e1;
    --fp-ink: #0f172a;
    --fp-ink-2: #475569;
    --fp-ink-3: #64748b;
    --fp-brand: #0f766e;
    --fp-brand-bright: #14b8a6;
    --fp-brand-soft: #ecfdf5;
    --fp-amber: #d97706;
    --fp-amber-soft: #fffbeb;
    --fp-coral: #c2410c;
    --fp-coral-soft: #fff7ed;
    --fp-radius: 16px;
    --fp-shadow: 0 12px 32px rgba(15, 23, 42, 0.06), 0 1px 2px rgba(15, 23, 42, 0.04);
  }
  *, *::before, *::after { box-sizing: border-box; margin: 0; padding: 0; }
  body {
    min-height: 100vh;
    font-family: "Inter", "PingFang SC", "HarmonyOS Sans SC", "Microsoft YaHei", system-ui, -apple-system, sans-serif;
    color: var(--fp-ink);
    background:
      radial-gradient(900px 420px at 12% -5%, rgba(20, 184, 166, 0.11), transparent 60%),
      radial-gradient(760px 380px at 92% 0%, rgba(14, 165, 233, 0.08), transparent 58%),
      var(--fp-canvas);
    display: flex;
    flex-direction: column;
    line-height: 1.5;
    -webkit-font-smoothing: antialiased;
  }
  .fp-shell {
    width: 100%;
    max-width: 980px;
    margin: 0 auto;
    padding: 28px 20px 36px;
    flex: 1;
    display: flex;
    flex-direction: column;
    gap: 22px;
  }
  .fp-topbar {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 14px;
    flex-wrap: wrap;
    padding: 14px 20px;
    background: var(--fp-surface);
    border: 1px solid var(--fp-line);
    border-radius: var(--fp-radius);
    box-shadow: var(--fp-shadow);
  }
  .fp-brand {
    display: flex;
    align-items: center;
    gap: 11px;
  }
  .fp-logo {
    width: 34px;
    height: 34px;
    border-radius: 10px;
    background: linear-gradient(135deg, var(--fp-brand), var(--fp-brand-bright));
    display: grid;
    place-items: center;
    flex-shrink: 0;
  }
  .fp-brand-text strong {
    display: block;
    font-size: 16px;
    font-weight: 700;
    letter-spacing: -0.01em;
  }
  .fp-brand-text span {
    display: block;
    font-size: 12px;
    color: var(--fp-ink-3);
  }
  .fp-chips {
    display: flex;
    align-items: center;
    gap: 8px;
    flex-wrap: wrap;
  }
  .fp-chip {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    padding: 5px 11px;
    border-radius: 999px;
    font-size: 12px;
    font-weight: 500;
    color: var(--fp-ink-2);
    background: var(--fp-subtle);
    border: 1px solid var(--fp-line);
    font-family: ui-monospace, "SFMono-Regular", Menlo, Consolas, monospace;
  }
  .fp-chip.online {
    color: var(--fp-brand);
    background: var(--fp-brand-soft);
    border-color: rgba(15, 118, 110, 0.22);
  }
  .fp-pulse-dot {
    width: 7px;
    height: 7px;
    border-radius: 50%;
    background: var(--fp-brand-bright);
    box-shadow: 0 0 0 3px rgba(20, 184, 166, 0.2);
  }
  .fp-grid {
    display: grid;
    grid-template-columns: 1.08fr 0.92fr;
    gap: 20px;
    align-items: stretch;
  }
  @media (max-width: 820px) {
    .fp-grid { grid-template-columns: 1fr; }
  }
  .fp-card {
    background: var(--fp-surface);
    border: 1px solid var(--fp-line);
    border-radius: var(--fp-radius);
    box-shadow: var(--fp-shadow);
    padding: 24px;
  }
  .fp-stage {
    display: flex;
    flex-direction: column;
    justify-content: space-between;
    gap: 18px;
  }
  .fp-tabs {
    display: inline-grid;
    grid-template-columns: 1fr 1fr;
    gap: 4px;
    padding: 4px;
    background: var(--fp-subtle);
    border: 1px solid var(--fp-line);
    border-radius: 12px;
    width: 100%;
  }
  .fp-tab {
    border: none;
    background: transparent;
    color: var(--fp-ink-2);
    font-size: 13px;
    font-weight: 600;
    padding: 9px 12px;
    border-radius: 9px;
    cursor: pointer;
    transition: background 0.16s ease, color 0.16s ease, box-shadow 0.16s ease;
  }
  .fp-tab.active {
    background: var(--fp-surface);
    color: var(--fp-brand);
    box-shadow: 0 1px 4px rgba(15, 23, 42, 0.08);
  }
  .fp-pane { display: none; flex-direction: column; align-items: center; gap: 16px; }
  .fp-pane.active { display: flex; }
  .fp-dial-wrap {
    width: 100%;
    max-width: 300px;
    margin: 6px auto 0;
    position: relative;
  }
  .fp-dial-svg { width: 100%; height: auto; display: block; overflow: visible; }
  .fp-dial-readout {
    position: absolute;
    left: 0;
    right: 0;
    bottom: 16px;
    text-align: center;
  }
  .fp-dial-num {
    font-family: ui-monospace, "SFMono-Regular", Menlo, Consolas, monospace;
    font-size: 42px;
    font-weight: 700;
    letter-spacing: -0.03em;
    color: var(--fp-ink);
    line-height: 1.05;
    font-variant-numeric: tabular-nums;
  }
  .fp-dial-unit {
    font-size: 13px;
    font-weight: 600;
    color: var(--fp-ink-3);
    margin-left: 3px;
  }
  .fp-dial-caption {
    margin-top: 4px;
    font-size: 12px;
    color: var(--fp-ink-3);
  }
  .fp-scale-row {
    width: 100%;
    max-width: 264px;
    display: flex;
    justify-content: space-between;
    font-size: 11px;
    color: var(--fp-ink-3);
    font-family: ui-monospace, "SFMono-Regular", Menlo, Consolas, monospace;
    margin-top: -10px;
  }
  .fp-state-line {
    font-size: 13px;
    color: var(--fp-ink-2);
    text-align: center;
    min-height: 20px;
  }
  .fp-primary-btn {
    width: 100%;
    max-width: 280px;
    border: none;
    border-radius: 12px;
    padding: 13px 22px;
    font-size: 14px;
    font-weight: 600;
    color: #ffffff;
    background: linear-gradient(135deg, #0f766e, #0d9488);
    box-shadow: 0 8px 20px rgba(15, 118, 110, 0.24);
    cursor: pointer;
    transition: transform 0.14s ease, box-shadow 0.14s ease, opacity 0.14s ease;
  }
  .fp-primary-btn:hover:not(:disabled) {
    transform: translateY(-1px);
    box-shadow: 0 10px 24px rgba(15, 118, 110, 0.3);
  }
  .fp-primary-btn:disabled { opacity: 0.6; cursor: not-allowed; }
  .fp-gate-box {
    width: 100%;
    padding: 18px;
    border-radius: 12px;
    background: var(--fp-subtle);
    border: 1px dashed var(--fp-line-strong);
    display: flex;
    flex-direction: column;
    gap: 12px;
    margin: 12px 0;
  }
  .fp-gate-box h2 {
    font-size: 15px;
    font-weight: 600;
    color: var(--fp-ink);
  }
  .fp-gate-box p {
    font-size: 13px;
    color: var(--fp-ink-2);
  }
  .fp-gate-form {
    display: flex;
    gap: 8px;
    flex-wrap: wrap;
  }
  .fp-input {
    flex: 1;
    min-width: 170px;
    padding: 10px 12px;
    border-radius: 10px;
    border: 1px solid var(--fp-line-strong);
    background: var(--fp-surface);
    color: var(--fp-ink);
    font-size: 13px;
    outline: none;
  }
  .fp-input:focus {
    border-color: var(--fp-brand);
    box-shadow: 0 0 0 3px rgba(15, 118, 110, 0.12);
  }
  .fp-gate-submit {
    border: none;
    border-radius: 10px;
    padding: 10px 16px;
    font-size: 13px;
    font-weight: 600;
    color: #ffffff;
    background: var(--fp-ink);
    cursor: pointer;
  }
  .fp-gate-submit:hover { opacity: 0.9; }
  .fp-gate-msg {
    display: none;
    font-size: 12.5px;
    color: var(--fp-coral);
    background: var(--fp-coral-soft);
    border: 1px solid rgba(194, 65, 12, 0.22);
    border-radius: 9px;
    padding: 9px 12px;
  }
  .fp-side {
    display: flex;
    flex-direction: column;
    gap: 16px;
  }
  .fp-kpis {
    display: grid;
    grid-template-columns: repeat(2, 1fr);
    gap: 12px;
  }
  .fp-kpi {
    background: var(--fp-subtle);
    border: 1px solid var(--fp-line);
    border-radius: 12px;
    padding: 14px 16px;
  }
  .fp-kpi-label {
    font-size: 12px;
    color: var(--fp-ink-3);
    font-weight: 500;
  }
  .fp-kpi-val {
    margin-top: 6px;
    font-family: ui-monospace, "SFMono-Regular", Menlo, Consolas, monospace;
    font-size: 23px;
    font-weight: 700;
    color: var(--fp-ink);
    font-variant-numeric: tabular-nums;
  }
  .fp-kpi-val small {
    font-size: 12px;
    font-weight: 500;
    color: var(--fp-ink-3);
    margin-left: 3px;
  }
  .fp-chart-card {
    background: var(--fp-subtle);
    border: 1px solid var(--fp-line);
    border-radius: 12px;
    padding: 14px 16px;
    display: flex;
    flex-direction: column;
    gap: 12px;
  }
  .fp-chart-head {
    display: flex;
    justify-content: space-between;
    align-items: center;
    gap: 8px;
  }
  .fp-chart-head span {
    font-size: 12.5px;
    font-weight: 600;
    color: var(--fp-ink-2);
  }
  .fp-grade {
    font-size: 11.5px;
    font-weight: 600;
    padding: 3px 9px;
    border-radius: 999px;
    background: var(--fp-surface);
    border: 1px solid var(--fp-line);
    color: var(--fp-ink-3);
  }
  .fp-grade.good { color: var(--fp-brand); background: var(--fp-brand-soft); border-color: rgba(15, 118, 110, 0.25); }
  .fp-grade.mid { color: var(--fp-amber); background: var(--fp-amber-soft); border-color: rgba(217, 119, 6, 0.25); }
  .fp-grade.slow { color: var(--fp-coral); background: var(--fp-coral-soft); border-color: rgba(194, 65, 12, 0.25); }
  .fp-bars {
    height: 76px;
    display: grid;
    grid-template-columns: repeat(10, 1fr);
    gap: 6px;
    align-items: end;
    padding-top: 8px;
  }
  .fp-bar-col {
    height: 100%;
    display: flex;
    align-items: flex-end;
    background: rgba(226, 232, 240, 0.45);
    border-radius: 6px;
    overflow: hidden;
  }
  .fp-bar-fill {
    width: 100%;
    height: 10%;
    background: #cbd5e1;
    border-radius: 6px 6px 2px 2px;
    transition: height 0.24s ease, background 0.24s ease;
  }
  .fp-meta {
    display: grid;
    grid-template-columns: repeat(2, 1fr);
    gap: 10px 14px;
    padding-top: 12px;
    border-top: 1px solid var(--fp-line);
    font-size: 12px;
  }
  .fp-meta dt { color: var(--fp-ink-3); }
  .fp-meta dd {
    color: var(--fp-ink);
    font-weight: 600;
    margin-top: 2px;
    font-family: ui-monospace, "SFMono-Regular", Menlo, Consolas, monospace;
    word-break: break-all;
  }
  .fp-foot {
    text-align: center;
    font-size: 12px;
    color: var(--fp-ink-3);
    padding: 4px 8px;
  }
</style>
</head>
<body>
  <div class="fp-shell">
    <header class="fp-topbar">
      <div class="fp-brand">
        <div class="fp-logo" aria-hidden="true">
          <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="#ffffff" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round">
            <polyline points="2 13 6 13 9 5 14 19 17 13 22 13" />
          </svg>
        </div>
        <div class="fp-brand-text">
          <strong>FiberPulse 线路测速</strong>
          <span>宽带往返延迟与链路抖动诊断</span>
        </div>
      </div>
      <div class="fp-chips">
        <span class="fp-chip online"><span class="fp-pulse-dot"></span>探针就绪</span>
        <span class="fp-chip" id="fpHostChip">检测中...</span>
        <span class="fp-chip" id="fpProtoChip">HTTPS</span>
      </div>
    </header>

    <main class="fp-grid">
      <section class="fp-card fp-stage">
        <div class="fp-tabs" role="tablist">
          <button type="button" class="fp-tab active" data-fp-tab="latency" aria-selected="true">延迟与稳定性</button>
          <button type="button" class="fp-tab" data-fp-tab="bandwidth" aria-selected="false">全速带宽压测</button>
        </div>

        <div class="fp-pane active" id="fpPaneLatency">
          <div class="fp-dial-wrap">
            <svg class="fp-dial-svg" viewBox="0 0 260 155" aria-label="平均延迟仪表盘">
              <defs>
                <linearGradient id="fpArcGrad" x1="0%" y1="0%" x2="100%" y2="0%">
                  <stop offset="0%" stop-color="#14b8a6" />
                  <stop offset="100%" stop-color="#0f766e" />
                </linearGradient>
              </defs>
              <path d="M 28 134 A 102 102 0 0 1 232 134" fill="none" stroke="#e2e8f0" stroke-width="14" stroke-linecap="round" />
              <path id="fpArc" d="M 28 134 A 102 102 0 0 1 232 134" fill="none" stroke="url(#fpArcGrad)" stroke-width="14" stroke-linecap="round" stroke-dasharray="320.44" stroke-dashoffset="320.44" style="transition: stroke-dashoffset 0.28s ease, stroke 0.25s ease;" />
            </svg>
            <div class="fp-dial-readout">
              <div><span class="fp-dial-num" id="fpMainVal">--</span><span class="fp-dial-unit">ms</span></div>
              <div class="fp-dial-caption">平均往返延迟</div>
            </div>
          </div>
          <div class="fp-scale-row">
            <span>0 ms</span>
            <span>125 ms</span>
            <span>250+ ms</span>
          </div>
          <p class="fp-state-line" id="fpStateLine">点击下方按钮启动 10 轮轻量级无损链路测速</p>
          <button type="button" class="fp-primary-btn" id="fpRunBtn">开始线路测速</button>
        </div>

        <div class="fp-pane" id="fpPaneBandwidth">
          <div class="fp-gate-box">
            <h2>大带宽吞吐压测入口</h2>
            <p>为避免公共接入点带宽被恶意占满，下行/上行并发压测仅面向已授权的运维诊断凭证开放。普通用户请使用「延迟与稳定性」完成实时线路体检。</p>
            <form class="fp-gate-form" id="fpAuthForm">
              <input class="fp-input" id="fpKeyInput" type="password" placeholder="请输入内部测速授权码 (Access Key)" autocomplete="off" />
              <button type="submit" class="fp-gate-submit">校验凭证</button>
            </form>
            <div class="fp-gate-msg" id="fpGateMsg"></div>
          </div>
        </div>
      </section>

      <section class="fp-card fp-side">
        <div class="fp-kpis">
          <div class="fp-kpi">
            <div class="fp-kpi-label">最低延迟</div>
            <div class="fp-kpi-val"><span id="fpMin">--</span><small>ms</small></div>
          </div>
          <div class="fp-kpi">
            <div class="fp-kpi-label">峰值延迟</div>
            <div class="fp-kpi-val"><span id="fpMax">--</span><small>ms</small></div>
          </div>
          <div class="fp-kpi">
            <div class="fp-kpi-label">抖动幅度</div>
            <div class="fp-kpi-val"><span id="fpJitter">--</span><small>ms</small></div>
          </div>
          <div class="fp-kpi">
            <div class="fp-kpi-label">丢包率</div>
            <div class="fp-kpi-val"><span id="fpLoss">--</span><small>%</small></div>
          </div>
        </div>

        <div class="fp-chart-card">
          <div class="fp-chart-head">
            <span>逐轮采样波形</span>
            <span class="fp-grade" id="fpGrade">等待测试</span>
          </div>
          <div class="fp-bars" id="fpBars"></div>
        </div>

        <dl class="fp-meta">
          <div>
            <dt>测速接入点</dt>
            <dd id="fpMetaHost">--</dd>
          </div>
          <div>
            <dt>安全传输层</dt>
            <dd id="fpMetaProto">--</dd>
          </div>
          <div>
            <dt>采样进度</dt>
            <dd id="fpMetaRound">0 / 10 轮</dd>
          </div>
          <div>
            <dt>最近完成时间</dt>
            <dd id="fpMetaTime">尚未测试</dd>
          </div>
        </dl>
      </section>
    </main>

    <footer class="fp-foot">
      FiberPulse Network Diagnostics · 轻量级 HTTP/TLS 响应测速接口（零大文件下载消耗）
    </footer>
  </div>

<script>
(function () {
  var ROUNDS = 10;
  var ARC_LEN = 320.44;
  var host = window.location.hostname || 'localhost';
  var proto = window.location.protocol.replace(':', '').toUpperCase();

  var elHostChip = document.getElementById('fpHostChip');
  var elProtoChip = document.getElementById('fpProtoChip');
  var elMetaHost = document.getElementById('fpMetaHost');
  var elMetaProto = document.getElementById('fpMetaProto');
  var elMetaRound = document.getElementById('fpMetaRound');
  var elMetaTime = document.getElementById('fpMetaTime');
  var elArc = document.getElementById('fpArc');
  var elMainVal = document.getElementById('fpMainVal');
  var elState = document.getElementById('fpStateLine');
  var elRunBtn = document.getElementById('fpRunBtn');
  var elMin = document.getElementById('fpMin');
  var elMax = document.getElementById('fpMax');
  var elJitter = document.getElementById('fpJitter');
  var elLoss = document.getElementById('fpLoss');
  var elGrade = document.getElementById('fpGrade');
  var elBars = document.getElementById('fpBars');
  var elAuthForm = document.getElementById('fpAuthForm');
  var elKeyInput = document.getElementById('fpKeyInput');
  var elGateMsg = document.getElementById('fpGateMsg');

  elHostChip.textContent = host;
  elProtoChip.textContent = proto + ' / TLS';
  elMetaHost.textContent = host;
  elMetaProto.textContent = proto === 'HTTPS' ? 'HTTPS (TLS 加密)' : proto;

  var barFills = [];
  for (var i = 0; i < ROUNDS; i++) {
    var col = document.createElement('div');
    col.className = 'fp-bar-col';
    var fill = document.createElement('div');
    fill.className = 'fp-bar-fill';
    col.appendChild(fill);
    elBars.appendChild(col);
    barFills.push(fill);
  }

  var tabs = document.querySelectorAll('[data-fp-tab]');
  tabs.forEach(function (btn) {
    btn.addEventListener('click', function () {
      var target = btn.getAttribute('data-fp-tab');
      tabs.forEach(function (t) {
        var on = t === btn;
        t.classList.toggle('active', on);
        t.setAttribute('aria-selected', on ? 'true' : 'false');
      });
      document.getElementById('fpPaneLatency').classList.toggle('active', target === 'latency');
      document.getElementById('fpPaneBandwidth').classList.toggle('active', target === 'bandwidth');
    });
  });

  elAuthForm.addEventListener('submit', function (ev) {
    ev.preventDefault();
    var code = (elKeyInput.value || '').trim();
    elGateMsg.style.display = 'block';
    if (!code) {
      elGateMsg.textContent = '请先输入测速授权码后再执行校验。';
      return;
    }
    elGateMsg.textContent = '授权码校验失败：当前公共测速点未开放免密高负载压测，请使用标准延迟探测模式。';
    elKeyInput.value = '';
  });

  function wait(ms) {
    return new Promise(function (resolve) { setTimeout(resolve, ms); });
  }

  function updateGauge(ms) {
    var ratio = Math.min(1, Math.max(0.08, ms / 250));
    elArc.style.strokeDashoffset = (ARC_LEN * (1 - ratio)).toFixed(2);
    if (ms < 90) {
      elArc.style.stroke = 'url(#fpArcGrad)';
    } else if (ms < 180) {
      elArc.style.stroke = '#d97706';
    } else {
      elArc.style.stroke = '#c2410c';
    }
  }

  function renderBars(list) {
    var peak = 120;
    for (var j = 0; j < list.length; j++) {
      if (list[j] !== null && list[j] > peak) peak = list[j];
    }
    for (var k = 0; k < ROUNDS; k++) {
      var v = list[k];
      if (v === undefined) {
        barFills[k].style.height = '10%';
        barFills[k].style.background = '#cbd5e1';
        barFills[k].title = '待采样';
      } else if (v === null) {
        barFills[k].style.height = '100%';
        barFills[k].style.background = '#ef4444';
        barFills[k].title = '第 ' + (k + 1) + ' 轮：超时/失败';
      } else {
        var pct = Math.min(100, Math.max(14, Math.round((v / peak) * 100)));
        barFills[k].style.height = pct + '%';
        barFills[k].style.background = v < 90 ? '#14b8a6' : (v < 180 ? '#f59e0b' : '#ea580c');
        barFills[k].title = '第 ' + (k + 1) + ' 轮：' + v.toFixed(1) + ' ms';
      }
    }
  }

  function setGrade(avg, jitter, lossPct) {
    elGrade.className = 'fp-grade';
    if (lossPct > 20 || avg >= 220) {
      elGrade.classList.add('slow');
      elGrade.textContent = '线路波动';
    } else if (lossPct > 0 || avg >= 110 || jitter >= 35) {
      elGrade.classList.add('mid');
      elGrade.textContent = '链路良好';
    } else {
      elGrade.classList.add('good');
      elGrade.textContent = '响应极佳';
    }
  }

  async function probeOnce(tag) {
    var t0 = performance.now();
    var res = await fetch('/api/ping?fp=' + Date.now() + '_' + tag, { cache: 'no-store' });
    var elapsed = performance.now() - t0;
    if (!res.ok) throw new Error('HTTP ' + res.status);
    return elapsed;
  }

  async function startMeasure() {
    elRunBtn.disabled = true;
    elRunBtn.textContent = '测速进行中...';
    elState.textContent = '正在预热 TLS 连接并建立采样通道...';
    elGrade.className = 'fp-grade';
    elGrade.textContent = '采集中';
    elMetaRound.textContent = '0 / ' + ROUNDS + ' 轮';

    var records = [];
    renderBars(records);

    try {
      try { await probeOnce('warm'); } catch (_) {}

      var valid = [];
      var failed = 0;

      for (var step = 0; step < ROUNDS; step++) {
        elState.textContent = '正在执行第 ' + (step + 1) + ' / ' + ROUNDS + ' 轮线路往返采样...';
        try {
          var rtt = await probeOnce(String(step + 1));
          valid.push(rtt);
          records.push(rtt);
          elMainVal.textContent = rtt.toFixed(1);
          updateGauge(rtt);
        } catch (_) {
          failed++;
          records.push(null);
        }
        renderBars(records);
        elMetaRound.textContent = (step + 1) + ' / ' + ROUNDS + ' 轮';

        if (valid.length > 0) {
          var sum = 0, lo = valid[0], hi = valid[0];
          for (var m = 0; m < valid.length; m++) {
            sum += valid[m];
            if (valid[m] < lo) lo = valid[m];
            if (valid[m] > hi) hi = valid[m];
          }
          var avg = sum / valid.length;
          var diffSum = 0;
          for (var n = 1; n < valid.length; n++) diffSum += Math.abs(valid[n] - valid[n - 1]);
          var jit = valid.length > 1 ? diffSum / (valid.length - 1) : 0;

          elMainVal.textContent = avg.toFixed(1);
          elMin.textContent = lo.toFixed(1);
          elMax.textContent = hi.toFixed(1);
          elJitter.textContent = jit.toFixed(1);
          updateGauge(avg);
        }
        elLoss.textContent = Math.round((failed / (step + 1)) * 100).toString();
        if (step < ROUNDS - 1) await wait(55);
      }

      var finalLoss = Math.round((failed / ROUNDS) * 100);
      if (valid.length > 0) {
        var totalAvg = valid.reduce(function (a, b) { return a + b; }, 0) / valid.length;
        var jSum = 0;
        for (var q = 1; q < valid.length; q++) jSum += Math.abs(valid[q] - valid[q - 1]);
        var finalJit = valid.length > 1 ? jSum / (valid.length - 1) : 0;
        setGrade(totalAvg, finalJit, finalLoss);
        elState.textContent = '测速已完成 · 链路平均响应 ' + totalAvg.toFixed(1) + ' ms，抖动 ' + finalJit.toFixed(1) + ' ms';
      } else {
        elGrade.className = 'fp-grade slow';
        elGrade.textContent = '探针不可达';
        elState.textContent = '未能收到探针响应，请检查本地网络连接后重试';
      }
      elMetaTime.textContent = new Date().toLocaleTimeString('zh-CN', { hour12: false });
    } catch (err) {
      elState.textContent = '测速异常：' + (err && err.message ? err.message : '请求失败');
    } finally {
      elRunBtn.disabled = false;
      elRunBtn.textContent = '重新测速';
    }
  }

  elRunBtn.addEventListener('click', startMeasure);
})();
</script>
</body>
</html>
HTML_EOF
chmod 644 "${WEB_ROOT}/index.html"

# ==============================================================================
# 7. 备份原有配置、生成 Nginx 站点配置并支持原子回滚
# ==============================================================================
TIMESTAMP=$(date '+%Y%m%d-%H%M%S')
declare -A BACKUP_MAP=()
declare -a NEW_CONFS=()
declare -a REMOVED_ENABLED=()
declare -a TEMP_FILES=()

cleanup_temps() {
    for f in "${TEMP_FILES[@]:-}"; do
        [[ -n "$f" ]] && rm -f "$f"
    done
}
trap cleanup_temps EXIT

rollback_all() {
    warn "检测到异常，正在全量恢复原 Nginx 配置..."
    for domain in "${!BACKUP_MAP[@]}"; do
        local bak="${BACKUP_MAP[$domain]}"
        local conf="${AVAILABLE_DIR}/${domain}"
        [[ -L "$conf" ]] && conf=$(readlink -f "$conf")
        cp -a "$bak" "$conf"
        ln -sfn "$conf" "${ENABLED_DIR}/${domain}"
    done
    for domain in "${NEW_CONFS[@]:-}"; do
        [[ -z "$domain" ]] && continue
        rm -f "${ENABLED_DIR}/${domain}" "${AVAILABLE_DIR}/${domain}"
    done
    for old_name in "${REMOVED_ENABLED[@]:-}"; do
        [[ -z "$old_name" ]] && continue
        if [[ -e "${AVAILABLE_DIR}/${old_name}" ]]; then
            ln -sfn "${AVAILABLE_DIR}/${old_name}" "${ENABLED_DIR}/${old_name}"
        fi
    done
    nginx -t >/dev/null 2>&1 || true
    systemctl restart nginx >/dev/null 2>&1 || true
}

# 自动停用不在本次输入域名列表中的先前旧站点（不顾及旧域名，防止旧域名干扰或占用 443）
shopt -s nullglob
for enabled_file in "${ENABLED_DIR}"/*; do
    old_name=$(basename "$enabled_file")
    if [[ -z "${SEEN_DOMAINS[$old_name]:-}" ]]; then
        rm -f "$enabled_file"
        [[ "$old_name" != "default" ]] && REMOVED_ENABLED+=("$old_name") && info "已从 sites-enabled 移除旧站点：${old_name}"
    fi
done
shopt -u nullglob

USE_MODERN_HTTP2=0
if nginx_supports_http2_directive; then
    USE_MODERN_HTTP2=1
fi

for domain in "${DOMAINS[@]}"; do
    conf_path="${AVAILABLE_DIR}/${domain}"
    enabled_path="${ENABLED_DIR}/${domain}"

    if [[ -e "$conf_path" ]]; then
        if [[ -L "$conf_path" ]]; then
            resolved=$(readlink -f "$conf_path" || true)
            [[ -z "$resolved" || ! -f "$resolved" ]] && error "站点配置符号链接无效：$conf_path"
            conf_path="$resolved"
        fi
        bak_path="${conf_path}.backup-${TIMESTAMP}"
        cp -a "$conf_path" "$bak_path"
        BACKUP_MAP[$domain]="$bak_path"
        info "[${domain}] 原配置已备份：${bak_path}"
    else
        NEW_CONFS+=("$domain")
    fi

    tmp_conf=$(mktemp "/tmp/nginx-${domain}.XXXXXX")
    TEMP_FILES+=("$tmp_conf")

    if [[ "$LISTEN_MODE" == "1" ]]; then
        if (( USE_MODERN_HTTP2 == 1 )); then
            HTTPS_LISTEN_BLOCK="    listen 127.0.0.1:${INTERNAL_HTTPS_PORT} ssl;
    http2 on;"
        else
            HTTPS_LISTEN_BLOCK="    listen 127.0.0.1:${INTERNAL_HTTPS_PORT} ssl http2;"
        fi
    else
        if (( USE_MODERN_HTTP2 == 1 )); then
            HTTPS_LISTEN_BLOCK="    listen 443 ssl;
    listen [::]:443 ssl;
    http2 on;"
        else
            HTTPS_LISTEN_BLOCK="    listen 443 ssl http2;
    listen [::]:443 ssl http2;"
        fi
    fi

    cat > "$tmp_conf" <<EOF
server {
    listen 80;
    listen [::]:80;

    server_name ${domain};

    root ${WEB_ROOT};
    index index.html;
    charset utf-8;

    location = /api/ping {
        default_type application/json;
        add_header Cache-Control "no-store, no-cache, must-revalidate" always;
        return 200 '{"ok":true,"probe":"fiberpulse"}\n';
    }

    location / {
        try_files \$uri \$uri/ /index.html;
    }
}

server {
${HTTPS_LISTEN_BLOCK}

    server_name ${domain};

    ssl_certificate ${DOMAIN_CERT[$domain]};
    ssl_certificate_key ${DOMAIN_KEY[$domain]};

    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_session_cache shared:SSL:10m;
    ssl_session_timeout 1d;

    root ${WEB_ROOT};
    index index.html;
    charset utf-8;

    add_header X-Frame-Options "SAMEORIGIN" always;
    add_header X-Content-Type-Options "nosniff" always;

    location = /api/ping {
        default_type application/json;
        add_header Cache-Control "no-store, no-cache, must-revalidate" always;
        return 200 '{"ok":true,"probe":"fiberpulse"}\n';
    }

    location / {
        try_files \$uri \$uri/ /index.html;
    }
}
EOF

    if [[ -f "$conf_path" ]]; then
        chmod --reference="$conf_path" "$tmp_conf" 2>/dev/null || chmod 644 "$tmp_conf"
        chown --reference="$conf_path" "$tmp_conf" 2>/dev/null || true
    else
        chmod 644 "$tmp_conf"
    fi
    mv -f "$tmp_conf" "$conf_path"
    ln -sfn "$conf_path" "$enabled_path"
done

rm -f /etc/nginx/sites-enabled/default

# ==============================================================================
# 8. 检测 Nginx 配置、重启服务并逐个域名校验 HTTPS 200
# ==============================================================================
info "检测 Nginx 配置..."
if ! nginx -t; then
    rollback_all
    error "新配置检测失败，已恢复原配置"
fi

info "重启 Nginx 服务..."
if ! systemctl restart nginx; then
    rollback_all
    error "Nginx 重启失败（请用 ss -lntp | grep 443 检查是否有其他配置仍占用冲突端口），已恢复原配置"
fi

if ! ss -lnt | grep -qE ":${VERIFY_PORT}[[:space:]]"; then
    rollback_all
    error "Nginx 未监听 ${VERIFY_PORT} 端口，已恢复原配置"
fi

for domain in "${DOMAINS[@]}"; do
    PAGE_RESP=$(curl -ksS \
        --resolve "${domain}:${VERIFY_PORT}:127.0.0.1" \
        -w $'\n%{http_code}' \
        "https://${domain}:${VERIFY_PORT}/" || true)

    PAGE_STATUS=$(printf '%s\n' "$PAGE_RESP" | tail -n 1)
    PAGE_BODY=$(printf '%s\n' "$PAGE_RESP" | sed '$d')

    if [[ "$PAGE_STATUS" != "200" ]]; then
        rollback_all
        error "[${domain}] 本机 HTTPS 首页验证状态码为 ${PAGE_STATUS}（预期 200），已恢复原配置"
    fi

    if ! grep -q "FiberPulse" <<< "$PAGE_BODY"; then
        rollback_all
        error "[${domain}] 本机 HTTPS 首页响应内容不符合测速页预期，已恢复原配置"
    fi

    info "[${domain}] 本机 HTTPS 200 测速伪装页校验通过！"
done

echo
echo "============================================================"
echo -e "${GREEN}全部域名部署完成！${NC}"
echo
echo " 已生效域名 (${#DOMAINS[@]} 个)："
for domain in "${DOMAINS[@]}"; do
    echo "   - ${domain}  (证书: ${DOMAIN_CERT[$domain]})"
done
echo
echo " HTTPS 监听地址： ${LISTEN_SUMMARY}"
echo " HTTP 状态码：    200 OK（FiberPulse 线路测速页）"
echo " SSL 续期引擎：   acme.sh (/root/.acme.sh，续期自动 reload nginx)"
if [[ "$LISTEN_MODE" == "1" ]]; then
    echo " 公网 443 状态：  已腾出给 relay-node 多 SNI 分流"
    echo " 面板回落地址：   RelayPanel 设备组「SNI 兜底回落地址」保持默认 127.0.0.1:${INTERNAL_HTTPS_PORT}"
fi
echo "============================================================"
echo
