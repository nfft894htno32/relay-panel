#!/usr/bin/env bash

set -Eeuo pipefail

# ==============================================================================
# 多域名 Cloudflare DNS + acme.sh SSL 证书 + Nginx SNI 伪装站一键部署脚本
# （支持 JSON API 403 拒绝访问 / HTTP 200 测速伪装页双模式，兼容自动释放公网 443）
# ==============================================================================

# 可选固定配置（公开仓库保持为空即可；若为空，脚本会自动读取 /root/.acme.sh/account.conf 已存 Token 或交互提示输入）
CF_API_TOKEN="${CF_API_TOKEN:-}"

# Cloudflare 是否开启小云朵代理（中转直连必须为 false）
CF_PROXIED=false

# 403 JSON API 模式默认响应正文（可通过环境变量自定义，不能包含单引号）
JSON_403_BODY="${JSON_403_BODY:-{\"code\":403,\"error\":\"forbidden\",\"message\":\"Access denied\"}}"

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
echo -e "${CYAN}==============================================================${NC}"
echo -e "${CYAN}  多域名 acme.sh 证书 + SNI 伪装站 (403 JSON / 200) 部署工具  ${NC}"
echo -e "${CYAN}==============================================================${NC}"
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
    if ! [[ "$INTERNAL_HTTPS_PORT" =~ ^[1-9][0-9]*$ ]] || (( INTERNAL_HTTPS_PORT < 1 || INTERNAL_HTTPS_PORT > 65535 )); then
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
echo "请选择外部直接访问域名的 HTTP 响应模式："
echo "  1) JSON API 403 拒绝访问（有效 SNI 证书 + TLS 1.3/H2，外部直访一律返回 403 JSON）[推荐]"
echo "  2) HTTP 200 轻量测速伪装页（爱测速 lovespeedtest.com，仅 <1KB 延迟探测）"
read -rp "请输入选项 [1/2，默认 1]: " RESPONSE_MODE_CHOICE
RESPONSE_MODE_CHOICE="${RESPONSE_MODE_CHOICE:-1}"

case "$RESPONSE_MODE_CHOICE" in
    1) RESPONSE_MODE="403_json" ;;
    2) RESPONSE_MODE="200_page" ;;
    *) error "无效的响应模式选项：$RESPONSE_MODE_CHOICE" ;;
esac

if [[ "$RESPONSE_MODE" == "403_json" && "$JSON_403_BODY" == *"'"* ]]; then
    error "JSON_403_BODY 不能包含单引号 (')"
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
        --keylength ec-384 \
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
# 6. 准备伪装页目录（200 模式生成零刷流风险测速页；403 JSON 模式无需网页文件）
# ==============================================================================
WEB_ROOT="/var/www/edge-speedtest"
rm -f "${WEB_ROOT}/chunk.bin"

if [[ "$RESPONSE_MODE" == "200_page" ]]; then
mkdir -p "$WEB_ROOT"
chmod 755 /var /var/www "$WEB_ROOT"

cat > "${WEB_ROOT}/index.html" <<'HTML_EOF'
<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>爱测速-免费公益的网速测试 | lovespeedtest.com</title>
<style>
  :root {
    --ls-sky: #f0f7ff;
    --ls-rose-tint: #fff1f4;
    --ls-card: #ffffff;
    --ls-soft: #f8fafc;
    --ls-border: #e4ebf5;
    --ls-ink: #132238;
    --ls-sub: #54667e;
    --ls-muted: #7b8da6;
    --ls-rose: #e11d48;
    --ls-rose-soft: #ffe4e8;
    --ls-blue: #0284c7;
    --ls-blue-soft: #e0f2fe;
    --ls-green: #059669;
    --ls-green-soft: #d1fae5;
    --ls-amber: #d97706;
    --ls-amber-soft: #fef3c7;
  }
  *, *::before, *::after { box-sizing: border-box; margin: 0; padding: 0; }
  body {
    min-height: 100vh;
    font-family: "PingFang SC", "HarmonyOS Sans SC", "Microsoft YaHei", -apple-system, BlinkMacSystemFont, sans-serif;
    color: var(--ls-ink);
    background:
      radial-gradient(680px 360px at 18% 0%, var(--ls-rose-tint), transparent 65%),
      radial-gradient(740px 420px at 88% 8%, #dbeafe, transparent 62%),
      var(--ls-sky);
    line-height: 1.55;
    -webkit-font-smoothing: antialiased;
  }
  .ls-page {
    max-width: 880px;
    margin: 0 auto;
    padding: 32px 18px 42px;
    display: flex;
    flex-direction: column;
    gap: 20px;
  }
  .ls-head {
    text-align: center;
    display: flex;
    flex-direction: column;
    align-items: center;
    gap: 10px;
  }
  .ls-brand-pill {
    display: inline-flex;
    align-items: center;
    gap: 8px;
    padding: 6px 14px;
    border-radius: 999px;
    background: var(--ls-card);
    border: 1px solid var(--ls-border);
    box-shadow: 0 4px 14px rgba(19, 34, 56, 0.05);
    font-size: 12.5px;
    font-weight: 600;
    color: var(--ls-rose);
  }
  .ls-head h1 {
    font-size: 26px;
    font-weight: 800;
    letter-spacing: -0.02em;
    color: var(--ls-ink);
  }
  .ls-head-sub {
    display: flex;
    align-items: center;
    justify-content: center;
    flex-wrap: wrap;
    gap: 8px;
    font-size: 13px;
    color: var(--ls-sub);
  }
  .ls-tag {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    padding: 3px 10px;
    border-radius: 999px;
    background: rgba(255, 255, 255, 0.85);
    border: 1px solid var(--ls-border);
    font-family: ui-monospace, "SFMono-Regular", Menlo, Consolas, monospace;
    font-size: 12px;
    color: var(--ls-ink);
  }
  .ls-tag-ok {
    background: var(--ls-green-soft);
    border-color: rgba(5, 150, 105, 0.25);
    color: var(--ls-green);
    font-family: inherit;
    font-weight: 600;
  }
  .ls-board {
    background: var(--ls-card);
    border: 1px solid var(--ls-border);
    border-radius: 24px;
    box-shadow: 0 18px 46px rgba(19, 34, 56, 0.07);
    padding: 28px 26px;
    display: flex;
    flex-direction: column;
    gap: 24px;
  }
  .ls-center-stage {
    display: flex;
    flex-direction: column;
    align-items: center;
    gap: 16px;
  }
  .ls-ring-box {
    position: relative;
    width: 224px;
    height: 224px;
    display: grid;
    place-items: center;
  }
  .ls-ring-svg {
    position: absolute;
    inset: 0;
    width: 100%;
    height: 100%;
    transform: rotate(135deg);
  }
  .ls-ring-core {
    position: relative;
    z-index: 1;
    display: flex;
    flex-direction: column;
    align-items: center;
    text-align: center;
    gap: 4px;
  }
  .ls-ring-val {
    font-family: ui-monospace, "SFMono-Regular", Menlo, Consolas, monospace;
    font-size: 44px;
    font-weight: 800;
    letter-spacing: -0.04em;
    line-height: 1;
    color: var(--ls-ink);
    font-variant-numeric: tabular-nums;
  }
  .ls-ring-unit {
    font-size: 12.5px;
    font-weight: 600;
    color: var(--ls-muted);
  }
  .ls-ring-badge {
    margin-top: 4px;
    padding: 3px 10px;
    border-radius: 999px;
    font-size: 11.5px;
    font-weight: 600;
    background: var(--ls-soft);
    color: var(--ls-sub);
    border: 1px solid var(--ls-border);
  }
  .ls-ring-badge.fast { background: var(--ls-green-soft); color: var(--ls-green); border-color: rgba(5, 150, 105, 0.25); }
  .ls-ring-badge.normal { background: var(--ls-amber-soft); color: var(--ls-amber); border-color: rgba(217, 119, 6, 0.25); }
  .ls-ring-badge.warn { background: var(--ls-rose-soft); color: var(--ls-rose); border-color: rgba(225, 29, 72, 0.25); }
  .ls-stages {
    display: flex;
    align-items: center;
    justify-content: center;
    flex-wrap: wrap;
    gap: 8px;
  }
  .ls-step {
    font-size: 12px;
    padding: 4px 11px;
    border-radius: 999px;
    background: var(--ls-soft);
    color: var(--ls-muted);
    border: 1px solid var(--ls-border);
    transition: all 0.2s ease;
  }
  .ls-step.now {
    background: var(--ls-blue-soft);
    color: var(--ls-blue);
    border-color: rgba(2, 132, 199, 0.28);
    font-weight: 600;
  }
  .ls-step.done {
    background: var(--ls-green-soft);
    color: var(--ls-green);
    border-color: rgba(5, 150, 105, 0.24);
  }
  .ls-actions {
    display: flex;
    justify-content: center;
    flex-wrap: wrap;
    gap: 10px;
  }
  .ls-go-btn {
    border: none;
    border-radius: 999px;
    padding: 13px 36px;
    font-size: 15px;
    font-weight: 700;
    color: #ffffff;
    background: linear-gradient(135deg, #e11d48, #f43f5e);
    box-shadow: 0 10px 24px rgba(225, 29, 72, 0.26);
    cursor: pointer;
    transition: transform 0.14s ease, box-shadow 0.14s ease, opacity 0.14s ease;
  }
  .ls-go-btn:hover:not(:disabled) {
    transform: translateY(-1px);
    box-shadow: 0 12px 28px rgba(225, 29, 72, 0.34);
  }
  .ls-go-btn:disabled { opacity: 0.6; cursor: not-allowed; }
  .ls-sub-btn {
    border: 1px solid var(--ls-border);
    border-radius: 999px;
    padding: 12px 22px;
    font-size: 13.5px;
    font-weight: 600;
    color: var(--ls-sub);
    background: var(--ls-soft);
    cursor: pointer;
    transition: background 0.14s ease, color 0.14s ease;
  }
  .ls-sub-btn:hover { background: #eef2f7; color: var(--ls-ink); }
  .ls-status-tip {
    font-size: 13px;
    color: var(--ls-sub);
    text-align: center;
    min-height: 20px;
  }
  .ls-ribbon {
    display: grid;
    grid-template-columns: repeat(4, 1fr);
    gap: 12px;
  }
  @media (max-width: 640px) {
    .ls-ribbon { grid-template-columns: repeat(2, 1fr); }
  }
  .ls-stat {
    background: var(--ls-soft);
    border: 1px solid var(--ls-border);
    border-radius: 16px;
    padding: 14px 16px;
    text-align: center;
  }
  .ls-stat-k { font-size: 12px; color: var(--ls-muted); }
  .ls-stat-v {
    margin-top: 6px;
    font-family: ui-monospace, "SFMono-Regular", Menlo, Consolas, monospace;
    font-size: 24px;
    font-weight: 700;
    color: var(--ls-ink);
    font-variant-numeric: tabular-nums;
  }
  .ls-stat-v small { font-size: 12px; color: var(--ls-muted); font-weight: 500; margin-left: 2px; }
  .ls-series {
    background: var(--ls-soft);
    border: 1px solid var(--ls-border);
    border-radius: 16px;
    padding: 16px 18px;
  }
  .ls-series-top {
    display: flex;
    justify-content: space-between;
    align-items: center;
    margin-bottom: 12px;
    font-size: 12.5px;
    color: var(--ls-sub);
    gap: 8px;
    flex-wrap: wrap;
  }
  .ls-caps {
    display: grid;
    grid-template-columns: repeat(10, 1fr);
    gap: 8px;
    height: 78px;
    align-items: end;
  }
  .ls-cap-slot {
    height: 100%;
    display: flex;
    flex-direction: column;
    justify-content: flex-end;
    align-items: center;
    gap: 4px;
  }
  .ls-cap-bar {
    width: 100%;
    max-width: 28px;
    height: 14%;
    border-radius: 999px;
    background: #dbe4f0;
    transition: height 0.24s ease, background 0.24s ease;
  }
  .ls-cap-idx {
    font-family: ui-monospace, "SFMono-Regular", Menlo, Consolas, monospace;
    font-size: 10px;
    color: var(--ls-muted);
  }
  .ls-fairbox {
    display: none;
    border-radius: 16px;
    border: 1px dashed #fda4af;
    background: #fff5f7;
    padding: 16px 18px;
    flex-direction: column;
    gap: 10px;
  }
  .ls-fairbox.show { display: flex; }
  .ls-fairbox p { font-size: 13px; color: var(--ls-sub); }
  .ls-fair-row { display: flex; gap: 8px; flex-wrap: wrap; }
  .ls-fair-in {
    flex: 1;
    min-width: 190px;
    padding: 9px 13px;
    border-radius: 10px;
    border: 1px solid #fecdd3;
    background: #ffffff;
    color: var(--ls-ink);
    font-size: 13px;
    outline: none;
  }
  .ls-fair-in:focus { border-color: var(--ls-rose); }
  .ls-fair-btn {
    border: none;
    border-radius: 10px;
    padding: 9px 18px;
    background: var(--ls-ink);
    color: #ffffff;
    font-size: 13px;
    font-weight: 600;
    cursor: pointer;
  }
  .ls-fair-msg {
    display: none;
    font-size: 12.5px;
    color: var(--ls-rose);
    font-weight: 500;
  }
  .ls-foot {
    text-align: center;
    font-size: 12.5px;
    color: var(--ls-muted);
    display: flex;
    flex-direction: column;
    gap: 4px;
  }
</style>
</head>
<body>
  <div class="ls-page">
    <header class="ls-head">
      <div class="ls-brand-pill">
        <svg width="15" height="15" viewBox="0 0 24 24" fill="#e11d48" aria-hidden="true">
          <path d="M12 21.35l-1.45-1.32C5.4 15.36 2 12.28 2 8.5 2 5.42 4.42 3 7.5 3c1.74 0 3.41.81 4.5 2.09C13.09 3.81 14.76 3 16.5 3 19.58 3 22 5.42 22 8.5c0 3.78-3.4 6.86-8.55 11.54L12 21.35z" />
        </svg>
        <span>lovespeedtest.com</span>
      </div>
      <h1>爱测速-免费公益的网速测试</h1>
      <div class="ls-head-sub">
        <span class="ls-tag ls-tag-ok">公益节点在线</span>
        <span class="ls-tag" id="lsHostTag">lovespeedtest.com</span>
        <span class="ls-tag" id="lsProtoTag">HTTPS</span>
      </div>
    </header>

    <main class="ls-board">
      <section class="ls-center-stage">
        <div class="ls-ring-box">
          <svg class="ls-ring-svg" viewBox="0 0 220 220" aria-label="延迟环形表盘">
            <defs>
              <linearGradient id="lsRingGrad" x1="0%" y1="0%" x2="100%" y2="0%">
                <stop offset="0%" stop-color="#0284c7" />
                <stop offset="100%" stop-color="#e11d48" />
              </linearGradient>
            </defs>
            <circle cx="110" cy="110" r="92" fill="none" stroke="#e8eff8" stroke-width="14" stroke-linecap="round" stroke-dasharray="433.54 578.05" />
            <circle id="lsRingArc" cx="110" cy="110" r="92" fill="none" stroke="url(#lsRingGrad)" stroke-width="14" stroke-linecap="round" stroke-dasharray="0 578.05" style="transition: stroke-dasharray 0.28s ease;" />
          </svg>
          <div class="ls-ring-core">
            <span class="ls-ring-val" id="lsMainMs">--</span>
            <span class="ls-ring-unit">平均延迟 (ms)</span>
            <span class="ls-ring-badge" id="lsQualityBadge">等待测速</span>
          </div>
        </div>

        <div class="ls-stages">
          <span class="ls-step" id="lsStep1">1. 链路握手</span>
          <span class="ls-step" id="lsStep2">2. 多轮往返采样</span>
          <span class="ls-step" id="lsStep3">3. 稳定性评估</span>
        </div>

        <div class="ls-actions">
          <button type="button" class="ls-go-btn" id="lsStartBtn">开始公益测速</button>
          <button type="button" class="ls-sub-btn" id="lsBwBtn">带宽压测模式</button>
        </div>

        <p class="ls-status-tip" id="lsTipText">点击「开始公益测速」，即刻检测当前网络的延迟与稳定性</p>
      </section>

      <section class="ls-fairbox" id="lsFairBox">
        <p><strong>公益带宽保护提示：</strong>爱测速（lovespeedtest.com）由公益节点提供免费网络测试服务。为避免带宽资源被脚本恶意占满，全速大带宽压测需输入公益维护口令；日常网络体检请直接使用上方标准延迟与抖动测速。</p>
        <form class="ls-fair-row" id="lsFairForm">
          <input class="ls-fair-in" id="lsFairInput" type="password" placeholder="请输入公益维护口令 (Maintainer Passkey)" autocomplete="off" />
          <button type="submit" class="ls-fair-btn">验证口令</button>
        </form>
        <div class="ls-fair-msg" id="lsFairMsg"></div>
      </section>

      <section class="ls-ribbon">
        <div class="ls-stat">
          <div class="ls-stat-k">最低延迟</div>
          <div class="ls-stat-v"><span id="lsMinMs">--</span><small>ms</small></div>
        </div>
        <div class="ls-stat">
          <div class="ls-stat-k">最高延迟</div>
          <div class="ls-stat-v"><span id="lsMaxMs">--</span><small>ms</small></div>
        </div>
        <div class="ls-stat">
          <div class="ls-stat-k">网络抖动</div>
          <div class="ls-stat-v"><span id="lsJitMs">--</span><small>ms</small></div>
        </div>
        <div class="ls-stat">
          <div class="ls-stat-k">连通率</div>
          <div class="ls-stat-v"><span id="lsReachPct">--</span><small>%</small></div>
        </div>
      </section>

      <section class="ls-series">
        <div class="ls-series-top">
          <span><strong>实时探测记录</strong>（10 轮采样）</span>
          <span id="lsTimeMark">上次测试：尚未执行</span>
        </div>
        <div class="ls-caps" id="lsCaps"></div>
      </section>
    </main>

    <footer class="ls-foot">
      <span>爱测速-免费公益的网速测试 · lovespeedtest.com</span>
      <span>面向大众免费开放的轻量级线路延迟与抖动检测服务</span>
    </footer>
  </div>

<script>
(function () {
  var TOTAL_STEPS = 10;
  var FULL_ARC = 433.54;
  var CIRCUM = 578.05;
  var hostName = window.location.hostname || 'lovespeedtest.com';
  var schemeName = window.location.protocol.replace(':', '').toUpperCase();

  var elHost = document.getElementById('lsHostTag');
  var elProto = document.getElementById('lsProtoTag');
  var elRing = document.getElementById('lsRingArc');
  var elMain = document.getElementById('lsMainMs');
  var elQuality = document.getElementById('lsQualityBadge');
  var elStep1 = document.getElementById('lsStep1');
  var elStep2 = document.getElementById('lsStep2');
  var elStep3 = document.getElementById('lsStep3');
  var elStart = document.getElementById('lsStartBtn');
  var elBwBtn = document.getElementById('lsBwBtn');
  var elTip = document.getElementById('lsTipText');
  var elFairBox = document.getElementById('lsFairBox');
  var elFairForm = document.getElementById('lsFairForm');
  var elFairInput = document.getElementById('lsFairInput');
  var elFairMsg = document.getElementById('lsFairMsg');
  var elMin = document.getElementById('lsMinMs');
  var elMax = document.getElementById('lsMaxMs');
  var elJit = document.getElementById('lsJitMs');
  var elReach = document.getElementById('lsReachPct');
  var elTime = document.getElementById('lsTimeMark');
  var elCaps = document.getElementById('lsCaps');

  elHost.textContent = hostName;
  elProto.textContent = schemeName === 'HTTPS' ? 'HTTPS / TLS' : schemeName;

  var capBars = [];
  for (var i = 0; i < TOTAL_STEPS; i++) {
    var slot = document.createElement('div');
    slot.className = 'ls-cap-slot';
    var bar = document.createElement('div');
    bar.className = 'ls-cap-bar';
    var idx = document.createElement('span');
    idx.className = 'ls-cap-idx';
    idx.textContent = String(i + 1);
    slot.appendChild(bar);
    slot.appendChild(idx);
    elCaps.appendChild(slot);
    capBars.push(bar);
  }

  elBwBtn.addEventListener('click', function () {
    elFairBox.classList.toggle('show');
    if (elFairBox.classList.contains('show')) elFairInput.focus();
  });

  elFairForm.addEventListener('submit', function (e) {
    e.preventDefault();
    var val = (elFairInput.value || '').trim();
    elFairMsg.style.display = 'block';
    if (!val) {
      elFairMsg.textContent = '请先填写维护口令后再提交校验。';
      return;
    }
    elFairMsg.textContent = '维护口令无效：爱测速公益节点暂未向未授权访客开放大带宽压测，感谢您的理解与支持。';
    elFairInput.value = '';
  });

  function delay(ms) {
    return new Promise(function (resolve) { setTimeout(resolve, ms); });
  }

  function setStage(phase) {
    var list = [elStep1, elStep2, elStep3];
    for (var i = 0; i < list.length; i++) {
      list[i].className = 'ls-step';
      if (i + 1 < phase) list[i].classList.add('done');
      else if (i + 1 === phase) list[i].classList.add('now');
    }
  }

  function updateRing(ms) {
    var ratio = Math.min(1, Math.max(0.12, 1 - (ms / 320)));
    var len = (FULL_ARC * ratio).toFixed(2);
    elRing.setAttribute('stroke-dasharray', len + ' ' + CIRCUM);
  }

  function paintCaps(data) {
    var ceil = 100;
    for (var i = 0; i < data.length; i++) {
      if (data[i] !== null && data[i] > ceil) ceil = data[i];
    }
    for (var j = 0; j < TOTAL_STEPS; j++) {
      var item = data[j];
      if (item === undefined) {
        capBars[j].style.height = '14%';
        capBars[j].style.background = '#dbe4f0';
        capBars[j].title = '等待采样';
      } else if (item === null) {
        capBars[j].style.height = '100%';
        capBars[j].style.background = '#f43f5e';
        capBars[j].title = '第 ' + (j + 1) + ' 轮：请求超时';
      } else {
        var h = Math.min(100, Math.max(18, Math.round((item / ceil) * 100)));
        capBars[j].style.height = h + '%';
        capBars[j].style.background = item < 85 ? '#0284c7' : (item < 170 ? '#f59e0b' : '#e11d48');
        capBars[j].title = '第 ' + (j + 1) + ' 轮：' + item.toFixed(1) + ' ms';
      }
    }
  }

  function showQuality(avg, jitter, reachPct) {
    elQuality.className = 'ls-ring-badge';
    if (reachPct < 80 || avg >= 200) {
      elQuality.classList.add('warn');
      elQuality.textContent = '链路拥堵';
    } else if (reachPct < 100 || avg >= 100 || jitter >= 30) {
      elQuality.classList.add('normal');
      elQuality.textContent = '网络流畅';
    } else {
      elQuality.classList.add('fast');
      elQuality.textContent = '极速畅通';
    }
  }

  async function pingSample(id) {
    var t0 = performance.now();
    var r = await fetch('/api/ping?ls=' + Date.now() + '_' + id, { cache: 'no-store' });
    var dt = performance.now() - t0;
    if (!r.ok) throw new Error('HTTP ' + r.status);
    return dt;
  }

  async function executeSpeedCheck() {
    elStart.disabled = true;
    elStart.textContent = '测速进行中...';
    elQuality.className = 'ls-ring-badge';
    elQuality.textContent = '正在测速';
    setStage(1);
    elTip.textContent = '正在与测速节点建立安全连接...';

    var timeline = [];
    paintCaps(timeline);

    try {
      try { await pingSample('w'); } catch (_) {}
      setStage(2);

      var hits = [];
      for (var k = 0; k < TOTAL_STEPS; k++) {
        elTip.textContent = '正在采样第 ' + (k + 1) + ' / ' + TOTAL_STEPS + ' 轮往返延迟...';
        try {
          var v = await pingSample(String(k + 1));
          hits.push(v);
          timeline.push(v);
        } catch (_) {
          timeline.push(null);
        }
        paintCaps(timeline);

        if (hits.length > 0) {
          var sum = 0, mn = hits[0], mx = hits[0];
          for (var a = 0; a < hits.length; a++) {
            sum += hits[a];
            if (hits[a] < mn) mn = hits[a];
            if (hits[a] > mx) mx = hits[a];
          }
          var mean = sum / hits.length;
          var jd = 0;
          for (var b = 1; b < hits.length; b++) jd += Math.abs(hits[b] - hits[b - 1]);
          var jit = hits.length > 1 ? jd / (hits.length - 1) : 0;

          elMain.textContent = mean.toFixed(1);
          elMin.textContent = mn.toFixed(1);
          elMax.textContent = mx.toFixed(1);
          elJit.textContent = jit.toFixed(1);
          updateRing(mean);
        }
        elReach.textContent = Math.round((hits.length / (k + 1)) * 100).toString();
        if (k < TOTAL_STEPS - 1) await delay(55);
      }

      setStage(3);
      var finalReach = Math.round((hits.length / TOTAL_STEPS) * 100);
      if (hits.length > 0) {
        var fAvg = hits.reduce(function (x, y) { return x + y; }, 0) / hits.length;
        var fJd = 0;
        for (var c = 1; c < hits.length; c++) fJd += Math.abs(hits[c] - hits[c - 1]);
        var fJit = hits.length > 1 ? fJd / (hits.length - 1) : 0;
        showQuality(fAvg, fJit, finalReach);
        elTip.textContent = '测速完成 · 平均延迟 ' + fAvg.toFixed(1) + ' ms，网络抖动 ' + fJit.toFixed(1) + ' ms';
        elStep3.className = 'ls-step done';
      } else {
        elQuality.className = 'ls-ring-badge warn';
        elQuality.textContent = '节点无响应';
        elTip.textContent = '采样未收到响应，请检查本地网络连接后重试';
      }
      elTime.textContent = '上次测试：' + new Date().toLocaleTimeString('zh-CN', { hour12: false });
    } catch (err) {
      elTip.textContent = '测速异常：' + (err && err.message ? err.message : '网络请求中断');
    } finally {
      elStart.disabled = false;
      elStart.textContent = '重新测速';
    }
  }

  elStart.addEventListener('click', executeSpeedCheck);
})();
</script>
</body>
</html>
HTML_EOF
chmod 644 "${WEB_ROOT}/index.html"
fi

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
    if (( ${#BACKUP_MAP[@]} > 0 )); then
        for domain in "${!BACKUP_MAP[@]}"; do
            local bak="${BACKUP_MAP[$domain]}"
            local conf="${AVAILABLE_DIR}/${domain}"
            [[ -L "$conf" ]] && conf=$(readlink -f "$conf")
            cp -a "$bak" "$conf"
            ln -sfn "$conf" "${ENABLED_DIR}/${domain}"
        done
    fi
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

HAS_IPV6=0
if [[ -s /proc/net/if_inet6 ]] && [[ "$(cat /proc/sys/net/ipv6/conf/all/disable_ipv6 2>/dev/null || echo 0)" != "1" ]]; then
    HAS_IPV6=1
fi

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

    IPV6_80_LINE=""
    if (( HAS_IPV6 == 1 )); then
        IPV6_80_LINE=$'\n    listen [::]:80;'
    fi

    if [[ "$LISTEN_MODE" == "1" ]]; then
        if (( USE_MODERN_HTTP2 == 1 )); then
            HTTPS_LISTEN_BLOCK="    listen 127.0.0.1:${INTERNAL_HTTPS_PORT} ssl;
    http2 on;"
        else
            HTTPS_LISTEN_BLOCK="    listen 127.0.0.1:${INTERNAL_HTTPS_PORT} ssl http2;"
        fi
    else
        if (( USE_MODERN_HTTP2 == 1 )); then
            if (( HAS_IPV6 == 1 )); then
                HTTPS_LISTEN_BLOCK="    listen 443 ssl;
    listen [::]:443 ssl;
    http2 on;"
            else
                HTTPS_LISTEN_BLOCK="    listen 443 ssl;
    http2 on;"
            fi
        else
            if (( HAS_IPV6 == 1 )); then
                HTTPS_LISTEN_BLOCK="    listen 443 ssl http2;
    listen [::]:443 ssl http2;"
            else
                HTTPS_LISTEN_BLOCK="    listen 443 ssl http2;"
            fi
        fi
    fi

    if [[ "$RESPONSE_MODE" == "403_json" ]]; then
        cat > "$tmp_conf" <<EOF
server {
    listen 80;${IPV6_80_LINE}

    server_name ${domain};

    server_tokens off;
    default_type application/json;
    charset utf-8;
    add_header Cache-Control "no-store" always;
    add_header X-Content-Type-Options "nosniff" always;

    return 403 '${JSON_403_BODY}';
}

server {
${HTTPS_LISTEN_BLOCK}

    server_name ${domain};

    ssl_certificate ${DOMAIN_CERT[$domain]};
    ssl_certificate_key ${DOMAIN_KEY[$domain]};

    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_prefer_server_ciphers off;
    ssl_session_cache shared:SSL:10m;
    ssl_session_timeout 1d;

    server_tokens off;
    default_type application/json;
    charset utf-8;
    add_header Cache-Control "no-store" always;
    add_header X-Content-Type-Options "nosniff" always;

    return 403 '${JSON_403_BODY}';
}
EOF
    else
        cat > "$tmp_conf" <<EOF
server {
    listen 80;${IPV6_80_LINE}

    server_name ${domain};

    root ${WEB_ROOT};
    index index.html;
    charset utf-8;

    location = /api/ping {
        default_type application/json;
        add_header Cache-Control "no-store, no-cache, must-revalidate" always;
        return 200 '{"ok":true,"site":"lovespeedtest.com","node":"edge"}\n';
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
        return 200 '{"ok":true,"site":"lovespeedtest.com","node":"edge"}\n';
    }

    location / {
        try_files \$uri \$uri/ /index.html;
    }
}
EOF
    fi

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
# 8. 检测 Nginx 配置、重启服务并逐个域名校验 HTTPS 响应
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

if ! ss -lnt 2>/dev/null | awk -v p=":${VERIFY_PORT}" '$4 ~ p"$" {found=1} END {exit !found}'; then
    rollback_all
    error "Nginx 未监听 ${VERIFY_PORT} 端口，已恢复原配置"
fi

for domain in "${DOMAINS[@]}"; do
    hdr_tmp=$(mktemp "/tmp/nginx-verify-hdr.XXXXXX")
    TEMP_FILES+=("$hdr_tmp")

    PAGE_RESP=$(curl -ksS --max-time 10 \
        -D "$hdr_tmp" \
        --resolve "${domain}:${VERIFY_PORT}:127.0.0.1" \
        -w $'\n%{http_code}' \
        "https://${domain}:${VERIFY_PORT}/" || true)

    PAGE_STATUS=$(printf '%s\n' "$PAGE_RESP" | tail -n 1)
    PAGE_BODY=$(printf '%s\n' "$PAGE_RESP" | sed '$d')

    if [[ "$RESPONSE_MODE" == "403_json" ]]; then
        if [[ "$PAGE_STATUS" != "403" ]]; then
            rollback_all
            error "[${domain}] 本机 HTTPS 校验状态码为 ${PAGE_STATUS}（预期 403），已恢复原配置"
        fi
        if [[ "$PAGE_BODY" != "$JSON_403_BODY" ]] || ! grep -qiE '^content-type:[[:space:]]*application/json' "$hdr_tmp"; then
            rollback_all
            error "[${domain}] 本机 HTTPS 403 JSON 响应校验未通过，已恢复原配置"
        fi
        info "[${domain}] 本机 HTTPS TLS 证书握手 + 403 JSON API 校验通过！"
    else
        if [[ "$PAGE_STATUS" != "200" ]]; then
            rollback_all
            error "[${domain}] 本机 HTTPS 首页验证状态码为 ${PAGE_STATUS}（预期 200），已恢复原配置"
        fi

        if ! grep -q "lovespeedtest.com" <<< "$PAGE_BODY"; then
            rollback_all
            error "[${domain}] 本机 HTTPS 首页响应内容不符合测速页预期，已恢复原配置"
        fi

        info "[${domain}] 本机 HTTPS 200 测速伪装页校验通过！"
    fi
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
if [[ "$RESPONSE_MODE" == "403_json" ]]; then
    echo " 外部直访响应：   HTTP 403 Forbidden (JSON API 风格：${JSON_403_BODY})"
else
    echo " HTTP 状态码：    200 OK（爱测速 lovespeedtest.com）"
fi
echo " SSL 续期引擎：   acme.sh (/root/.acme.sh，续期自动 reload nginx)"
if [[ "$LISTEN_MODE" == "1" ]]; then
    echo " 公网 443 状态：  已腾出给 relay-node 多 SNI 分流"
    echo " 面板回落地址：   RelayPanel 设备组「SNI 兜底回落地址」保持默认 127.0.0.1:${INTERNAL_HTTPS_PORT}"
fi
echo "============================================================"
echo
