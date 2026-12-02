#!/usr/bin/env bash

set -Eeuo pipefail

# ==============================================================================
# 增量补充新域名脚本（无损追加 · 绝不影响已配置的域名与正在运行的服务）
#
# 同时适配以下全部场景（自动识别当前机器已有配置并默认沿用）：
#   场景 1：入口中转机（配合 relay-node 多 SNI 分流 -> Nginx 127.0.0.1:10443）
#   场景 2：纯单机直连（配合 VLESS Reality 占公网 443 -> Nginx 127.0.0.1:10443 自偷）
#   场景 3：纯公网伪装站（Nginx 直接监听公网 0.0.0.0:443 & [::]:443）
#
# 安全无损承诺：
#   - 绝不删除、停用或改动任何已存在的 Nginx 站点配置
#   - 绝不删除 Cloudflare 同名或其他旧 A 记录（默认无损并存）
#   - 绝不覆盖已存在的伪装网页文件，仅在缺失时补齐
#   - 采用 nginx -t + systemctl reload nginx 平滑热加载，不断开任何现有连接
#   - 若新域名配置校验异常，仅回滚本次新增文件，原有服务零影响
# ==============================================================================

CF_API_TOKEN="${CF_API_TOKEN:-}"
CF_PROXIED=false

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
# 1. 检查基础依赖（若已安装则零改动跳过）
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
        info "补齐缺失的基础工具：${missing[*]} ..."
        if command -v apt-get >/dev/null 2>&1; then
            apt-get update -y -qq
            DEBIAN_FRONTEND=noninteractive apt-get install -y -qq \
                nginx curl jq ca-certificates openssl cron iproute2
        elif command -v dnf >/dev/null 2>&1; then
            dnf install -y -q nginx curl jq ca-certificates openssl cronie iproute
        elif command -v yum >/dev/null 2>&1; then
            yum install -y -q nginx curl jq ca-certificates openssl cronie iproute
        else
            error "未识别的包管理器，请先手动安装：${missing[*]}"
        fi
    fi

    if [[ ! -f /etc/nginx/nginx.conf ]]; then
        error "未找到 /etc/nginx/nginx.conf，请先运行初始化部署脚本"
    fi

    systemctl enable --now cron >/dev/null 2>&1 || systemctl enable --now crond >/dev/null 2>&1 || true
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

# ==============================================================================
# 2. 扫描本机当前已生效的 Nginx 站点与运行架构（只读扫描，不做任何修改）
# ==============================================================================
AVAILABLE_DIR="/etc/nginx/sites-available"
ENABLED_DIR="/etc/nginx/sites-enabled"
CONFD_DIR="/etc/nginx/conf.d"
mkdir -p "$AVAILABLE_DIR" "$ENABLED_DIR" "$CONFD_DIR"

USE_SITES_ENABLED=0
if grep -Eq 'sites-enabled' /etc/nginx/nginx.conf; then
    USE_SITES_ENABLED=1
fi

declare -a EXISTING_CONFIG_FILES=()
shopt -s nullglob
if (( USE_SITES_ENABLED == 1 )); then
    for f in "${ENABLED_DIR}"/*; do
        [[ -f "$f" ]] && EXISTING_CONFIG_FILES+=("$f")
    done
fi
for f in "${CONFD_DIR}"/*.conf; do
    [[ -f "$f" ]] && EXISTING_CONFIG_FILES+=("$f")
done
shopt -u nullglob

declare -A EXISTING_DOMAIN_FILE=()
declare -a EXISTING_DOMAINS=()
DETECTED_INTERNAL_PORT=""
DETECTED_PUBLIC_443=0
DETECTED_SELFSTEAL_STYLE=0

for cfg in "${EXISTING_CONFIG_FILES[@]:-}"; do
    [[ -z "$cfg" || ! -f "$cfg" ]] && continue
    # 提取已配置的 server_name
    while IFS= read -r sname; do
        [[ -z "$sname" || "$sname" == "_" || "$sname" == "localhost" ]] && continue
        if [[ -z "${EXISTING_DOMAIN_FILE[$sname]:-}" ]]; then
            EXISTING_DOMAIN_FILE[$sname]="$cfg"
            EXISTING_DOMAINS+=("$sname")
        fi
    done < <(awk '{sub(/#.*/, "")} $1 == "server_name" {for (i=2; i<=NF; i++) {gsub(/;/, "", $i); print tolower($i)}}' "$cfg" || true)

    # 检测是否监听 127.0.0.1:<port> ssl
    if [[ -z "$DETECTED_INTERNAL_PORT" ]]; then
        DETECTED_INTERNAL_PORT=$(awk '
            {sub(/#.*/, "")}
            /listen[[:space:]]+127\.0\.0\.1:[0-9]+/ && /ssl/ {
                if (match($0, /127\.0\.0\.1:[0-9]+/)) {
                    s = substr($0, RSTART, RLENGTH)
                    sub(/127\.0\.0\.1:/, "", s)
                    print s
                    exit
                }
            }
        ' "$cfg" || true)
    fi

    # 检测是否直接监听公网 443
    if awk '{sub(/#.*/, "")} /listen[[:space:]]+(\[::\]:|0\.0\.0\.0:)?443([[:space:];]|$)/ {found=1} END {exit !found}' "$cfg"; then
        DETECTED_PUBLIC_443=1
    fi

    # 检测是否为单机 Reality 自偷风格（含 80->HTTPS 301 或 X25519 配置）
    if awk '{sub(/#.*/, "")} /return[[:space:]]+301[[:space:]]+https:\/\/\$host/ || /ssl_ecdh_curve[[:space:]]+X25519/ {found=1} END {exit !found}' "$cfg"; then
        DETECTED_SELFSTEAL_STYLE=1
    fi
done

# 结合当前进程进一步辅助判断场景
HAS_RELAY_NODE=0
if pgrep -x "relay-node" >/dev/null 2>&1 || systemctl is-active --quiet relay-node 2>/dev/null; then
    HAS_RELAY_NODE=1
fi

DETECTED_SCENE="1"
DETECTED_DESC="场景 1：中转分流回源模式 (relay-node + Nginx 127.0.0.1:${DETECTED_INTERNAL_PORT:-10443})"
if (( DETECTED_PUBLIC_443 == 1 )); then
    DETECTED_SCENE="3"
    DETECTED_DESC="场景 3：Nginx 公网 443 直连伪装站模式"
elif (( DETECTED_SELFSTEAL_STYLE == 1 )) || { [[ -n "$DETECTED_INTERNAL_PORT" ]] && (( HAS_RELAY_NODE == 0 )); }; then
    DETECTED_SCENE="2"
    DETECTED_DESC="场景 2：纯单机 VLESS Reality (:443 直连) 自偷模式 (Nginx 127.0.0.1:${DETECTED_INTERNAL_PORT:-10443})"
elif [[ -n "$DETECTED_INTERNAL_PORT" ]]; then
    DETECTED_SCENE="1"
    DETECTED_DESC="场景 1：中转分流回源模式 (relay-node + Nginx 127.0.0.1:${DETECTED_INTERNAL_PORT})"
fi

echo
echo -e "${CYAN}==================================================================${NC}"
echo -e "${CYAN}  伪装站无损增量加域名工具（不影响任何已配置域名与运行中服务）    ${NC}"
echo -e "${CYAN}==================================================================${NC}"
echo

if (( ${#EXISTING_DOMAINS[@]} > 0 )); then
    info "检测到本机当前已生效域名 (${#EXISTING_DOMAINS[@]} 个)：${EXISTING_DOMAINS[*]}"
    info "安全保护已开启：上述已有站点配置与连接全程保持原样、绝不改动或中断"
else
    info "当前未检测到已有自定义域名配置，将直接为您增量创建新站点"
fi

echo
echo "已自动识别本机架构为：【${DETECTED_DESC}】"
echo "请选择本次新域名的部署场景："
echo "  1) 中转分流模式（配合 relay-node 占 443 -> Nginx 监听 127.0.0.1 本地回源端口）"
echo "  2) 单机 Reality 自偷模式（配合 v2node/Xray 占 443 -> Nginx 监听 127.0.0.1 本地回源端口）"
echo "  3) 公网 443 建站模式（Nginx 已直接监听公网 0.0.0.0:443 & [::]:443）"
read -rp "请输入选项 [1/2/3，直接回车默认 ${DETECTED_SCENE}]: " SCENE_MODE
SCENE_MODE="${SCENE_MODE:-$DETECTED_SCENE}"

if [[ "$SCENE_MODE" != "1" && "$SCENE_MODE" != "2" && "$SCENE_MODE" != "3" ]]; then
    error "无效的场景选项：${SCENE_MODE}"
fi

INTERNAL_HTTPS_PORT="${DETECTED_INTERNAL_PORT:-10443}"
VERIFY_PORT="443"
LISTEN_SUMMARY="0.0.0.0:443, [::]:443"

if [[ "$SCENE_MODE" == "1" || "$SCENE_MODE" == "2" ]]; then
    read -rp "请输入本机 Nginx HTTPS 回源监听端口 [默认 ${INTERNAL_HTTPS_PORT}，直接回车即可]: " INPUT_PORT
    INTERNAL_HTTPS_PORT="${INPUT_PORT:-$INTERNAL_HTTPS_PORT}"
    if ! [[ "$INTERNAL_HTTPS_PORT" =~ ^[0-9]+$ ]] || (( INTERNAL_HTTPS_PORT < 1 || INTERNAL_HTTPS_PORT > 65535 )); then
        error "端口号无效：${INTERNAL_HTTPS_PORT}"
    fi
    if (( INTERNAL_HTTPS_PORT == 443 || INTERNAL_HTTPS_PORT == 80 )); then
        error "本地回源端口不能为 ${INTERNAL_HTTPS_PORT}（公网 443 需留给 relay-node 或 Reality 监听）"
    fi
    PORT_CONFLICT_PROC=$(ss -lntp 2>/dev/null | awk -v p=":${INTERNAL_HTTPS_PORT}" '$4 ~ p"$" && $0 !~ /"nginx"/ {print $0}' || true)
    if [[ -n "$PORT_CONFLICT_PROC" ]]; then
        error "本地端口 ${INTERNAL_HTTPS_PORT} 已被非 Nginx 进程占用，请核对端口号：\n${PORT_CONFLICT_PROC}"
    fi
    VERIFY_PORT="$INTERNAL_HTTPS_PORT"
    LISTEN_SUMMARY="127.0.0.1:${INTERNAL_HTTPS_PORT}"
else
    # 场景 3：确认公网 443 未被 relay-node / v2node / xray 占用，防止误选导致 reload 冲突
    PORT443_NON_NGINX=$(ss -lntp 2>/dev/null | awk '$4 ~ /:443$/ && $0 !~ /"nginx"/ {print $0}' || true)
    if [[ -n "$PORT443_NON_NGINX" ]]; then
        error "检测到公网 443 当前正由其他后端服务监听：\n${PORT443_NON_NGINX}\n请勿选择模式 3（否则会抢占 443 端口），请重新运行并选择 1 或 2！"
    fi
fi

# ==============================================================================
# 3. 输入要补充的新域名（若误输入已存在域名，默认跳过保护原配置）
# ==============================================================================
echo
read -rp "请输入要新增补充的域名（多个新域名用空格或逗号分隔）: " RAW_DOMAINS
RAW_DOMAINS="${RAW_DOMAINS//,/ }"

declare -a CANDIDATE_DOMAINS=()
declare -A SEEN_INPUT=()

add_candidate_domain() {
    local d="$1"
    d=$(echo "$d" | tr '[:upper:]' '[:lower:]' | xargs)
    d="${d#http://}"
    d="${d#https://}"
    d="${d%%/*}"
    [[ -z "$d" ]] && return 0

    if ! [[ "$d" =~ ^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}$ ]]; then
        error "域名格式不正确：$d"
    fi

    if [[ -z "${SEEN_INPUT[$d]:-}" ]]; then
        SEEN_INPUT[$d]=1
        CANDIDATE_DOMAINS+=("$d")
    fi
}

declare -a RAW_ITEMS=()
read -r -a RAW_ITEMS <<< "$RAW_DOMAINS"
for item in "${RAW_ITEMS[@]}"; do
    add_candidate_domain "$item"
done

if (( ${#CANDIDATE_DOMAINS[@]} == 0 )); then
    error "未输入任何有效的新域名"
fi

declare -a DOMAINS=()
for d in "${CANDIDATE_DOMAINS[@]}"; do
    if [[ -n "${EXISTING_DOMAIN_FILE[$d]:-}" ]]; then
        echo
        warn "域名 [${d}] 已存在于现有配置 (${EXISTING_DOMAIN_FILE[$d]})"
        read -rp "为保护现有服务，是否跳过 [${d}]？[Y/n，默认 Y 跳过]: " SKIP_EXISTING
        SKIP_EXISTING="${SKIP_EXISTING:-Y}"
        if [[ "$SKIP_EXISTING" =~ ^[Yy]$ ]]; then
            info "已跳过已有域名：${d}"
            continue
        fi
    fi
    DOMAINS+=("$d")
done

if (( ${#DOMAINS[@]} == 0 )); then
    info "没有需要新增的域名，系统未做任何更改。"
    exit 0
fi

echo
read -rp "是否为新域名自动添加本机公网 IP 的 Cloudflare DNS A 记录？[Y/n，默认 Y]: " UPDATE_DNS_A
UPDATE_DNS_A="${UPDATE_DNS_A:-Y}"

info "即将无损新增以下 ${#DOMAINS[@]} 个域名：${DOMAINS[*]}"

# ==============================================================================
# 4. 获取公网 IPv4 并自动读取 / 校验 Cloudflare API Token
# ==============================================================================
SERVER_IP=""
for ip_url in "https://api.ipify.org" "https://api4.ipify.org" "https://ipv4.icanhazip.com"; do
    SERVER_IP=$(curl -4 -fsS --max-time 10 "$ip_url" 2>/dev/null | xargs || true)
    [[ "$SERVER_IP" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]] && break
done

if [[ "$UPDATE_DNS_A" =~ ^[Yy]$ ]] && ! [[ "$SERVER_IP" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]]; then
    error "无法获取服务器公网 IPv4"
fi
if [[ -n "$SERVER_IP" ]]; then
    info "本机公网 IPv4：${SERVER_IP}"
fi

ACME_HOME="/root/.acme.sh"
ACME_SH="${ACME_HOME}/acme.sh"
ACME_ACCOUNT_CONF="${ACME_HOME}/account.conf"
CF_CRED_BACKUP="/etc/letsencrypt/cloudflare.ini"

cert_is_valid_30d() {
    local cert_file="$1"
    [[ -f "$cert_file" ]] && openssl x509 -in "$cert_file" -noout -checkend 2592000 >/dev/null 2>&1
}

NEED_CF_API=0
if [[ "$UPDATE_DNS_A" =~ ^[Yy]$ ]]; then
    NEED_CF_API=1
else
    for domain in "${DOMAINS[@]}"; do
        if ! cert_is_valid_30d "/etc/letsencrypt/live/${domain}/fullchain.pem" || [[ ! -f "/etc/letsencrypt/live/${domain}/privkey.pem" ]]; then
            NEED_CF_API=1
            break
        fi
    done
fi

CF_API="https://api.cloudflare.com/client/v4"
declare -a CF_AUTH_HEADER=()

if (( NEED_CF_API == 1 )); then
    if [[ -z "$CF_API_TOKEN" ]]; then
        if [[ -f "$ACME_ACCOUNT_CONF" ]]; then
            CF_API_TOKEN=$(awk -F'=' '/^SAVED_CF_Token=/ {v=$2; gsub(/^[\x27"]|[\x27"]$/, "", v); gsub(/[[:space:]]/, "", v); print v; exit}' "$ACME_ACCOUNT_CONF" || true)
        fi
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

    if [[ -z "$CF_API_TOKEN" ]]; then
        error "Cloudflare API Token 不能为空"
    fi

    CF_AUTH_HEADER=(
        -H "Authorization: Bearer ${CF_API_TOKEN}"
        -H "Content-Type: application/json"
    )

    info "正在验证 Cloudflare API Token ..."
    CF_VERIFY=$(curl -fsS "${CF_AUTH_HEADER[@]}" "${CF_API}/zones?per_page=1" 2>/dev/null || true)
    if [[ "$(echo "$CF_VERIFY" | jq -r '.success // false' 2>/dev/null)" != "true" ]]; then
        error "Cloudflare API Token 验证失败，请检查权限（Zone -> Zone -> Read, Zone -> DNS -> Edit）"
    fi
    info "Cloudflare API Token 验证通过"
fi

# ==============================================================================
# 5. 为新域名添加 Cloudflare DNS A 记录（默认保留其他已有记录，绝不误删）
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
        for domain in "${DOMAINS[@]}"; do
            zone_id=$(find_zone_id "$domain" || true)
            if [[ -z "$zone_id" ]]; then
                error "无法找到域名 ${domain} 对应的 Cloudflare Zone"
            fi
            DOMAIN_ZONE_ID[$domain]="$zone_id"

            dns_resp=$(curl -fsS "${CF_AUTH_HEADER[@]}" "${CF_API}/zones/${zone_id}/dns_records?type=A&name=${domain}")
            if [[ "$(echo "$dns_resp" | jq -r '.success')" != "true" ]]; then
                echo "$dns_resp" | jq . >&2 || true
                error "[${domain}] Cloudflare DNS 记录查询失败"
            fi

            other_ips=$(echo "$dns_resp" | jq -r --arg ip "$SERVER_IP" '[.result[]? | select(.content != $ip) | .content] | join(", ")' || true)
            if [[ -n "$other_ips" ]]; then
                echo
                read -rp "检测到新域名 [${domain}] 在 Cloudflare 已有其他 IP 记录 (${other_ips})，是否保留它们并存？（多入口共用域名选 Y；旧域名迁机清理旧 IP 选 n）[Y/n，默认 Y 保留]: " KEEP_OTHER_DNS
                KEEP_OTHER_DNS="${KEEP_OTHER_DNS:-Y}"
                if ! [[ "$KEEP_OTHER_DNS" =~ ^[Yy]$ ]]; then
                    while IFS= read -r old_rec_id; do
                        [[ -z "$old_rec_id" ]] && continue
                        curl -fsS -X DELETE "${CF_AUTH_HEADER[@]}" "${CF_API}/zones/${zone_id}/dns_records/${old_rec_id}" >/dev/null
                    done < <(echo "$dns_resp" | jq -r --arg ip "$SERVER_IP" '.result[]? | select(.content != $ip) | .id')
                    info "[${domain}] 已清理旧 A 记录 (${other_ips})"
                fi
            fi

            current_rec_id=$(echo "$dns_resp" | jq -r --arg ip "$SERVER_IP" 'first(.result[]? | select(.content == $ip) | .id) // empty')
            current_rec_proxied=$(echo "$dns_resp" | jq -r --arg ip "$SERVER_IP" 'first(.result[]? | select(.content == $ip) | .proxied) // false')

            dns_data=$(jq -n \
                --arg type "A" \
                --arg name "$domain" \
                --arg content "$SERVER_IP" \
                --argjson proxied "$CF_PROXIED" \
                '{type: $type, name: $name, content: $content, ttl: 60, proxied: $proxied}')

            if [[ -n "$current_rec_id" ]]; then
                if [[ "$current_rec_proxied" == "true" ]]; then
                    update_res=$(curl -fsS -X PUT "${CF_AUTH_HEADER[@]}" "${CF_API}/zones/${zone_id}/dns_records/${current_rec_id}" --data "$dns_data")
                    if [[ "$(echo "$update_res" | jq -r '.success')" != "true" ]]; then
                        echo "$update_res" | jq . >&2 || true
                        error "[${domain}] 关闭 Cloudflare 小云朵代理失败"
                    fi
                    info "[${domain}] 本机 A 记录已切换为仅 DNS 直连（关闭小云朵）"
                else
                    info "[${domain}] 本机 IP (${SERVER_IP}) 的 A 记录已存在，无需重复添加"
                fi
            else
                create_res=$(curl -fsS -X POST "${CF_AUTH_HEADER[@]}" "${CF_API}/zones/${zone_id}/dns_records" --data "$dns_data")
                if [[ "$(echo "$create_res" | jq -r '.success')" != "true" ]]; then
                    echo "$create_res" | jq . >&2 || true
                    error "[${domain}] Cloudflare DNS A 记录新增失败"
                fi
                info "[${domain}] DNS A 记录新增成功 -> ${SERVER_IP}"
            fi
        done
    else
        info "已跳过 Cloudflare DNS A 记录修改"
    fi
fi

# ==============================================================================
# 6. 为新域名签发 / 沿用 Let's Encrypt ECC 证书（不影响已有域名的续期任务）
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
    cert_dir="/etc/letsencrypt/live/${domain}"
    cert_path="${cert_dir}/fullchain.pem"
    key_path="${cert_dir}/privkey.pem"

    if [[ -f "$cert_path" && -f "$key_path" ]] && cert_is_valid_30d "$cert_path"; then
        info "[${domain}] 检测到有效现有证书（剩余 >30 天），直接沿用：${cert_path}"
        DOMAIN_CERT[$domain]="$cert_path"
        DOMAIN_KEY[$domain]="$key_path"
        continue
    fi

    ensure_acme_sh

    zone_id="${DOMAIN_ZONE_ID[$domain]:-}"
    if [[ -z "$zone_id" ]]; then
        zone_id=$(find_zone_id "$domain" || true)
    fi
    if [[ -z "$zone_id" ]]; then
        error "[${domain}] 无法获取 Cloudflare Zone ID，无法签发证书"
    fi

    info "[${domain}] 正在通过 acme.sh (Cloudflare DNS-01) 申请 Let's Encrypt ECC 证书..."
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

    mkdir -p "$cert_dir"
    chmod 700 "$cert_dir"
    [[ -L "$cert_path" ]] && rm -f "$cert_path"
    [[ -L "$key_path" ]]  && rm -f "$key_path"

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
    info "[${domain}] SSL 证书签发并安装成功"
done

# ==============================================================================
# 7. 确保伪装网页目录就绪（若 index.html 已存在则保持原样不覆盖）
# ==============================================================================
WEB_ROOT="/var/www/edge-speedtest"
mkdir -p "$WEB_ROOT"
chmod 755 /var /var/www "$WEB_ROOT"

if [[ ! -s "${WEB_ROOT}/index.html" ]]; then
    info "检测到 ${WEB_ROOT}/index.html 尚未创建，正在补齐默认测速伪装页..."
    if [[ "$SCENE_MODE" == "2" ]]; then
        cat > "${WEB_ROOT}/index.html" <<'HTML_EOF'
<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>68speetest.com — 节点连通性与延迟测速基准</title>
<style>
  :root {
    --lb-bg: #f6f4ef;
    --lb-paper: #fffdf9;
    --lb-tint: #f1ede4;
    --lb-border: #dfd9cc;
    --lb-ink: #1c1917;
    --lb-muted: #6b645b;
    --lb-indigo: #4338ca;
    --lb-indigo-soft: #eef2ff;
    --lb-sage: #15803d;
    --lb-sage-soft: #f0fdf4;
    --lb-amber: #b45309;
    --lb-amber-soft: #fef3c7;
    --lb-red: #b91c1c;
  }
  *, *::before, *::after { box-sizing: border-box; margin: 0; padding: 0; }
  body {
    min-height: 100vh;
    font-family: "Noto Sans SC", "PingFang SC", "Microsoft YaHei", system-ui, -apple-system, sans-serif;
    color: var(--lb-ink);
    background-color: var(--lb-bg);
    background-image: radial-gradient(rgba(28, 25, 23, 0.08) 1px, transparent 1px);
    background-size: 22px 22px;
    line-height: 1.5;
  }
  .lb-wrap {
    max-width: 920px;
    margin: 0 auto;
    padding: 26px 18px 40px;
    display: flex;
    flex-direction: column;
    gap: 18px;
  }
  .lb-nav {
    display: flex;
    justify-content: space-between;
    align-items: center;
    flex-wrap: wrap;
    gap: 10px;
    padding-bottom: 14px;
    border-bottom: 2px solid var(--lb-ink);
  }
  .lb-mark {
    display: flex;
    align-items: center;
    gap: 10px;
  }
  .lb-monogram {
    width: 32px;
    height: 32px;
    border-radius: 8px;
    background: var(--lb-ink);
    color: #fffdf9;
    font-family: ui-monospace, "SFMono-Regular", Menlo, Consolas, monospace;
    font-weight: 700;
    font-size: 14px;
    display: grid;
    place-items: center;
    letter-spacing: -0.02em;
  }
  .lb-mark-name {
    font-size: 17px;
    font-weight: 800;
    letter-spacing: -0.02em;
  }
  .lb-live-tag {
    display: inline-flex;
    align-items: center;
    gap: 7px;
    padding: 5px 12px;
    border-radius: 8px;
    background: var(--lb-sage-soft);
    border: 1px solid rgba(21, 128, 61, 0.25);
    color: var(--lb-sage);
    font-size: 12px;
    font-weight: 600;
  }
  .lb-live-tag i {
    width: 8px;
    height: 8px;
    border-radius: 50%;
    background: var(--lb-sage);
    display: inline-block;
  }
  .lb-panel {
    background: var(--lb-paper);
    border: 1px solid var(--lb-border);
    border-radius: 14px;
    box-shadow: 0 10px 26px rgba(28, 25, 23, 0.05);
    overflow: hidden;
  }
  .lb-hero {
    padding: 22px 24px;
    display: flex;
    justify-content: space-between;
    align-items: center;
    flex-wrap: wrap;
    gap: 16px;
    border-bottom: 1px solid var(--lb-border);
  }
  .lb-hero h1 {
    font-size: 21px;
    font-weight: 700;
    letter-spacing: -0.01em;
  }
  .lb-hero-sub {
    margin-top: 4px;
    font-size: 13px;
    color: var(--lb-muted);
    font-family: ui-monospace, "SFMono-Regular", Menlo, Consolas, monospace;
  }
  .lb-cta-group {
    display: flex;
    gap: 10px;
    flex-wrap: wrap;
  }
  .lb-btn {
    border-radius: 10px;
    padding: 11px 22px;
    font-size: 13.5px;
    font-weight: 600;
    cursor: pointer;
    transition: transform 0.12s ease, opacity 0.12s ease, background 0.12s ease;
  }
  .lb-btn-go {
    border: 1px solid var(--lb-indigo);
    background: var(--lb-indigo);
    color: #ffffff;
  }
  .lb-btn-go:hover:not(:disabled) { transform: translateY(-1px); opacity: 0.94; }
  .lb-btn-go:disabled { opacity: 0.55; cursor: not-allowed; }
  .lb-btn-alt {
    border: 1px solid var(--lb-border);
    background: var(--lb-tint);
    color: var(--lb-ink);
  }
  .lb-btn-alt:hover { background: #e8e2d5; }
  .lb-drawer {
    display: none;
    padding: 16px 24px;
    background: var(--lb-tint);
    border-bottom: 1px solid var(--lb-border);
  }
  .lb-drawer.open { display: block; }
  .lb-drawer-row {
    display: flex;
    align-items: center;
    gap: 10px;
    flex-wrap: wrap;
  }
  .lb-drawer-note {
    font-size: 12.5px;
    color: var(--lb-muted);
    margin-bottom: 10px;
  }
  .lb-token-in {
    flex: 1;
    min-width: 210px;
    padding: 9px 12px;
    border-radius: 8px;
    border: 1px solid var(--lb-border);
    background: var(--lb-paper);
    color: var(--lb-ink);
    font-size: 13px;
    outline: none;
  }
  .lb-token-in:focus { border-color: var(--lb-indigo); }
  .lb-token-btn {
    padding: 9px 16px;
    border-radius: 8px;
    border: none;
    background: var(--lb-ink);
    color: #fffdf9;
    font-size: 13px;
    font-weight: 600;
    cursor: pointer;
  }
  .lb-drawer-err {
    display: none;
    margin-top: 10px;
    padding: 8px 12px;
    border-radius: 8px;
    background: var(--lb-amber-soft);
    border: 1px solid rgba(180, 83, 9, 0.28);
    color: var(--lb-amber);
    font-size: 12.5px;
  }
  .lb-band {
    padding: 22px 24px;
    display: grid;
    grid-template-columns: 240px 1fr;
    gap: 20px;
    align-items: center;
    border-bottom: 1px solid var(--lb-border);
  }
  @media (max-width: 720px) {
    .lb-band { grid-template-columns: 1fr; }
  }
  .lb-big-label {
    font-size: 12px;
    font-weight: 600;
    color: var(--lb-muted);
    text-transform: uppercase;
    letter-spacing: 0.06em;
  }
  .lb-big-num {
    margin-top: 6px;
    font-family: ui-monospace, "SFMono-Regular", Menlo, Consolas, monospace;
    font-size: 46px;
    font-weight: 800;
    letter-spacing: -0.04em;
    line-height: 1.05;
    color: var(--lb-ink);
    font-variant-numeric: tabular-nums;
  }
  .lb-big-num span {
    font-size: 15px;
    font-weight: 600;
    color: var(--lb-muted);
    margin-left: 4px;
  }
  .lb-big-status {
    margin-top: 8px;
    font-size: 12.5px;
    color: var(--lb-muted);
  }
  .lb-spark-wrap {
    background: var(--lb-tint);
    border: 1px solid var(--lb-border);
    border-radius: 10px;
    padding: 12px 14px 10px;
  }
  .lb-spark-head {
    display: flex;
    justify-content: space-between;
    font-size: 11.5px;
    color: var(--lb-muted);
    margin-bottom: 6px;
    font-family: ui-monospace, "SFMono-Regular", Menlo, Consolas, monospace;
  }
  .lb-spark-svg { width: 100%; height: 92px; display: block; }
  .lb-kpis {
    display: grid;
    grid-template-columns: repeat(4, 1fr);
    border-bottom: 1px solid var(--lb-border);
  }
  @media (max-width: 640px) {
    .lb-kpis { grid-template-columns: repeat(2, 1fr); }
  }
  .lb-kpi {
    padding: 16px 20px;
    border-right: 1px solid var(--lb-border);
  }
  .lb-kpi:last-child { border-right: none; }
  @media (max-width: 640px) {
    .lb-kpi:nth-child(2n) { border-right: none; }
    .lb-kpi:nth-child(-n+2) { border-bottom: 1px solid var(--lb-border); }
  }
  .lb-kpi-k { font-size: 12px; color: var(--lb-muted); }
  .lb-kpi-v {
    margin-top: 4px;
    font-family: ui-monospace, "SFMono-Regular", Menlo, Consolas, monospace;
    font-size: 22px;
    font-weight: 700;
    font-variant-numeric: tabular-nums;
  }
  .lb-kpi-v small { font-size: 12px; font-weight: 500; color: var(--lb-muted); margin-left: 3px; }
  .lb-trace {
    padding: 16px 24px 20px;
  }
  .lb-trace-head {
    display: flex;
    justify-content: space-between;
    align-items: center;
    margin-bottom: 10px;
    font-size: 12px;
    color: var(--lb-muted);
  }
  .lb-pills {
    display: flex;
    flex-wrap: wrap;
    gap: 7px;
    min-height: 30px;
  }
  .lb-pill {
    font-family: ui-monospace, "SFMono-Regular", Menlo, Consolas, monospace;
    font-size: 11.5px;
    padding: 4px 9px;
    border-radius: 6px;
    background: var(--lb-tint);
    border: 1px solid var(--lb-border);
    color: var(--lb-ink);
  }
  .lb-pill.ok { background: var(--lb-indigo-soft); border-color: rgba(67, 56, 202, 0.22); color: var(--lb-indigo); }
  .lb-pill.err { background: #fef2f2; border-color: rgba(185, 28, 28, 0.25); color: var(--lb-red); }
  .lb-foot {
    display: flex;
    justify-content: space-between;
    flex-wrap: wrap;
    gap: 8px;
    font-size: 12px;
    color: var(--lb-muted);
    padding: 2px 4px;
  }
</style>
</head>
<body>
  <div class="lb-wrap">
    <nav class="lb-nav">
      <div class="lb-mark">
        <span class="lb-monogram">68</span>
        <span class="lb-mark-name">68speetest.com 测速基准</span>
      </div>
      <div class="lb-live-tag"><i></i> 节点在线 · 低负载探测已就绪</div>
    </nav>

    <main class="lb-panel">
      <section class="lb-hero">
        <div>
          <h1>68SpeeTest 线路响应与稳定度测速</h1>
          <p class="lb-hero-sub" id="lbTargetInfo">测速节点：正在解析...</p>
        </div>
        <div class="lb-cta-group">
          <button type="button" class="lb-btn lb-btn-go" id="lbStartBtn">开始测速</button>
          <button type="button" class="lb-btn lb-btn-alt" id="lbBwToggle">带宽压力测试</button>
        </div>
      </section>

      <section class="lb-drawer" id="lbDrawer">
        <p class="lb-drawer-note">全速率带宽压测仅限内部运维诊断使用，公共访问默认采用无损轻量探测以防止异常流量消耗。</p>
        <form class="lb-drawer-row" id="lbTokenForm">
          <input class="lb-token-in" id="lbTokenIn" type="password" placeholder="输入运维压测口令 (Benchmark Key)" autocomplete="off" />
          <button type="submit" class="lb-token-btn">提交校验</button>
        </form>
        <div class="lb-drawer-err" id="lbTokenErr"></div>
      </section>

      <section class="lb-band">
        <div>
          <div class="lb-big-label">平均响应耗时</div>
          <div class="lb-big-num"><b id="lbAvgVal">--</b><span>ms</span></div>
          <div class="lb-big-status" id="lbStatusLine">点击「开始测速」执行 12 轮连续采样</div>
        </div>
        <div class="lb-spark-wrap">
          <div class="lb-spark-head">
            <span>实时往返延迟曲线 (ms)</span>
            <span id="lbSparkRange">量程：等待采样</span>
          </div>
          <svg class="lb-spark-svg" viewBox="0 0 420 92" preserveAspectRatio="none" aria-label="延迟曲线图">
            <defs>
              <linearGradient id="lbAreaFill" x1="0" y1="0" x2="0" y2="1">
                <stop offset="0%" stop-color="#4338ca" stop-opacity="0.22" />
                <stop offset="100%" stop-color="#4338ca" stop-opacity="0.01" />
              </linearGradient>
            </defs>
            <line x1="0" y1="23" x2="420" y2="23" stroke="#dfd9cc" stroke-dasharray="3 4" />
            <line x1="0" y1="46" x2="420" y2="46" stroke="#dfd9cc" stroke-dasharray="3 4" />
            <line x1="0" y1="69" x2="420" y2="69" stroke="#dfd9cc" stroke-dasharray="3 4" />
            <path id="lbArea" d="" fill="url(#lbAreaFill)" />
            <polyline id="lbLine" points="" fill="none" stroke="#4338ca" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round" />
          </svg>
        </div>
      </section>

      <section class="lb-kpis">
        <div class="lb-kpi">
          <div class="lb-kpi-k">最佳延迟 (Min)</div>
          <div class="lb-kpi-v"><span id="lbMinVal">--</span><small>ms</small></div>
        </div>
        <div class="lb-kpi">
          <div class="lb-kpi-k">高分位延迟 (P95)</div>
          <div class="lb-kpi-v"><span id="lbP95Val">--</span><small>ms</small></div>
        </div>
        <div class="lb-kpi">
          <div class="lb-kpi-k">延迟抖动 (Jitter)</div>
          <div class="lb-kpi-v"><span id="lbJitVal">--</span><small>ms</small></div>
        </div>
        <div class="lb-kpi">
          <div class="lb-kpi-k">连通稳定度</div>
          <div class="lb-kpi-v"><span id="lbOkVal">--</span><small>%</small></div>
        </div>
      </section>

      <section class="lb-trace">
        <div class="lb-trace-head">
          <span>采样包记录</span>
          <span id="lbCounter">0 / 12 次</span>
        </div>
        <div class="lb-pills" id="lbPills">
          <span class="lb-pill">等待启动测试...</span>
        </div>
      </section>
    </main>

    <footer class="lb-foot">
      <span id="lbProtoNote">传输协议：HTTPS</span>
      <span>© 68speetest.com · 轻量级无损节点延迟测速服务</span>
    </footer>
  </div>

<script>
(function () {
  var TOTAL = 12;
  var host = window.location.hostname || '68speetest.com';
  var scheme = window.location.protocol.replace(':', '').toUpperCase();

  var elTarget = document.getElementById('lbTargetInfo');
  var elProto = document.getElementById('lbProtoNote');
  var elStart = document.getElementById('lbStartBtn');
  var elToggle = document.getElementById('lbBwToggle');
  var elDrawer = document.getElementById('lbDrawer');
  var elForm = document.getElementById('lbTokenForm');
  var elTokenIn = document.getElementById('lbTokenIn');
  var elTokenErr = document.getElementById('lbTokenErr');
  var elAvg = document.getElementById('lbAvgVal');
  var elMin = document.getElementById('lbMinVal');
  var elP95 = document.getElementById('lbP95Val');
  var elJit = document.getElementById('lbJitVal');
  var elOk = document.getElementById('lbOkVal');
  var elStatus = document.getElementById('lbStatusLine');
  var elCounter = document.getElementById('lbCounter');
  var elPills = document.getElementById('lbPills');
  var elLine = document.getElementById('lbLine');
  var elArea = document.getElementById('lbArea');
  var elRange = document.getElementById('lbSparkRange');

  elTarget.textContent = '目标节点：' + host + '  (' + scheme + ')';
  elProto.textContent = '当前链路：' + scheme + ' / TLS 加密传输';

  elToggle.addEventListener('click', function () {
    elDrawer.classList.toggle('open');
    if (elDrawer.classList.contains('open')) elTokenIn.focus();
  });

  elForm.addEventListener('submit', function (e) {
    e.preventDefault();
    var val = (elTokenIn.value || '').trim();
    elTokenErr.style.display = 'block';
    if (!val) {
      elTokenErr.textContent = '请输入有效的运维压测口令。';
      return;
    }
    elTokenErr.textContent = '口令校验未通过：68speetest.com 公开测速入口仅支持无损延迟采样，已阻止大流量压测任务。';
    elTokenIn.value = '';
  });

  function sleep(ms) {
    return new Promise(function (r) { setTimeout(r, ms); });
  }

  function drawSparkline(values) {
    if (!values.length) {
      elLine.setAttribute('points', '');
      elArea.setAttribute('d', '');
      elRange.textContent = '量程：等待采样';
      return;
    }
    var lo = Math.min.apply(null, values);
    var hi = Math.max.apply(null, values);
    var padLo = Math.max(0, lo - 4);
    var padHi = Math.max(padLo + 10, hi + 4);
    elRange.textContent = '量程：' + lo.toFixed(1) + ' ~ ' + hi.toFixed(1) + ' ms';

    var pts = [];
    for (var i = 0; i < values.length; i++) {
      var x = values.length === 1 ? 210 : Math.round((i / (TOTAL - 1)) * 408) + 6;
      var norm = (values[i] - padLo) / (padHi - padLo);
      var y = Math.round(82 - norm * 68);
      pts.push(x + ',' + y);
    }
    elLine.setAttribute('points', pts.join(' '));
    if (values.length >= 2) {
      var firstX = pts[0].split(',')[0];
      var lastX = pts[pts.length - 1].split(',')[0];
      elArea.setAttribute('d', 'M ' + firstX + ',88 L ' + pts.join(' L ') + ' L ' + lastX + ',88 Z');
    } else {
      elArea.setAttribute('d', '');
    }
  }

  async function sendPing(seq) {
    var start = performance.now();
    var resp = await fetch('/api/ping?lb=' + Date.now() + '_' + seq, { cache: 'no-store' });
    var cost = performance.now() - start;
    if (!resp.ok) throw new Error('status ' + resp.status);
    return cost;
  }

  async function runBenchmark() {
    elStart.disabled = true;
    elStart.textContent = '采样中...';
    elStatus.textContent = '正在建立安全连接并预热测试通道...';
    elPills.innerHTML = '';
    elCounter.textContent = '0 / ' + TOTAL + ' 次';
    drawSparkline([]);

    var good = [];
    var okCount = 0;

    try {
      try { await sendPing('init'); } catch (_) {}

      for (var i = 0; i < TOTAL; i++) {
        elStatus.textContent = '正在执行第 ' + (i + 1) + ' / ' + TOTAL + ' 轮连通性探测...';
        var pill = document.createElement('span');
        pill.className = 'lb-pill';
        var idxText = '#' + String(i + 1).padStart(2, '0');

        try {
          var ms = await sendPing(String(i + 1));
          okCount++;
          good.push(ms);
          pill.classList.add('ok');
          pill.textContent = idxText + ' ' + ms.toFixed(1) + 'ms';
        } catch (_) {
          pill.classList.add('err');
          pill.textContent = idxText + ' 超时';
        }

        elPills.appendChild(pill);
        elCounter.textContent = (i + 1) + ' / ' + TOTAL + ' 次';
        drawSparkline(good);

        if (good.length > 0) {
          var sorted = good.slice().sort(function (a, b) { return a - b; });
          var avg = good.reduce(function (a, b) { return a + b; }, 0) / good.length;
          var p95Idx = Math.min(sorted.length - 1, Math.floor(sorted.length * 0.95));
          var jSum = 0;
          for (var j = 1; j < good.length; j++) jSum += Math.abs(good[j] - good[j - 1]);
          var jitter = good.length > 1 ? jSum / (good.length - 1) : 0;

          elAvg.textContent = avg.toFixed(1);
          elMin.textContent = sorted[0].toFixed(1);
          elP95.textContent = sorted[p95Idx].toFixed(1);
          elJit.textContent = jitter.toFixed(1);
        }
        elOk.textContent = Math.round((okCount / (i + 1)) * 100).toString();
        if (i < TOTAL - 1) await sleep(50);
      }

      if (good.length > 0) {
        var nowStr = new Date().toLocaleTimeString('zh-CN', { hour12: false });
        elStatus.textContent = '基准测速完成 (' + nowStr + ') · 链路运行平稳';
      } else {
        elStatus.textContent = '探测未收到应答，请检查网络环境后重试';
      }
    } catch (err) {
      elStatus.textContent = '测试中断：' + (err && err.message ? err.message : '连接失败');
    } finally {
      elStart.disabled = false;
      elStart.textContent = '重新测速';
    }
  }

  elStart.addEventListener('click', runBenchmark);
})();
</script>
</body>
</html>
HTML_EOF
    else
        cat > "${WEB_ROOT}/index.html" <<'HTML_EOF'
<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>68SpeeTest · 宽带延迟与线路测速 | 68speetest.com</title>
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
        <div class="fp-logo" aria-hidden="true" style="color:#ffffff;font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-weight:800;font-size:15px;letter-spacing:-0.04em;">68</div>
        <div class="fp-brand-text">
          <strong>68SpeeTest 线路测速</strong>
          <span>68speetest.com · 宽带往返延迟与链路抖动诊断</span>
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
      © 68speetest.com · 68SpeeTest 轻量级 HTTP/TLS 响应测速接口（零大文件下载消耗）
    </footer>
  </div>

<script>
(function () {
  var ROUNDS = 10;
  var ARC_LEN = 320.44;
  var host = window.location.hostname || '68speetest.com';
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
    elGateMsg.textContent = '授权码校验失败：68speetest.com 公共测速节点未开放免密高负载压测，请使用标准延迟探测模式。';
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
    fi
    chmod 644 "${WEB_ROOT}/index.html"
fi

# ==============================================================================
# 8. 仅写入本次新增域名的独立配置文件（绝不触碰任何其他已有文件，支持无损回滚）
# ==============================================================================
TIMESTAMP=$(date '+%Y%m%d-%H%M%S')
declare -A OVERWRITE_BACKUP_MAP=()
declare -a CREATED_CONFS=()
declare -a CREATED_LINKS=()
declare -a TEMP_FILES=()

cleanup_temps() {
    local f
    for f in "${TEMP_FILES[@]:-}"; do
        [[ -n "$f" ]] && rm -f "$f"
    done
}
trap cleanup_temps EXIT

rollback_new_only() {
    warn "检测到新配置校验未通过，正在仅撤回本次新增文件（原有站点保持不变）..."
    local p bak
    for p in "${CREATED_LINKS[@]:-}"; do
        [[ -n "$p" ]] && rm -f "$p"
    done
    for p in "${CREATED_CONFS[@]:-}"; do
        [[ -n "$p" ]] && rm -f "$p"
    done
    for p in "${!OVERWRITE_BACKUP_MAP[@]}"; do
        bak="${OVERWRITE_BACKUP_MAP[$p]}"
        [[ -f "$bak" ]] && mv -f "$bak" "$p"
    done
    if systemctl is-active --quiet nginx; then
        nginx -t >/dev/null 2>&1 && systemctl reload nginx >/dev/null 2>&1 || true
    fi
}

# 沿用本机现有配置中的 ssl_session_cache 大小（若已定义），防止多站点共享缓存大小不一致报错
SSL_CACHE_DIRECTIVE="ssl_session_cache shared:SSL:10m;"
if (( ${#EXISTING_CONFIG_FILES[@]} > 0 )); then
    FOUND_CACHE=$(grep -hE '^[[:space:]]*ssl_session_cache[[:space:]]+shared:SSL:[^;]+;' "${EXISTING_CONFIG_FILES[@]}" 2>/dev/null | head -n 1 | xargs || true)
    if [[ -n "$FOUND_CACHE" ]]; then
        SSL_CACHE_DIRECTIVE="$FOUND_CACHE"
    fi
fi

ENABLE_PORT_80=1
PORT80_OTHER=$(ss -lntp 2>/dev/null | awk '$4 ~ /:80$/ && $0 !~ /"nginx"/ {print $0}' || true)
if [[ -n "$PORT80_OTHER" ]]; then
    ENABLE_PORT_80=0
    warn "检测到 80 端口由非 Nginx 程序监听，新域名将仅配置 HTTPS 端口 (${LISTEN_SUMMARY})"
fi

HAS_IPV6=0
if [[ -s /proc/net/if_inet6 ]]; then
    HAS_IPV6=1
fi

USE_MODERN_HTTP2=0
if nginx_supports_http2_directive; then
    USE_MODERN_HTTP2=1
fi

for domain in "${DOMAINS[@]}"; do
    if (( USE_SITES_ENABLED == 1 )); then
        conf_path="${AVAILABLE_DIR}/${domain}"
        if [[ -L "$conf_path" ]]; then
            resolved=$(readlink -f "$conf_path" || true)
            [[ -n "$resolved" ]] && conf_path="$resolved"
        fi
    else
        conf_path="${CONFD_DIR}/${domain}.conf"
    fi

    if [[ -f "$conf_path" ]]; then
        bak_path="${conf_path}.backup-${TIMESTAMP}"
        cp -a "$conf_path" "$bak_path"
        OVERWRITE_BACKUP_MAP["$conf_path"]="$bak_path"
    else
        CREATED_CONFS+=("$conf_path")
    fi

    tmp_conf=$(mktemp "/tmp/nginx-add-${domain}.XXXXXX")
    TEMP_FILES+=("$tmp_conf")

    # 组装 HTTPS 监听段
    if [[ "$SCENE_MODE" == "1" || "$SCENE_MODE" == "2" ]]; then
        if (( USE_MODERN_HTTP2 == 1 )); then
            HTTPS_LISTEN_BLOCK="    listen 127.0.0.1:${INTERNAL_HTTPS_PORT} ssl;
    http2 on;"
        else
            HTTPS_LISTEN_BLOCK="    listen 127.0.0.1:${INTERNAL_HTTPS_PORT} ssl http2;"
        fi
    else
        IPV6_443_LINE=""
        if (( USE_MODERN_HTTP2 == 1 )); then
            if (( HAS_IPV6 == 1 )); then
                IPV6_443_LINE=$'\n    listen [::]:443 ssl;'
            fi
            HTTPS_LISTEN_BLOCK="    listen 443 ssl;${IPV6_443_LINE}
    http2 on;"
        else
            if (( HAS_IPV6 == 1 )); then
                IPV6_443_LINE=$'\n    listen [::]:443 ssl http2;'
            fi
            HTTPS_LISTEN_BLOCK="    listen 443 ssl http2;${IPV6_443_LINE}"
        fi
    fi

    # 组装 HTTP 80 监听段（场景 2 单机 Reality 自偷采用 301 HTTPS；场景 1/3 保持与 setup-sni-sites.sh 一致）
    HTTP80_BLOCK=""
    if (( ENABLE_PORT_80 == 1 )); then
        IPV6_80_LINE=""
        if (( HAS_IPV6 == 1 )); then
            IPV6_80_LINE=$'\n    listen [::]:80;'
        fi
        if [[ "$SCENE_MODE" == "2" ]]; then
            HTTP80_BLOCK="server {
    listen 80;${IPV6_80_LINE}
    server_name ${domain};

    location = /api/ping {
        default_type application/json;
        add_header Cache-Control \"no-store, no-cache, must-revalidate\" always;
        return 200 '{\"ok\":true,\"site\":\"68speetest.com\",\"probe\":\"bench\"}\\n';
    }

    location / {
        return 301 https://\$host\$request_uri;
    }
}

"
        else
            HTTP80_BLOCK="server {
    listen 80;${IPV6_80_LINE}

    server_name ${domain};

    root ${WEB_ROOT};
    index index.html;
    charset utf-8;

    location = /api/ping {
        default_type application/json;
        add_header Cache-Control \"no-store, no-cache, must-revalidate\" always;
        return 200 '{\"ok\":true,\"site\":\"68speetest.com\",\"probe\":\"edge\"}\\n';
    }

    location / {
        try_files \$uri \$uri/ /index.html;
    }
}

"
        fi
    fi

    PROBE_TAG="edge"
    EXTRA_TLS_LINES=""
    if [[ "$SCENE_MODE" == "2" ]]; then
        PROBE_TAG="bench"
        EXTRA_TLS_LINES="    ssl_ecdh_curve X25519:prime256v1:secp384r1;
    ssl_prefer_server_ciphers off;
"
    fi

    cat > "$tmp_conf" <<EOF
${HTTP80_BLOCK}server {
${HTTPS_LISTEN_BLOCK}

    server_name ${domain};

    ssl_certificate ${DOMAIN_CERT[$domain]};
    ssl_certificate_key ${DOMAIN_KEY[$domain]};

    ssl_protocols TLSv1.2 TLSv1.3;
${EXTRA_TLS_LINES}    ${SSL_CACHE_DIRECTIVE}
    ssl_session_timeout 1d;

    root ${WEB_ROOT};
    index index.html;
    charset utf-8;

    add_header X-Frame-Options "SAMEORIGIN" always;
    add_header X-Content-Type-Options "nosniff" always;

    location = /api/ping {
        default_type application/json;
        add_header Cache-Control "no-store, no-cache, must-revalidate" always;
        return 200 '{"ok":true,"site":"68speetest.com","probe":"${PROBE_TAG}"}\n';
    }

    location / {
        try_files \$uri \$uri/ /index.html;
    }
}
EOF

    chmod 644 "$tmp_conf"
    mv -f "$tmp_conf" "$conf_path"

    if (( USE_SITES_ENABLED == 1 )); then
        enabled_link="${ENABLED_DIR}/${domain}"
        if [[ ! -e "$enabled_link" && ! -L "$enabled_link" ]]; then
            CREATED_LINKS+=("$enabled_link")
        fi
        ln -sfn "$conf_path" "$enabled_link"
    fi
done

# ==============================================================================
# 9. 平滑热加载 Nginx (reload 不断连) + 校验新域名 200 + 巡检原有域名无损在线
# ==============================================================================
info "检测 Nginx 配置语法..."
if ! nginx -t; then
    rollback_new_only
    error "新配置语法检测未通过，已撤回本次新增配置，原有服务不受影响"
fi

if systemctl is-active --quiet nginx; then
    info "正在平滑热加载 Nginx (systemctl reload nginx，不断开任何现有连接)..."
    if ! systemctl reload nginx; then
        rollback_new_only
        error "Nginx 平滑重载失败，已撤回本次新增配置，原有服务不受影响"
    fi
else
    info "检测到 Nginx 当前未运行，正在启动 Nginx..."
    if ! systemctl start nginx; then
        rollback_new_only
        error "Nginx 启动失败，已撤回本次新增配置"
    fi
fi

if ! ss -lnt | grep -qE ":${VERIFY_PORT}[[:space:]]"; then
    rollback_new_only
    error "Nginx 未在端口 ${VERIFY_PORT} 监听，已撤回本次新增配置"
fi

# 校验本次新增域名
for domain in "${DOMAINS[@]}"; do
    PAGE_STATUS=$(curl -ksS -o /dev/null \
        --resolve "${domain}:${VERIFY_PORT}:127.0.0.1" \
        -w '%{http_code}' \
        "https://${domain}:${VERIFY_PORT}/" || true)

    if [[ "$PAGE_STATUS" != "200" ]]; then
        rollback_new_only
        error "新增域名 [${domain}] HTTPS 校验状态码为 ${PAGE_STATUS}（预期 200），已安全撤回本次变更"
    fi
    info "新增域名 [${domain}] HTTPS 200 校验通过！"
done

# 只读巡检原有域名，向管理员确认旧站点 100% 正常在线
declare -a HEALTHY_OLD=()
for old_d in "${EXISTING_DOMAINS[@]:-}"; do
    [[ -z "$old_d" ]] && continue
    OLD_CODE=$(curl -ksS -o /dev/null --max-time 5 \
        --resolve "${old_d}:${VERIFY_PORT}:127.0.0.1" \
        -w '%{http_code}' \
        "https://${old_d}:${VERIFY_PORT}/" || true)
    if [[ "$OLD_CODE" =~ ^[234][0-9][0-9]$ ]]; then
        HEALTHY_OLD+=("${old_d}(${OLD_CODE})")
    fi
done

echo
echo "=================================================================="
echo -e "${GREEN}新域名无损补充完成！原有服务零中断！${NC}"
echo
echo " 本次新增域名 (${#DOMAINS[@]} 个)："
for domain in "${DOMAINS[@]}"; do
    echo "   + ${domain}  (证书: ${DOMAIN_CERT[$domain]})"
done
if (( ${#HEALTHY_OLD[@]} > 0 )); then
    echo
    echo " 原有站点无损在线巡检 (${#HEALTHY_OLD[@]} 个)："
    echo "   ✓ ${HEALTHY_OLD[*]}"
fi
echo
echo " HTTPS 监听地址： ${LISTEN_SUMMARY}（已通过 reload 热生效）"
if [[ "$SCENE_MODE" == "1" ]]; then
    echo
    echo -e " ${CYAN}[下一步：RelayPanel 中转面板配置]${NC}"
    echo "   在对应设备组新增转发规则：监听端口 443，SNI 填新域名（如 ${DOMAINS[0]}），目标填落地机 IP:端口"
elif [[ "$SCENE_MODE" == "2" ]]; then
    echo
    echo -e " ${CYAN}[下一步：机场面板单机 Reality 节点配置]${NC}"
    echo "   连接端口: 443  |  服务端口: 443  |  Server Name(SNI): ${DOMAINS[0]}"
    echo -e "   Server Address: ${YELLOW}127.0.0.1${NC}  |  Server Port: ${YELLOW}${INTERNAL_HTTPS_PORT}${NC}  |  Proxy Protocol: 0"
fi
echo "=================================================================="
echo
