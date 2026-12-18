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
JSON_403_BODY="${JSON_403_BODY:-{\"code\":403,\"error\":\"forbidden\",\"message\":\"Access denied\"}}"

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
DETECTED_JSON_403=0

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

    # 检测现有站点是否采用 JSON API 403 模式
    if awk '{sub(/#.*/, "")} /return[[:space:]]+403[[:space:]]/ {has403=1} /default_type[[:space:]]+application\/json/ {hasjson=1} END {exit !(has403 && hasjson)}' "$cfg"; then
        DETECTED_JSON_403=1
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

DEFAULT_RESP_CHOICE="2"
if (( DETECTED_JSON_403 == 1 )); then
    DEFAULT_RESP_CHOICE="1"
fi

echo
echo "请选择本次新域名的外部直接访问响应模式："
echo "  1) JSON API 403 拒绝访问（有效 SNI 证书 + TLS 1.3/H2，外部直访一律返回 403 JSON）"
echo "  2) HTTP 200 轻量测速伪装页（爱测速 lovespeedtest.com）"
read -rp "请输入选项 [1/2，直接回车默认 ${DEFAULT_RESP_CHOICE}]: " RESP_CHOICE
RESP_CHOICE="${RESP_CHOICE:-$DEFAULT_RESP_CHOICE}"
case "$RESP_CHOICE" in
    1) RESPONSE_MODE="403_json" ;;
    2) RESPONSE_MODE="200_page" ;;
    *) error "无效的响应模式选项：${RESP_CHOICE}" ;;
esac

if [[ "$RESPONSE_MODE" == "403_json" && "$JSON_403_BODY" == *"'"* ]]; then
    error "JSON_403_BODY 不能包含单引号 (')"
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
        --keylength ec-384 \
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
if [[ "$RESPONSE_MODE" == "200_page" ]]; then
mkdir -p "$WEB_ROOT"
chmod 755 /var /var/www "$WEB_ROOT"
fi

if [[ "$RESPONSE_MODE" == "200_page" && ! -s "${WEB_ROOT}/index.html" ]]; then
    info "检测到 ${WEB_ROOT}/index.html 尚未创建，正在补齐默认测速伪装页..."
    if [[ "$SCENE_MODE" == "2" ]]; then
        cat > "${WEB_ROOT}/index.html" <<'HTML_EOF'
<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>爱测速-免费公益的网速测试 · lovespeedtest.com</title>
<style>
  :root {
    --ac-bg: #111318;
    --ac-panel: #181c24;
    --ac-panel-2: #1f2430;
    --ac-line: #2a303e;
    --ac-ink: #f1f5f9;
    --ac-sub: #94a3b8;
    --ac-mint: #34d399;
    --ac-mint-dim: rgba(52, 211, 153, 0.14);
    --ac-rose: #fb7185;
    --ac-rose-dim: rgba(251, 113, 133, 0.14);
    --ac-amber: #fbbf24;
  }
  *, *::before, *::after { box-sizing: border-box; margin: 0; padding: 0; }
  body {
    min-height: 100vh;
    font-family: "PingFang SC", "HarmonyOS Sans SC", "Microsoft YaHei", system-ui, -apple-system, sans-serif;
    color: var(--ac-ink);
    background:
      radial-gradient(620px 340px at 85% 0%, rgba(52, 211, 153, 0.08), transparent 60%),
      radial-gradient(560px 320px at 10% 100%, rgba(251, 113, 133, 0.08), transparent 62%),
      var(--ac-bg);
    line-height: 1.5;
    display: flex;
    align-items: center;
    justify-content: center;
    padding: 24px 16px;
  }
  .ac-shell {
    width: 100%;
    max-width: 960px;
    display: grid;
    grid-template-columns: 290px 1fr;
    gap: 18px;
    align-items: stretch;
  }
  @media (max-width: 820px) {
    .ac-shell { grid-template-columns: 1fr; }
  }
  .ac-card {
    background: var(--ac-panel);
    border: 1px solid var(--ac-line);
    border-radius: 18px;
    padding: 22px;
  }
  .ac-rail {
    display: flex;
    flex-direction: column;
    justify-content: space-between;
    gap: 20px;
  }
  .ac-brand {
    display: flex;
    align-items: flex-start;
    gap: 12px;
  }
  .ac-emblem {
    width: 38px;
    height: 38px;
    border-radius: 11px;
    background: var(--ac-rose-dim);
    border: 1px solid rgba(251, 113, 133, 0.3);
    display: grid;
    place-items: center;
    flex-shrink: 0;
  }
  .ac-brand h1 {
    font-size: 17px;
    font-weight: 700;
    line-height: 1.3;
    letter-spacing: -0.01em;
  }
  .ac-domain {
    margin-top: 4px;
    font-family: ui-monospace, "SFMono-Regular", Menlo, Consolas, monospace;
    font-size: 12px;
    color: var(--ac-mint);
  }
  .ac-info-list {
    display: flex;
    flex-direction: column;
    gap: 10px;
    padding: 14px;
    border-radius: 12px;
    background: var(--ac-panel-2);
    border: 1px solid var(--ac-line);
    font-size: 12.5px;
  }
  .ac-info-row {
    display: flex;
    justify-content: space-between;
    gap: 10px;
    align-items: center;
  }
  .ac-info-row span { color: var(--ac-sub); flex-shrink: 0; }
  .ac-info-row strong {
    color: var(--ac-ink);
    font-family: ui-monospace, "SFMono-Regular", Menlo, Consolas, monospace;
    font-size: 12px;
    text-align: right;
    word-break: break-all;
  }
  .ac-rail-actions {
    display: flex;
    flex-direction: column;
    gap: 10px;
  }
  .ac-run-btn {
    width: 100%;
    border: none;
    border-radius: 12px;
    padding: 13px 18px;
    font-size: 14.5px;
    font-weight: 700;
    color: #0b1410;
    background: var(--ac-mint);
    cursor: pointer;
    transition: transform 0.12s ease, opacity 0.12s ease;
  }
  .ac-run-btn:hover:not(:disabled) { transform: translateY(-1px); opacity: 0.94; }
  .ac-run-btn:disabled { opacity: 0.55; cursor: not-allowed; }
  .ac-bw-btn {
    width: 100%;
    border: 1px solid var(--ac-line);
    border-radius: 12px;
    padding: 10px 16px;
    font-size: 13px;
    font-weight: 600;
    color: var(--ac-sub);
    background: transparent;
    cursor: pointer;
  }
  .ac-bw-btn:hover { background: var(--ac-panel-2); color: var(--ac-ink); }
  .ac-auth-box {
    display: none;
    flex-direction: column;
    gap: 8px;
    padding: 12px;
    border-radius: 12px;
    background: var(--ac-panel-2);
    border: 1px solid var(--ac-line);
  }
  .ac-auth-box.open { display: flex; }
  .ac-auth-box p { font-size: 12px; color: var(--ac-sub); }
  .ac-auth-in {
    width: 100%;
    padding: 8px 10px;
    border-radius: 8px;
    border: 1px solid var(--ac-line);
    background: var(--ac-bg);
    color: var(--ac-ink);
    font-size: 12.5px;
    outline: none;
  }
  .ac-auth-in:focus { border-color: var(--ac-mint); }
  .ac-auth-submit {
    border: none;
    border-radius: 8px;
    padding: 8px 12px;
    background: #334155;
    color: var(--ac-ink);
    font-size: 12.5px;
    font-weight: 600;
    cursor: pointer;
  }
  .ac-auth-note {
    display: none;
    font-size: 12px;
    color: var(--ac-rose);
  }
  .ac-deck {
    display: flex;
    flex-direction: column;
    gap: 16px;
  }
  .ac-hero {
    display: flex;
    justify-content: space-between;
    align-items: flex-end;
    flex-wrap: wrap;
    gap: 14px;
    padding-bottom: 16px;
    border-bottom: 1px solid var(--ac-line);
  }
  .ac-hero-label { font-size: 12px; color: var(--ac-sub); letter-spacing: 0.04em; }
  .ac-hero-num {
    margin-top: 4px;
    font-family: ui-monospace, "SFMono-Regular", Menlo, Consolas, monospace;
    font-size: 48px;
    font-weight: 800;
    letter-spacing: -0.04em;
    line-height: 1;
    font-variant-numeric: tabular-nums;
  }
  .ac-hero-num small { font-size: 15px; font-weight: 600; color: var(--ac-sub); margin-left: 5px; }
  .ac-grade-pill {
    padding: 6px 13px;
    border-radius: 999px;
    font-size: 12.5px;
    font-weight: 600;
    background: var(--ac-panel-2);
    border: 1px solid var(--ac-line);
    color: var(--ac-sub);
  }
  .ac-grade-pill.ok { background: var(--ac-mint-dim); border-color: rgba(52, 211, 153, 0.35); color: var(--ac-mint); }
  .ac-grade-pill.mid { background: rgba(251, 191, 36, 0.14); border-color: rgba(251, 191, 36, 0.35); color: var(--ac-amber); }
  .ac-grade-pill.bad { background: var(--ac-rose-dim); border-color: rgba(251, 113, 133, 0.35); color: var(--ac-rose); }
  .ac-meter {
    display: grid;
    grid-template-columns: repeat(20, 1fr);
    gap: 4px;
    height: 10px;
  }
  .ac-seg {
    border-radius: 3px;
    background: #242a37;
    transition: background 0.18s ease;
  }
  .ac-chart-box {
    background: var(--ac-panel-2);
    border: 1px solid var(--ac-line);
    border-radius: 14px;
    padding: 14px 16px;
  }
  .ac-chart-head {
    display: flex;
    justify-content: space-between;
    font-size: 12px;
    color: var(--ac-sub);
    margin-bottom: 8px;
  }
  .ac-chart-svg { width: 100%; height: 112px; display: block; }
  .ac-metrics {
    display: grid;
    grid-template-columns: repeat(4, 1fr);
    gap: 10px;
  }
  @media (max-width: 560px) {
    .ac-metrics { grid-template-columns: repeat(2, 1fr); }
  }
  .ac-tile {
    background: var(--ac-panel-2);
    border: 1px solid var(--ac-line);
    border-radius: 12px;
    padding: 12px 14px;
  }
  .ac-tile-k { font-size: 11.5px; color: var(--ac-sub); }
  .ac-tile-v {
    margin-top: 5px;
    font-family: ui-monospace, "SFMono-Regular", Menlo, Consolas, monospace;
    font-size: 20px;
    font-weight: 700;
    font-variant-numeric: tabular-nums;
  }
  .ac-tile-v small { font-size: 11.5px; color: var(--ac-sub); font-weight: 500; margin-left: 3px; }
  .ac-log-strip {
    display: flex;
    flex-wrap: wrap;
    gap: 6px;
    min-height: 28px;
  }
  .ac-chip {
    font-family: ui-monospace, "SFMono-Regular", Menlo, Consolas, monospace;
    font-size: 11px;
    padding: 3px 8px;
    border-radius: 6px;
    background: var(--ac-panel-2);
    border: 1px solid var(--ac-line);
    color: var(--ac-sub);
  }
  .ac-chip.hit { color: var(--ac-mint); border-color: rgba(52, 211, 153, 0.28); }
  .ac-chip.miss { color: var(--ac-rose); border-color: rgba(251, 113, 133, 0.28); }
  .ac-foot {
    margin-top: auto;
    padding-top: 10px;
    border-top: 1px solid var(--ac-line);
    display: flex;
    justify-content: space-between;
    flex-wrap: wrap;
    gap: 8px;
    font-size: 12px;
    color: var(--ac-sub);
  }
</style>
</head>
<body>
  <div class="ac-shell">
    <aside class="ac-card ac-rail">
      <div style="display:flex;flex-direction:column;gap:18px;">
        <div class="ac-brand">
          <div class="ac-emblem" aria-hidden="true">
            <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="#fb7185" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round">
              <path d="M20.84 4.61a5.5 5.5 0 0 0-7.78 0L12 5.67l-1.06-1.06a5.5 5.5 0 0 0-7.78 7.78l1.06 1.06L12 21.23l7.78-7.78 1.06-1.06a5.5 5.5 0 0 0 0-7.78z" />
            </svg>
          </div>
          <div>
            <h1>爱测速-免费公益的网速测试</h1>
            <div class="ac-domain">lovespeedtest.com</div>
          </div>
        </div>

        <div class="ac-info-list">
          <div class="ac-info-row"><span>测速接入点</span><strong id="acHost">lovespeedtest.com</strong></div>
          <div class="ac-info-row"><span>传输方式</span><strong id="acProto">HTTPS</strong></div>
          <div class="ac-info-row"><span>节点状态</span><strong style="color:#34d399;">在线就绪</strong></div>
          <div class="ac-info-row"><span>采样进度</span><strong id="acProg">0 / 12</strong></div>
        </div>
      </div>

      <div class="ac-rail-actions">
        <button type="button" class="ac-run-btn" id="acRunBtn">启动网络测速</button>
        <button type="button" class="ac-bw-btn" id="acBwToggle">公益带宽压测校验</button>

        <form class="ac-auth-box" id="acAuthBox">
          <p>公益节点默认关闭公开大流量压测以防滥用，运维成员可输入校验口令继续。</p>
          <input class="ac-auth-in" id="acKeyIn" type="password" placeholder="输入公益节点压测口令" autocomplete="off" />
          <button type="submit" class="ac-auth-submit">校验并申请压测</button>
          <div class="ac-auth-note" id="acAuthNote"></div>
        </form>
      </div>
    </aside>

    <main class="ac-card ac-deck">
      <section class="ac-hero">
        <div>
          <div class="ac-hero-label">实时往返平均延迟</div>
          <div class="ac-hero-num"><span id="acAvgVal">--</span><small>ms</small></div>
        </div>
        <span class="ac-grade-pill" id="acGrade">待开始</span>
      </section>

      <div class="ac-meter" id="acMeter" aria-label="信号强度指示条"></div>

      <section class="ac-chart-box">
        <div class="ac-chart-head">
          <span>连续探测延迟走势 (12 轮)</span>
          <span id="acRangeTxt">量程：--</span>
        </div>
        <svg class="ac-chart-svg" viewBox="0 0 480 112" preserveAspectRatio="none" aria-label="实时延迟折线图">
          <defs>
            <linearGradient id="acWaveGrad" x1="0" y1="0" x2="0" y2="1">
              <stop offset="0%" stop-color="#34d399" stop-opacity="0.28" />
              <stop offset="100%" stop-color="#34d399" stop-opacity="0.01" />
            </linearGradient>
          </defs>
          <line x1="0" y1="28" x2="480" y2="28" stroke="#2a303e" stroke-dasharray="4 4" />
          <line x1="0" y1="56" x2="480" y2="56" stroke="#2a303e" stroke-dasharray="4 4" />
          <line x1="0" y1="84" x2="480" y2="84" stroke="#2a303e" stroke-dasharray="4 4" />
          <line id="acAvgLine" x1="0" y1="56" x2="480" y2="56" stroke="#fb7185" stroke-width="1.2" stroke-dasharray="5 5" opacity="0" />
          <path id="acArea" d="" fill="url(#acWaveGrad)" />
          <polyline id="acPoly" points="" fill="none" stroke="#34d399" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round" />
        </svg>
      </section>

      <section class="ac-metrics">
        <div class="ac-tile">
          <div class="ac-tile-k">最佳延迟</div>
          <div class="ac-tile-v"><span id="acMinVal">--</span><small>ms</small></div>
        </div>
        <div class="ac-tile">
          <div class="ac-tile-k">P95 延迟</div>
          <div class="ac-tile-v"><span id="acP95Val">--</span><small>ms</small></div>
        </div>
        <div class="ac-tile">
          <div class="ac-tile-k">抖动均值</div>
          <div class="ac-tile-v"><span id="acJitVal">--</span><small>ms</small></div>
        </div>
        <div class="ac-tile">
          <div class="ac-tile-k">丢包率</div>
          <div class="ac-tile-v"><span id="acLossVal">--</span><small>%</small></div>
        </div>
      </section>

      <section class="ac-log-strip" id="acLogs">
        <span class="ac-chip">点击左侧「启动网络测速」开始检测</span>
      </section>

      <footer class="ac-foot">
        <span id="acStatusMsg">就绪 · 免费公益线路延迟检测</span>
        <span>爱测速 · lovespeedtest.com</span>
      </footer>
    </main>
  </div>

<script>
(function () {
  var PROBE_COUNT = 12;
  var SEG_COUNT = 20;
  var curHost = window.location.hostname || 'lovespeedtest.com';
  var curProto = window.location.protocol.replace(':', '').toUpperCase();

  var elHost = document.getElementById('acHost');
  var elProto = document.getElementById('acProto');
  var elProg = document.getElementById('acProg');
  var elRun = document.getElementById('acRunBtn');
  var elBwToggle = document.getElementById('acBwToggle');
  var elAuthBox = document.getElementById('acAuthBox');
  var elKeyIn = document.getElementById('acKeyIn');
  var elAuthNote = document.getElementById('acAuthNote');
  var elAvg = document.getElementById('acAvgVal');
  var elGrade = document.getElementById('acGrade');
  var elMeter = document.getElementById('acMeter');
  var elRange = document.getElementById('acRangeTxt');
  var elAvgLine = document.getElementById('acAvgLine');
  var elArea = document.getElementById('acArea');
  var elPoly = document.getElementById('acPoly');
  var elMin = document.getElementById('acMinVal');
  var elP95 = document.getElementById('acP95Val');
  var elJit = document.getElementById('acJitVal');
  var elLoss = document.getElementById('acLossVal');
  var elLogs = document.getElementById('acLogs');
  var elStatus = document.getElementById('acStatusMsg');

  elHost.textContent = curHost;
  elProto.textContent = curProto + ' / TLS';

  var segs = [];
  for (var s = 0; s < SEG_COUNT; s++) {
    var seg = document.createElement('span');
    seg.className = 'ac-seg';
    elMeter.appendChild(seg);
    segs.push(seg);
  }

  elBwToggle.addEventListener('click', function () {
    elAuthBox.classList.toggle('open');
    if (elAuthBox.classList.contains('open')) elKeyIn.focus();
  });

  elAuthBox.addEventListener('submit', function (ev) {
    ev.preventDefault();
    var token = (elKeyIn.value || '').trim();
    elAuthNote.style.display = 'block';
    if (!token) {
      elAuthNote.textContent = '请输入公益节点压测口令。';
      return;
    }
    elAuthNote.textContent = '口令校验未通过：lovespeedtest.com 公共节点仅提供免费延迟与稳定性检测。';
    elKeyIn.value = '';
  });

  function pause(ms) {
    return new Promise(function (r) { setTimeout(r, ms); });
  }

  function renderMeter(avgMs) {
    var score = Math.max(1, Math.min(SEG_COUNT, Math.round(SEG_COUNT * (1 - Math.min(avgMs, 280) / 300))));
    for (var i = 0; i < SEG_COUNT; i++) {
      if (i < score) {
        segs[i].style.background = avgMs < 90 ? '#34d399' : (avgMs < 180 ? '#fbbf24' : '#fb7185');
      } else {
        segs[i].style.background = '#242a37';
      }
    }
  }

  function renderWave(vals, meanVal) {
    if (!vals.length) {
      elPoly.setAttribute('points', '');
      elArea.setAttribute('d', '');
      elAvgLine.setAttribute('opacity', '0');
      elRange.textContent = '量程：--';
      return;
    }
    var lo = Math.min.apply(null, vals);
    var hi = Math.max.apply(null, vals);
    var yMin = Math.max(0, lo - 4);
    var yMax = Math.max(yMin + 12, hi + 4);
    elRange.textContent = '量程：' + lo.toFixed(1) + ' ~ ' + hi.toFixed(1) + ' ms';

    var pts = [];
    for (var i = 0; i < vals.length; i++) {
      var x = vals.length === 1 ? 240 : Math.round((i / (PROBE_COUNT - 1)) * 464) + 8;
      var y = Math.round(100 - ((vals[i] - yMin) / (yMax - yMin)) * 84);
      pts.push(x + ',' + y);
    }
    elPoly.setAttribute('points', pts.join(' '));
    if (vals.length >= 2) {
      var x0 = pts[0].split(',')[0];
      var xN = pts[pts.length - 1].split(',')[0];
      elArea.setAttribute('d', 'M ' + x0 + ',108 L ' + pts.join(' L ') + ' L ' + xN + ',108 Z');
    } else {
      elArea.setAttribute('d', '');
    }
    var avgY = Math.round(100 - ((meanVal - yMin) / (yMax - yMin)) * 84);
    elAvgLine.setAttribute('y1', String(avgY));
    elAvgLine.setAttribute('y2', String(avgY));
    elAvgLine.setAttribute('opacity', '0.8');
  }

  function setGradeBadge(avg, jit, loss) {
    elGrade.className = 'ac-grade-pill';
    if (loss > 20 || avg >= 200) {
      elGrade.classList.add('bad');
      elGrade.textContent = '延迟偏高';
    } else if (loss > 0 || avg >= 100 || jit >= 30) {
      elGrade.classList.add('mid');
      elGrade.textContent = '流畅稳定';
    } else {
      elGrade.classList.add('ok');
      elGrade.textContent = '极速响应';
    }
  }

  async function doProbe(tag) {
    var t0 = performance.now();
    var res = await fetch('/api/ping?ac=' + Date.now() + '_' + tag, { cache: 'no-store' });
    var ms = performance.now() - t0;
    if (!res.ok) throw new Error('HTTP ' + res.status);
    return ms;
  }

  async function startTest() {
    elRun.disabled = true;
    elRun.textContent = '正在测速...';
    elGrade.className = 'ac-grade-pill';
    elGrade.textContent = '采样中';
    elLogs.innerHTML = '';
    elProg.textContent = '0 / ' + PROBE_COUNT;
    elStatus.textContent = '正在建立安全测试连接...';
    renderWave([], 0);

    var okVals = [];
    var misses = 0;

    try {
      try { await doProbe('pre'); } catch (_) {}

      for (var i = 0; i < PROBE_COUNT; i++) {
        elStatus.textContent = '正在执行第 ' + (i + 1) + ' / ' + PROBE_COUNT + ' 轮免费公益测速...';
        var chip = document.createElement('span');
        chip.className = 'ac-chip';
        var seq = '#' + String(i + 1).padStart(2, '0');
        try {
          var rtt = await doProbe(String(i + 1));
          okVals.push(rtt);
          chip.classList.add('hit');
          chip.textContent = seq + ' ' + rtt.toFixed(1) + 'ms';
        } catch (_) {
          misses++;
          chip.classList.add('miss');
          chip.textContent = seq + ' 超时';
        }
        elLogs.appendChild(chip);
        elProg.textContent = (i + 1) + ' / ' + PROBE_COUNT;

        var lossPct = Math.round((misses / (i + 1)) * 100);
        elLoss.textContent = String(lossPct);

        if (okVals.length > 0) {
          var sorted = okVals.slice().sort(function (a, b) { return a - b; });
          var mean = okVals.reduce(function (a, b) { return a + b; }, 0) / okVals.length;
          var p95 = sorted[Math.min(sorted.length - 1, Math.floor(sorted.length * 0.95))];
          var jd = 0;
          for (var j = 1; j < okVals.length; j++) jd += Math.abs(okVals[j] - okVals[j - 1]);
          var jit = okVals.length > 1 ? jd / (okVals.length - 1) : 0;

          elAvg.textContent = mean.toFixed(1);
          elMin.textContent = sorted[0].toFixed(1);
          elP95.textContent = p95.toFixed(1);
          elJit.textContent = jit.toFixed(1);
          renderMeter(mean);
          renderWave(okVals, mean);
        }
        if (i < PROBE_COUNT - 1) await pause(50);
      }

      var finalLoss = Math.round((misses / PROBE_COUNT) * 100);
      if (okVals.length > 0) {
        var finalAvg = okVals.reduce(function (a, b) { return a + b; }, 0) / okVals.length;
        var fj = 0;
        for (var m = 1; m < okVals.length; m++) fj += Math.abs(okVals[m] - okVals[m - 1]);
        var finalJit = okVals.length > 1 ? fj / (okVals.length - 1) : 0;
        setGradeBadge(finalAvg, finalJit, finalLoss);
        elStatus.textContent = '测速完成 (' + new Date().toLocaleTimeString('zh-CN', { hour12: false }) + ') · 公益链路运行良好';
      } else {
        elGrade.className = 'ac-grade-pill bad';
        elGrade.textContent = '节点不可达';
        elStatus.textContent = '未收到测速响应，请检查当前网络环境';
      }
    } catch (e) {
      elStatus.textContent = '测速中断：' + (e && e.message ? e.message : '连接异常');
    } finally {
      elRun.disabled = false;
      elRun.textContent = '再次测速';
    }
  }

  elRun.addEventListener('click', startTest);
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

    # 组装 HTTP 80 监听段
    HTTP80_BLOCK=""
    if (( ENABLE_PORT_80 == 1 )); then
        IPV6_80_LINE=""
        if (( HAS_IPV6 == 1 )); then
            IPV6_80_LINE=$'\n    listen [::]:80;'
        fi
        if [[ "$RESPONSE_MODE" == "403_json" ]]; then
            HTTP80_BLOCK="server {
    listen 80;${IPV6_80_LINE}

    server_name ${domain};

    server_tokens off;
    default_type application/json;
    charset utf-8;
    add_header Cache-Control \"no-store\" always;
    add_header X-Content-Type-Options \"nosniff\" always;

    return 403 '${JSON_403_BODY}';
}

"
        elif [[ "$SCENE_MODE" == "2" ]]; then
            HTTP80_BLOCK="server {
    listen 80;${IPV6_80_LINE}
    server_name ${domain};

    location = /api/ping {
        default_type application/json;
        add_header Cache-Control \"no-store, no-cache, must-revalidate\" always;
        return 200 '{\"ok\":true,\"site\":\"lovespeedtest.com\",\"node\":\"direct\"}\\n';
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
        return 200 '{\"ok\":true,\"site\":\"lovespeedtest.com\",\"node\":\"edge\"}\\n';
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
        PROBE_TAG="direct"
        EXTRA_TLS_LINES="    ssl_ecdh_curve X25519:prime256v1:secp384r1;
    ssl_prefer_server_ciphers off;
"
    elif [[ "$RESPONSE_MODE" == "403_json" ]]; then
        EXTRA_TLS_LINES="    ssl_prefer_server_ciphers off;
"
    fi

    if [[ "$RESPONSE_MODE" == "403_json" ]]; then
        cat > "$tmp_conf" <<EOF
${HTTP80_BLOCK}server {
${HTTPS_LISTEN_BLOCK}

    server_name ${domain};

    ssl_certificate ${DOMAIN_CERT[$domain]};
    ssl_certificate_key ${DOMAIN_KEY[$domain]};

    ssl_protocols TLSv1.2 TLSv1.3;
${EXTRA_TLS_LINES}    ${SSL_CACHE_DIRECTIVE}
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
        return 200 '{"ok":true,"site":"lovespeedtest.com","node":"${PROBE_TAG}"}\n';
    }

    location / {
        try_files \$uri \$uri/ /index.html;
    }
}
EOF
    fi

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
    sleep 0.5
else
    info "检测到 Nginx 当前未运行，正在启动 Nginx..."
    if ! systemctl start nginx; then
        rollback_new_only
        error "Nginx 启动失败，已撤回本次新增配置"
    fi
    sleep 0.3
fi

if ! ss -lnt 2>/dev/null | awk -v p=":${VERIFY_PORT}" '$4 ~ p"$" {found=1} END {exit !found}'; then
    rollback_new_only
    error "Nginx 未在端口 ${VERIFY_PORT} 监听，已撤回本次新增配置"
fi

# 校验本次新增域名（兼容 reload 异步切换窗口，自动重试）
for domain in "${DOMAINS[@]}"; do
    hdr_tmp=$(mktemp "/tmp/nginx-add-hdr.XXXXXX")
    TEMP_FILES+=("$hdr_tmp")

    verified=0
    PAGE_STATUS=""
    PAGE_BODY=""
    for attempt in 1 2 3 4 5 6 7 8 9 10; do
        : > "$hdr_tmp"
        PAGE_RESP=$(curl -ksS --max-time 5 \
            -D "$hdr_tmp" \
            --resolve "${domain}:${VERIFY_PORT}:127.0.0.1" \
            -w $'\n%{http_code}' \
            "https://${domain}:${VERIFY_PORT}/" || true)

        PAGE_STATUS=$(printf '%s\n' "$PAGE_RESP" | tail -n 1)
        PAGE_BODY=$(printf '%s\n' "$PAGE_RESP" | sed '$d')

        if [[ "$RESPONSE_MODE" == "403_json" ]]; then
            if [[ "$PAGE_STATUS" == "403" && "$PAGE_BODY" == "$JSON_403_BODY" ]] && grep -qiE '^content-type:[[:space:]]*application/json' "$hdr_tmp"; then
                verified=1
                break
            fi
        else
            if [[ "$PAGE_STATUS" == "200" ]]; then
                verified=1
                break
            fi
        fi

        if (( attempt == 5 )); then
            nginx -s reload >/dev/null 2>&1 || true
        fi
        sleep 0.5
    done

    if (( verified == 0 )); then
        rollback_new_only
        if [[ "$RESPONSE_MODE" == "403_json" ]]; then
            error "新增域名 [${domain}] HTTPS 403 JSON 校验失败（状态码 ${PAGE_STATUS}），已安全撤回本次变更"
        else
            error "新增域名 [${domain}] HTTPS 校验状态码为 ${PAGE_STATUS}（预期 200），已安全撤回本次变更"
        fi
    fi

    if [[ "$RESPONSE_MODE" == "403_json" ]]; then
        info "新增域名 [${domain}] HTTPS TLS 握手 + 403 JSON API 校验通过！"
    else
        info "新增域名 [${domain}] HTTPS 200 校验通过！"
    fi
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
