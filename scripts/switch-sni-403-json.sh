#!/usr/bin/env bash

set -Eeuo pipefail

# ==============================================================================
# 场景 A 已部署节点一键切换脚本：改为「正常 SNI 有效证书 + 外部直访一律 JSON API 403」
#
# 适用范围：
#   - 已通过 setup-sni-sites.sh / add-sni-domains.sh / bind_403_site.sh 部署的机器
#   - 自动兼容 127.0.0.1:10443（relay-node 多 SNI 回源模式）与公网 443 直连模式
#   - 自动兼容 Debian/Ubuntu (sites-enabled) 与 RHEL/Rocky/CentOS (conf.d)
#
# 安全保障（免交互、不断连、零影响）：
#   1. 不改 Cloudflare DNS、不重签证书，100% 沿用现有 Let's Encrypt ECC 证书与自动续期
#   2. 自动跳过含 proxy_pass / fastcgi_pass / grpc_pass 等反代或面板应用站点，绝不误伤
#   3. 保留原有监听端口（127.0.0.1:10443 或公网 443）与 80 端口配置，物理清理残留 chunk.bin
#   4. 全部修改前自动备份，nginx -t 校验 + 平滑 reload（不断开任何现有转发连接），失败原子回滚
#   5. 逐域名实测 HTTPS TLS 握手与 HTTP 403 JSON 响应正文
# ==============================================================================

# 可选环境变量自定义 403 JSON 响应正文（默认标准 JSON API 风格，不能包含单引号）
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

if [[ "$JSON_403_BODY" == *"'"* ]]; then
    error "JSON_403_BODY 不能包含单引号 (')"
fi

for cmd in nginx systemctl ss curl awk grep sed readlink mktemp chmod cp mv rm; do
    if ! command -v "$cmd" >/dev/null 2>&1; then
        error "缺少必要命令：${cmd}"
    fi
done

NGINX_MAIN_CONF="/etc/nginx/nginx.conf"
if [[ ! -f "$NGINX_MAIN_CONF" ]]; then
    error "未找到 ${NGINX_MAIN_CONF}，请确认本机已部署 Nginx"
fi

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

echo
echo -e "${CYAN}======================================================================${NC}"
echo -e "${CYAN}  场景 A 伪装站一键切换工具 -> 正常 SNI + 外部直访一律 403 (JSON API)  ${NC}"
echo -e "${CYAN}  零停机热重载 · 保留全部现有证书与端口 · 失败自动原子回滚            ${NC}"
echo -e "${CYAN}======================================================================${NC}"
echo

# ==============================================================================
# 1. 扫描本机已启用的 Nginx 站点配置
# ==============================================================================
ENABLED_DIR="/etc/nginx/sites-enabled"
CONFD_DIR="/etc/nginx/conf.d"

USE_SITES_ENABLED=0
if grep -Eq 'sites-enabled' "$NGINX_MAIN_CONF"; then
    USE_SITES_ENABLED=1
fi

USE_CONFD=0
if grep -Eq 'conf\.d' "$NGINX_MAIN_CONF"; then
    USE_CONFD=1
fi

declare -a RAW_CONF_FILES=()
shopt -s nullglob
if (( USE_SITES_ENABLED == 1 )) && [[ -d "$ENABLED_DIR" ]]; then
    for f in "${ENABLED_DIR}"/*; do
        base=$(basename "$f")
        [[ "$base" == "default" || "$base" == *.backup-* || "$base" == *.disabled-* ]] && continue
        [[ -f "$f" ]] && RAW_CONF_FILES+=("$f")
    done
fi
if (( USE_CONFD == 1 || USE_SITES_ENABLED == 0 )) && [[ -d "$CONFD_DIR" ]]; then
    for f in "${CONFD_DIR}"/*.conf; do
        base=$(basename "$f")
        [[ "$base" == "default.conf" || "$base" == *.backup-* || "$base" == *.disabled-* ]] && continue
        [[ -f "$f" ]] && RAW_CONF_FILES+=("$f")
    done
fi
shopt -u nullglob

if (( ${#RAW_CONF_FILES[@]} == 0 )); then
    error "未检测到任何已启用的 Nginx 站点配置，请先运行 setup-sni-sites.sh 完成初始化部署"
fi

# 去重解析符号链接后的真实配置文件路径
declare -a TARGET_CONFS=()
declare -A SEEN_REAL_CONF=()
for f in "${RAW_CONF_FILES[@]}"; do
    real_f="$f"
    if [[ -L "$f" ]]; then
        real_f=$(readlink -f "$f" || true)
    fi
    if [[ -z "$real_f" || ! -f "$real_f" ]]; then
        warn "跳过无效符号链接：${f}"
        continue
    fi
    if [[ -z "${SEEN_REAL_CONF[$real_f]:-}" ]]; then
        SEEN_REAL_CONF[$real_f]=1
        TARGET_CONFS+=("$real_f")
    fi
done

if (( ${#TARGET_CONFS[@]} == 0 )); then
    error "未找到有效的 Nginx 站点配置文件"
fi

# ==============================================================================
# 2. 环境特性检测（HTTP/2 语法、IPv6、80 端口占用）
# ==============================================================================
USE_MODERN_HTTP2=0
if nginx_supports_http2_directive; then
    USE_MODERN_HTTP2=1
fi

HAS_IPV6=0
if [[ -s /proc/net/if_inet6 ]] && [[ "$(cat /proc/sys/net/ipv6/conf/all/disable_ipv6 2>/dev/null || echo 0)" != "1" ]]; then
    HAS_IPV6=1
fi

PORT80_OTHER=$(ss -lntp 2>/dev/null | awk '$4 ~ /:80$/ && $0 !~ /"nginx"/ {print $0}' || true)

# 清理旧版可能残留的大体积测速载荷文件
if [[ -f /var/www/edge-speedtest/chunk.bin ]]; then
    rm -f /var/www/edge-speedtest/chunk.bin
    info "已清理旧版残留测速载荷文件：/var/www/edge-speedtest/chunk.bin"
fi

# ==============================================================================
# 3. 逐站点解析现有证书/端口/域名并生成 JSON API 403 配置（支持原子回滚）
# ==============================================================================
TIMESTAMP=$(date '+%Y%m%d-%H%M%S')
BACKUP_DIR="/var/backups/nginx-sni-403-${TIMESTAMP}"
mkdir -p "$BACKUP_DIR"
declare -A BACKUP_MAP=()
declare -a TEMP_FILES=()
declare -a CONVERTED_DOMAINS=()
declare -A DOMAIN_VERIFY_PORT=()
declare -A DOMAIN_LISTEN_DESC=()
declare -A DOMAIN_CERT_MAP=()
CONVERTED_FILES=0
SKIPPED_FILES=0
BACKUP_SEQ=0

cleanup_temps() {
    local f
    for f in "${TEMP_FILES[@]:-}"; do
        [[ -n "$f" ]] && rm -f "$f"
    done
}
trap cleanup_temps EXIT

rollback_all() {
    warn "检测到异常，正在原子回滚所有已修改的 Nginx 站点配置..."
    local path bak
    if (( ${#BACKUP_MAP[@]} > 0 )); then
        for path in "${!BACKUP_MAP[@]}"; do
            bak="${BACKUP_MAP[$path]}"
            [[ -f "$bak" ]] && cp -a "$bak" "$path"
        done
    fi
    nginx -t >/dev/null 2>&1 || true
    if systemctl is-active --quiet nginx 2>/dev/null; then
        systemctl reload nginx >/dev/null 2>&1 || systemctl restart nginx >/dev/null 2>&1 || true
    fi
}

for conf in "${TARGET_CONFS[@]}"; do
    base_name=$(basename "$conf")

    # 安全防护：跳过反代 / PHP / gRPC 等业务应用站点（如同机部署的面板反代）
    if awk '{sub(/#.*/, "")} /(^|[[:space:]])(proxy_pass|fastcgi_pass|uwsgi_pass|grpc_pass|scgi_pass)[[:space:]]/ {found=1} END {exit !found}' "$conf"; then
        warn "跳过反代/业务应用站点（含后端转发指令，保持原样）：${conf}"
        SKIPPED_FILES=$((SKIPPED_FILES + 1))
        continue
    fi

    # 提取 SSL 证书与私钥路径
    cert_path=$(awk '{sub(/#.*/, "")} $1 == "ssl_certificate" {v=$2; sub(/;$/, "", v); print v; exit}' "$conf" || true)
    key_path=$(awk '{sub(/#.*/, "")} $1 == "ssl_certificate_key" {v=$2; sub(/;$/, "", v); print v; exit}' "$conf" || true)

    if [[ -z "$cert_path" || -z "$key_path" ]]; then
        warn "跳过非 HTTPS 站点配置（未找到 ssl_certificate）：${conf}"
        SKIPPED_FILES=$((SKIPPED_FILES + 1))
        continue
    fi
    if [[ "$cert_path" == *'$'* || "$key_path" == *'$'* ]]; then
        warn "跳过使用动态变量证书路径的站点配置：${conf}"
        SKIPPED_FILES=$((SKIPPED_FILES + 1))
        continue
    fi
    if [[ ! -f "$cert_path" || ! -f "$key_path" ]]; then
        warn "跳过证书文件不存在的站点配置（${cert_path}）：${conf}"
        SKIPPED_FILES=$((SKIPPED_FILES + 1))
        continue
    fi

    # 提取所有去重后的 server_name 域名
    declare -a site_domains=()
    declare -A site_dom_seen=()
    while IFS= read -r sname; do
        [[ -z "$sname" || "$sname" == "_" || "$sname" == "localhost" ]] && continue
        if [[ -z "${site_dom_seen[$sname]:-}" ]]; then
            site_dom_seen[$sname]=1
            site_domains+=("$sname")
        fi
    done < <(awk '{sub(/#.*/, "")} $1 == "server_name" {for (i=2; i<=NF; i++) {gsub(/;/, "", $i); print tolower($i)}}' "$conf" || true)

    if (( ${#site_domains[@]} == 0 )); then
        warn "跳过未定义有效域名的站点配置：${conf}"
        SKIPPED_FILES=$((SKIPPED_FILES + 1))
        continue
    fi

    # 提取原有 HTTPS 监听地址与端口（100% 沿用现有架构，绝不改动监听模式）
    local_https_port=$(awk '
        {sub(/#.*/, "")}
        /listen[[:space:]]+127\.0\.0\.1:[0-9]+/ && /ssl/ {
            if (match($0, /127\.0\.0\.1:[0-9]+/)) {
                s = substr($0, RSTART, RLENGTH)
                sub(/127\.0\.0\.1:/, "", s)
                print s
                exit
            }
        }
    ' "$conf" || true)

    is_public_443=0
    custom_https_listen=""
    verify_port=""
    listen_desc=""

    if [[ -n "$local_https_port" ]]; then
        verify_port="$local_https_port"
        listen_desc="127.0.0.1:${local_https_port}"
        if (( USE_MODERN_HTTP2 == 1 )); then
            HTTPS_LISTEN_BLOCK="    listen 127.0.0.1:${local_https_port} ssl;
    http2 on;"
        else
            HTTPS_LISTEN_BLOCK="    listen 127.0.0.1:${local_https_port} ssl http2;"
        fi
    elif awk '{sub(/#.*/, "")} /listen[[:space:]]+(\[::\]:|0\.0\.0\.0:)?443([[:space:];]|$)/ && /ssl/ {found=1} END {exit !found}' "$conf"; then
        is_public_443=1
        verify_port="443"
        if (( HAS_IPV6 == 1 )); then
            listen_desc="0.0.0.0:443, [::]:443"
            if (( USE_MODERN_HTTP2 == 1 )); then
                HTTPS_LISTEN_BLOCK="    listen 443 ssl;
    listen [::]:443 ssl;
    http2 on;"
            else
                HTTPS_LISTEN_BLOCK="    listen 443 ssl http2;
    listen [::]:443 ssl http2;"
            fi
        else
            listen_desc="0.0.0.0:443"
            if (( USE_MODERN_HTTP2 == 1 )); then
                HTTPS_LISTEN_BLOCK="    listen 443 ssl;
    http2 on;"
            else
                HTTPS_LISTEN_BLOCK="    listen 443 ssl http2;"
            fi
        fi
    else
        # 兼容自定义监听地址:端口（例如内网 IP 或非 10443 端口）
        custom_https_listen=$(awk '
            {sub(/#.*/, "")}
            $1 == "listen" && /ssl/ {
                print $2
                exit
            }
        ' "$conf" || true)
        custom_https_listen="${custom_https_listen%;}"
        if [[ -z "$custom_https_listen" ]]; then
            warn "跳过无法识别 HTTPS 监听端口的站点配置：${conf}"
            SKIPPED_FILES=$((SKIPPED_FILES + 1))
            continue
        fi
        verify_port="${custom_https_listen##*:}"
        if ! [[ "$verify_port" =~ ^[1-9][0-9]*$ ]]; then
            warn "跳过无法解析监听端口 (${custom_https_listen}) 的站点配置：${conf}"
            SKIPPED_FILES=$((SKIPPED_FILES + 1))
            continue
        fi
        listen_desc="$custom_https_listen"
        if (( USE_MODERN_HTTP2 == 1 )); then
            HTTPS_LISTEN_BLOCK="    listen ${custom_https_listen} ssl;
    http2 on;"
        else
            HTTPS_LISTEN_BLOCK="    listen ${custom_https_listen} ssl http2;"
        fi
    fi

    # 检查原配置是否包含 80 端口监听以及 HTTP-01 acme-challenge 目录
    has_port_80=0
    if [[ -z "$PORT80_OTHER" ]] && awk '{sub(/#.*/, "")} /listen[[:space:]]+(\[::\]:|0\.0\.0\.0:)?80([[:space:];]|$)/ {found=1} END {exit !found}' "$conf"; then
        has_port_80=1
    fi

    acme_webroot=""
    if (( has_port_80 == 1 )) && grep -Fq '.well-known/acme-challenge' "$conf"; then
        acme_webroot=$(awk '
            /\.well-known\/acme-challenge/ { in_blk=1; next }
            in_blk && /root[[:space:]]+/ { v=$2; sub(/;$/, "", v); print v; exit }
            in_blk && /\}/ { in_blk=0 }
        ' "$conf" || true)
        acme_webroot="${acme_webroot:-/var/www/html}"
    fi

    # 沿用原配置中的 ssl_session_cache，防止多站点共享缓存大小不一致报错
    ssl_cache_line=$(awk '{sub(/#.*/, "")} $1 == "ssl_session_cache" { sub(/^[[:space:]]+/, ""); print; exit }' "$conf" || true)
    ssl_cache_line="${ssl_cache_line:-ssl_session_cache shared:SSL:10m;}"

    server_name_line="${site_domains[*]}"

    HTTP80_BLOCK=""
    if (( has_port_80 == 1 )); then
        IPV6_80_LINE=""
        if (( HAS_IPV6 == 1 )); then
            IPV6_80_LINE=$'\n    listen [::]:80;'
        fi
        if [[ -n "$acme_webroot" ]]; then
            HTTP80_BLOCK="server {
    listen 80;${IPV6_80_LINE}

    server_name ${server_name_line};

    server_tokens off;
    default_type application/json;
    charset utf-8;
    add_header Cache-Control \"no-store\" always;
    add_header X-Content-Type-Options \"nosniff\" always;

    location ^~ /.well-known/acme-challenge/ {
        root ${acme_webroot};
        allow all;
    }

    location / {
        return 403 '${JSON_403_BODY}';
    }
}

"
        else
            HTTP80_BLOCK="server {
    listen 80;${IPV6_80_LINE}

    server_name ${server_name_line};

    server_tokens off;
    default_type application/json;
    charset utf-8;
    add_header Cache-Control \"no-store\" always;
    add_header X-Content-Type-Options \"nosniff\" always;

    return 403 '${JSON_403_BODY}';
}

"
        fi
    fi

    # 备份原配置到独立备份目录（避免备份文件落入 sites-enabled 被 Nginx 误加载）并原子写入新配置
    BACKUP_SEQ=$((BACKUP_SEQ + 1))
    bak_path="${BACKUP_DIR}/${BACKUP_SEQ}_${base_name}.bak"
    cp -a "$conf" "$bak_path"
    BACKUP_MAP["$conf"]="$bak_path"

    tmp_conf=$(mktemp "/tmp/nginx-403json-${base_name}.XXXXXX")
    TEMP_FILES+=("$tmp_conf")

    cat > "$tmp_conf" <<EOF
${HTTP80_BLOCK}server {
${HTTPS_LISTEN_BLOCK}

    server_name ${server_name_line};

    ssl_certificate ${cert_path};
    ssl_certificate_key ${key_path};

    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_prefer_server_ciphers off;
    ${ssl_cache_line}
    ssl_session_timeout 1d;

    server_tokens off;
    default_type application/json;
    charset utf-8;
    add_header Cache-Control "no-store" always;
    add_header X-Content-Type-Options "nosniff" always;

    return 403 '${JSON_403_BODY}';
}
EOF

    chmod --reference="$conf" "$tmp_conf" 2>/dev/null || chmod 644 "$tmp_conf"
    chown --reference="$conf" "$tmp_conf" 2>/dev/null || true
    mv -f "$tmp_conf" "$conf"

    CONVERTED_FILES=$((CONVERTED_FILES + 1))
    for d in "${site_domains[@]}"; do
        CONVERTED_DOMAINS+=("$d")
        DOMAIN_VERIFY_PORT[$d]="$verify_port"
        DOMAIN_LISTEN_DESC[$d]="$listen_desc"
        DOMAIN_CERT_MAP[$d]="$cert_path"
    done
    info "已切换为 403 JSON API：${server_name_line}  (监听: ${listen_desc}，原配置备份: ${bak_path})"
done

if (( CONVERTED_FILES == 0 )); then
    error "未找到可切换的场景 A HTTPS SNI 伪装站点（跳过 ${SKIPPED_FILES} 个非目标配置）"
fi

# ==============================================================================
# 4. 校验 Nginx 配置、平滑热重载并逐域名实测 403 JSON 响应
# ==============================================================================
info "检测 Nginx 配置语法..."
if ! nginx -t; then
    rollback_all
    error "Nginx 配置检测失败，已原子回滚所有站点配置"
fi

if systemctl is-active --quiet nginx 2>/dev/null; then
    info "平滑热加载 Nginx (systemctl reload nginx，不断开任何现有连接)..."
    if ! systemctl reload nginx; then
        rollback_all
        error "Nginx 平滑重载失败，已原子回滚所有站点配置"
    fi
    # systemctl reload nginx 通过异步 SIGHUP 通知 master，短暂等待新 worker 完成切换
    sleep 0.5
else
    info "启动 Nginx 服务..."
    if ! systemctl start nginx; then
        rollback_all
        error "Nginx 启动失败，已原子回滚所有站点配置"
    fi
    sleep 0.3
fi

# 逐个域名验证 TLS 握手 + HTTP 403 + JSON 正文 + Content-Type（兼容 reload 异步切换窗口，自动重试）
for domain in "${CONVERTED_DOMAINS[@]}"; do
    vport="${DOMAIN_VERIFY_PORT[$domain]}"
    if ! ss -lnt 2>/dev/null | awk -v p=":${vport}" '$4 ~ p"$" {found=1} END {exit !found}'; then
        rollback_all
        error "Nginx 未在端口 ${vport} 监听，已原子回滚所有站点配置"
    fi

    hdr_tmp=$(mktemp "/tmp/nginx-403-hdr.XXXXXX")
    TEMP_FILES+=("$hdr_tmp")

    verified=0
    PAGE_STATUS=""
    PAGE_BODY=""
    for attempt in 1 2 3 4 5 6 7 8 9 10; do
        : > "$hdr_tmp"
        PAGE_RESP=$(curl -ksS --max-time 5 \
            -D "$hdr_tmp" \
            --resolve "${domain}:${vport}:127.0.0.1" \
            -w $'\n%{http_code}' \
            "https://${domain}:${vport}/" || true)

        PAGE_STATUS=$(printf '%s\n' "$PAGE_RESP" | tail -n 1)
        PAGE_BODY=$(printf '%s\n' "$PAGE_RESP" | sed '$d')

        if [[ "$PAGE_STATUS" == "403" && "$PAGE_BODY" == "$JSON_403_BODY" ]] && grep -qiE '^content-type:[[:space:]]*application/json' "$hdr_tmp"; then
            verified=1
            break
        fi

        # 若多次仍命中旧 worker，补发一次 nginx -s reload 再等待
        if (( attempt == 5 )); then
            nginx -s reload >/dev/null 2>&1 || true
        fi
        sleep 0.5
    done

    if (( verified == 0 )); then
        resp_ct=$(grep -iE '^content-type:' "$hdr_tmp" 2>/dev/null | head -n 1 | tr -d '\r' || true)
        rollback_all
        if [[ "$PAGE_STATUS" != "403" ]]; then
            error "[${domain}] HTTPS 校验状态码为 ${PAGE_STATUS}（预期 403，${resp_ct:-无 Content-Type}），已原子回滚原配置"
        elif [[ "$PAGE_BODY" != "$JSON_403_BODY" ]]; then
            error "[${domain}] HTTPS 403 响应正文与预期不符（实际: ${PAGE_BODY}），已原子回滚原配置"
        else
            error "[${domain}] HTTPS 响应头缺少 Content-Type: application/json（实际: ${resp_ct:-空}），已原子回滚原配置"
        fi
    fi

    info "[${domain}] HTTPS (:${vport}) TLS 证书握手 + HTTP 403 JSON 校验通过！"
done

echo
echo "========================================================================"
echo -e "${GREEN}场景 A 伪装站切换为 JSON API 403 完成！（现有转发零中断）${NC}"
echo
echo " 已切换域名 (${#CONVERTED_DOMAINS[@]} 个)："
for domain in "${CONVERTED_DOMAINS[@]}"; do
    echo "   - ${domain}  [监听: ${DOMAIN_LISTEN_DESC[$domain]} | 证书: ${DOMAIN_CERT_MAP[$domain]}]"
done
echo
echo " 外部直访响应：  HTTP 403 Forbidden (Content-Type: application/json)"
echo " 响应正文：      ${JSON_403_BODY}"
echo " SNI / 证书状态：100% 沿用现有 Let's Encrypt 证书与 acme.sh 自动续期"
if (( SKIPPED_FILES > 0 )); then
    echo " 已自动跳过：    ${SKIPPED_FILES} 个非伪装/反代配置（未做任何改动）"
fi
echo "========================================================================"
echo
