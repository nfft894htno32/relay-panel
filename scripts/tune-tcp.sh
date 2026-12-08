#!/usr/bin/env bash

set -Eeuo pipefail

# ==============================================================================
# 中转机 / 落地机 TCP + BBR + FQ 一键调优脚本
#
# 适用场景：
#   - relay   : 中转机（relay-node splice() 零拷贝 / 四层 & 多 SNI 转发）
#               写入 /etc/sysctl.d/99-vless-relay.conf
#   - landing : 落地机（v2node / Xray VLESS + REALITY + XHTTP / Vision）
#               写入 /etc/sysctl.d/99-vless-landing.conf
#   - status  : 查看当前 BBR / qdisc / 缓冲区 / 冲突配置状态（只读）
#   - rollback: 移除本脚本配置并恢复 /etc/sysctl.conf 中被注释的旧行
#
# 特性：
#   - 按本机内存自动适配 TCP 缓冲上限：<=1.5G -> 8 MiB | 2-3G -> 16 MiB | >=4G -> 32 MiB
#   - 自动备份并注释 /etc/sysctl.conf 中会被后加载覆盖的冲突旧行
#   - 自动清理互斥配置文件（切 relay 时移除 landing，反之亦然）
#   - 默认不关闭 ip_forward，避免误断 Docker / WireGuard / Tailscale 网络
#   - 自动预载 tcp_bbr 并立即对默认路由网卡执行 tc qdisc replace ... root fq（免重启）
#   - 应用后逐项回显并校验实际生效值，发现其他 sysctl.d 文件覆盖时给出告警
# ==============================================================================

readonly RELAY_CONF="/etc/sysctl.d/99-vless-relay.conf"
readonly LANDING_CONF="/etc/sysctl.d/99-vless-landing.conf"
readonly BBR_MOD_CONF="/etc/modules-load.d/99-vless-bbr.conf"
readonly SYSCTL_MAIN="/etc/sysctl.conf"
readonly BACKUP_DIR="/var/backups/vless-tcp-tune"

readonly COMMON_KEYS=(
    fs.file-max
    net.ipv4.tcp_rfc1337
    net.core.default_qdisc
    net.ipv4.tcp_congestion_control
    net.core.netdev_max_backlog
    net.ipv4.tcp_mtu_probing
    net.ipv4.tcp_base_mss
    net.ipv4.tcp_ecn
    net.ipv4.tcp_ecn_fallback
    net.ipv4.tcp_no_metrics_save
    net.ipv4.tcp_frto
    net.ipv4.tcp_slow_start_after_idle
    net.ipv4.tcp_notsent_lowat
    net.ipv4.tcp_sack
    net.ipv4.tcp_dsack
    net.ipv4.tcp_window_scaling
    net.ipv4.tcp_timestamps
    net.ipv4.tcp_moderate_rcvbuf
    net.core.rmem_max
    net.core.wmem_max
    net.ipv4.tcp_rmem
    net.ipv4.tcp_wmem
    net.ipv4.udp_rmem_min
    net.ipv4.udp_wmem_min
    net.core.somaxconn
    net.ipv4.tcp_max_syn_backlog
    net.ipv4.tcp_syncookies
    net.ipv4.tcp_tw_reuse
    net.ipv4.tcp_fin_timeout
    net.ipv4.tcp_max_tw_buckets
    net.ipv4.tcp_max_orphans
    net.ipv4.tcp_keepalive_time
    net.ipv4.tcp_keepalive_intvl
    net.ipv4.tcp_keepalive_probes
    net.ipv4.ip_local_port_range
)

readonly FORWARDING_KEYS=(
    net.ipv4.ip_forward
    net.ipv4.conf.all.forwarding
    net.ipv4.conf.default.forwarding
    net.ipv6.conf.all.forwarding
    net.ipv6.conf.default.forwarding
)

MODE=""
BUF_MB_OVERRIDE=""
NOTSENT_LOWAT_OVERRIDE=""
RESERVED_PORTS="10443"
DISABLE_FORWARDING=0
KEEP_SYSCTL_CONF=0
APPLY_FQ_NOW=1
DRY_RUN=0
FORCE=0

RAM_MB=0
BUF_MB=16
BUF_BYTES=16777216
BUF_SOURCE=""
NOTSENT_LOWAT=1048576
BBR_AVAILABLE=0
RUN_TS="$(date +%Y%m%d-%H%M%S)"

if [[ -t 1 ]]; then
    GREEN='\033[32m'
    YELLOW='\033[33m'
    RED='\033[31m'
    CYAN='\033[36m'
    BOLD='\033[1m'
    NC='\033[0m'
else
    GREEN=''
    YELLOW=''
    RED=''
    CYAN=''
    BOLD=''
    NC=''
fi

info()  { printf '%b[+]%b %s\n' "$GREEN" "$NC" "$*"; }
warn()  { printf '%b[!]%b %s\n' "$YELLOW" "$NC" "$*"; }
note()  { printf '%b[*]%b %s\n' "$CYAN" "$NC" "$*"; }
error() { printf '%b[x]%b %s\n' "$RED" "$NC" "$*" >&2; exit 1; }

print_help() {
    cat <<'EOF'
中转机 / 落地机 TCP + BBR + FQ 一键调优脚本

用法:
  sudo bash tune-tcp.sh [模式] [选项]

模式:
  relay                    应用中转机调优 (/etc/sysctl.d/99-vless-relay.conf)
  landing                  应用落地机调优 (/etc/sysctl.d/99-vless-landing.conf)
  status                   查看当前内核参数、网卡 qdisc 与配置冲突（只读）
  rollback                 卸载本脚本配置并恢复 /etc/sysctl.conf 被注释的旧行
  （省略模式时进入交互式菜单）

选项:
  --buf-mb <N>             手动指定 TCP 缓冲上限 MiB（4-128，常见 8/16/32/64）
                           默认按本机内存自动适配：<=1.5G=8 | 2-3G=16 | >=4G=32
  --notsent-lowat <bytes>  手动指定 net.ipv4.tcp_notsent_lowat（65536-4294967295）
                           追求极限单线程且内存充裕时可设为 4294967295（不限制）
  --reserved-ports <list>  保留端口列表，默认 10443（传空字符串 "" 可不设置）
                           示例: --reserved-ports 10443,20000-20100
  --disable-forwarding     仅 relay 模式有效：写入 ip_forward=0 等 5 项路由加固
                           （若检测到 Docker/WireGuard/Tailscale 会中止，除非加 --force）
  --keep-sysctl-conf       不自动注释 /etc/sysctl.conf 中的冲突旧行（仅告警）
  --no-fq-now              仅写入 sysctl，不立即对当前网卡执行 tc qdisc replace
  --dry-run                仅预览生成的配置与冲突项，不写入文件、不修改内核
  -f, --force              配合 --disable-forwarding 跳过容器/VPN 安全中止
  -h, --help               显示此帮助信息

示例:
  sudo bash tune-tcp.sh relay
  sudo bash tune-tcp.sh landing
  sudo bash tune-tcp.sh relay --buf-mb 32 --reserved-ports 10443,20000-20050
  sudo bash tune-tcp.sh landing --notsent-lowat 1048576
  bash tune-tcp.sh relay --dry-run
  bash tune-tcp.sh status
  sudo bash tune-tcp.sh rollback
EOF
}

parse_args() {
    while [[ $# -gt 0 ]]; do
        case "$1" in
            relay|landing|status|rollback)
                if [[ -n "$MODE" ]]; then
                    error "重复指定模式：$MODE 与 $1"
                fi
                MODE="$1"
                shift
                ;;
            --buf-mb)
                [[ $# -ge 2 ]] || error "--buf-mb 缺少参数"
                BUF_MB_OVERRIDE="$2"
                shift 2
                ;;
            --buf-mb=*)
                BUF_MB_OVERRIDE="${1#*=}"
                shift
                ;;
            --notsent-lowat)
                [[ $# -ge 2 ]] || error "--notsent-lowat 缺少参数"
                NOTSENT_LOWAT_OVERRIDE="$2"
                shift 2
                ;;
            --notsent-lowat=*)
                NOTSENT_LOWAT_OVERRIDE="${1#*=}"
                shift
                ;;
            --reserved-ports)
                [[ $# -ge 2 ]] || error "--reserved-ports 缺少参数"
                RESERVED_PORTS="$2"
                shift 2
                ;;
            --reserved-ports=*)
                RESERVED_PORTS="${1#*=}"
                shift
                ;;
            --disable-forwarding)
                DISABLE_FORWARDING=1
                shift
                ;;
            --keep-sysctl-conf)
                KEEP_SYSCTL_CONF=1
                shift
                ;;
            --no-fq-now)
                APPLY_FQ_NOW=0
                shift
                ;;
            --dry-run)
                DRY_RUN=1
                shift
                ;;
            -f|--force)
                FORCE=1
                shift
                ;;
            -h|--help)
                print_help
                exit 0
                ;;
            *)
                error "未知参数：$1（使用 --help 查看用法）"
                ;;
        esac
    done
}

validate_args() {
    if [[ -n "$BUF_MB_OVERRIDE" ]]; then
        if [[ ! "$BUF_MB_OVERRIDE" =~ ^[0-9]+$ ]] || (( BUF_MB_OVERRIDE < 4 || BUF_MB_OVERRIDE > 128 )); then
            error "--buf-mb 必须是 4 到 128 之间的整数（MiB），当前值：$BUF_MB_OVERRIDE"
        fi
    fi

    if [[ -n "$NOTSENT_LOWAT_OVERRIDE" ]]; then
        if [[ ! "$NOTSENT_LOWAT_OVERRIDE" =~ ^[0-9]+$ ]] || \
           (( NOTSENT_LOWAT_OVERRIDE < 65536 || NOTSENT_LOWAT_OVERRIDE > 4294967295 )); then
            error "--notsent-lowat 必须是 65536 到 4294967295 之间的整数，当前值：$NOTSENT_LOWAT_OVERRIDE"
        fi
    fi

    if [[ -n "$RESERVED_PORTS" && ! "$RESERVED_PORTS" =~ ^[0-9]+(-[0-9]+)?(,[0-9]+(-[0-9]+)?)*$ ]]; then
        error "--reserved-ports 格式非法（示例：10443 或 10443,20000-20100），当前值：$RESERVED_PORTS"
    fi

    if (( DISABLE_FORWARDING == 1 )) && [[ "$MODE" == "landing" ]]; then
        warn "landing 模式不支持 --disable-forwarding（为兼容 Docker v2node 已自动忽略）"
        DISABLE_FORWARDING=0
    fi
}

require_linux() {
    if [[ "$(uname -s)" != "Linux" ]]; then
        error "此脚本仅支持 Linux 系统，当前系统：$(uname -s)"
    fi
}

require_root() {
    if [[ "${EUID:-$(id -u)}" -ne 0 ]]; then
        error "请使用 root 或 sudo 运行此操作（提示：status 与 --dry-run 无需 root）"
    fi
}

detect_ram_mb() {
    local kb=0
    if [[ -r /proc/meminfo ]]; then
        kb="$(awk '/^MemTotal:/ {print $2; exit}' /proc/meminfo)"
    fi
    if [[ ! "$kb" =~ ^[0-9]+$ ]] || (( kb == 0 )); then
        echo 2048
        return
    fi
    echo $(( kb / 1024 ))
}

detect_forwarding_consumers() {
    local found=()
    if [[ -d /sys/class/net/docker0 ]] || \
       (command -v systemctl >/dev/null 2>&1 && systemctl is-active --quiet docker 2>/dev/null); then
        found+=("Docker")
    fi
    if compgen -G "/sys/class/net/wg*" >/dev/null 2>&1 || \
       (command -v wg >/dev/null 2>&1 && [[ -n "$(wg show interfaces 2>/dev/null || true)" ]]); then
        found+=("WireGuard")
    fi
    if [[ -d /sys/class/net/tailscale0 ]]; then
        found+=("Tailscale")
    fi
    if (( ${#found[@]} > 0 )); then
        local joined
        joined="$(printf '%s, ' "${found[@]}")"
        printf '%s' "${joined%, }"
    fi
}

list_default_ifaces() {
    if ! command -v ip >/dev/null 2>&1; then
        return 0
    fi
    {
        ip -4 route show default 2>/dev/null || true
        ip -6 route show default 2>/dev/null || true
    } | awk '
        {
            for (i = 1; i < NF; i++) {
                if ($i == "dev" && $(i + 1) != "" && $(i + 1) != "lo") {
                    if (!seen[$(i + 1)]++) print $(i + 1)
                }
            }
        }
    '
}

join_by_comma() {
    local out=""
    local item
    for item in "$@"; do
        if [[ -z "$out" ]]; then
            out="$item"
        else
            out="${out},${item}"
        fi
    done
    printf '%s' "$out"
}

get_active_keys_csv() {
    local mode="$1"
    local keys=("${COMMON_KEYS[@]}")
    if [[ -n "$RESERVED_PORTS" ]]; then
        keys+=(net.ipv4.ip_local_reserved_ports)
    fi
    if [[ "$mode" == "relay" ]]; then
        keys+=(net.ipv4.conf.all.route_localnet)
        if (( DISABLE_FORWARDING == 1 )); then
            keys+=("${FORWARDING_KEYS[@]}")
        fi
    fi
    join_by_comma "${keys[@]}"
}

get_all_known_keys_csv() {
    local keys=(
        "${COMMON_KEYS[@]}"
        net.ipv4.ip_local_reserved_ports
        net.ipv4.conf.all.route_localnet
    )
    join_by_comma "${keys[@]}"
}

find_matching_sysctl_lines() {
    local file="$1"
    local keys_csv="$2"
    [[ -r "$file" ]] || return 0
    awk -v keys="$keys_csv" '
        BEGIN {
            n = split(keys, arr, ",")
            for (i = 1; i <= n; i++) managed[arr[i]] = 1
        }
        {
            line = $0
            sub(/\r$/, "", line)
            if (line ~ /^[[:space:]]*(#|;|$)/) next
            if (match(line, /^[[:space:]]*([A-Za-z0-9_.-]|\/)+[[:space:]]*=/)) {
                key = substr(line, RSTART, RLENGTH - 1)
                gsub(/^[[:space:]]+|[[:space:]]+$/, "", key)
                gsub(/\//, ".", key)
                if (key in managed) {
                    printf "%d:%s\n", NR, line
                }
            }
        }
    ' "$file"
}

comment_conflicts_in_sysctl_main() {
    local keys_csv="$1"
    [[ -f "$SYSCTL_MAIN" ]] || return 0

    local matches
    matches="$(find_matching_sysctl_lines "$SYSCTL_MAIN" "$keys_csv")"
    if [[ -z "$matches" ]]; then
        return 0
    fi

    if (( KEEP_SYSCTL_CONF == 1 )); then
        warn "$SYSCTL_MAIN 中发现以下冲突旧行（已按 --keep-sysctl-conf 保留，部分系统上它们会覆盖 /etc/sysctl.d/99-*.conf）："
        while IFS= read -r m; do
            printf '    %s:%s\n' "$SYSCTL_MAIN" "$m"
        done <<< "$matches"
        return 0
    fi

    if (( DRY_RUN == 1 )); then
        note "[dry-run] 将备份并注释 $SYSCTL_MAIN 中的以下冲突旧行："
        while IFS= read -r m; do
            printf '    %s:%s\n' "$SYSCTL_MAIN" "$m"
        done <<< "$matches"
        return 0
    fi

    mkdir -p "$BACKUP_DIR"
    local backup_path="${BACKUP_DIR}/sysctl.conf.${RUN_TS}.bak"
    cp -a "$SYSCTL_MAIN" "$backup_path"
    info "已备份 $SYSCTL_MAIN -> $backup_path"

    local tmp_file
    tmp_file="$(mktemp "${SYSCTL_MAIN}.tune.XXXXXX")"
    awk -v keys="$keys_csv" -v ts="$RUN_TS" '
        BEGIN {
            n = split(keys, arr, ",")
            for (i = 1; i <= n; i++) managed[arr[i]] = 1
        }
        {
            raw = $0
            sub(/\r$/, "", raw)
            if (raw !~ /^[[:space:]]*(#|;|$)/ && match(raw, /^[[:space:]]*([A-Za-z0-9_.-]|\/)+[[:space:]]*=/)) {
                key = substr(raw, RSTART, RLENGTH - 1)
                gsub(/^[[:space:]]+|[[:space:]]+$/, "", key)
                gsub(/\//, ".", key)
                if (key in managed) {
                    printf "# [disabled by tune-tcp.sh %s] %s\n", ts, raw
                    next
                }
            }
            print raw
        }
    ' "$SYSCTL_MAIN" > "$tmp_file"
    chmod --reference="$SYSCTL_MAIN" "$tmp_file" 2>/dev/null || chmod 0644 "$tmp_file"
    mv "$tmp_file" "$SYSCTL_MAIN"

    local count
    count="$(printf '%s\n' "$matches" | wc -l | tr -d '[:space:]')"
    info "已自动注释 $SYSCTL_MAIN 中 ${count} 行冲突旧配置（可用 rollback 一键恢复）"
}

scan_other_sysctl_d_conflicts() {
    local target_file="$1"
    local opposite_file="$2"
    local keys_csv="$3"
    local main_real=""
    if [[ -e "$SYSCTL_MAIN" ]]; then
        main_real="$(readlink -f "$SYSCTL_MAIN" 2>/dev/null || printf '%s' "$SYSCTL_MAIN")"
    fi

    local file file_real matches found=0
    shopt -s nullglob
    for file in /etc/sysctl.d/*.conf; do
        [[ "$file" == "$target_file" || "$file" == "$opposite_file" ]] && continue
        file_real="$(readlink -f "$file" 2>/dev/null || printf '%s' "$file")"
        if [[ -n "$main_real" && "$file_real" == "$main_real" ]]; then
            continue
        fi
        matches="$(find_matching_sysctl_lines "$file" "$keys_csv")"
        if [[ -n "$matches" ]]; then
            if (( found == 0 )); then
                warn "检测到其他 /etc/sysctl.d/*.conf 文件包含同名参数（按文件名排序靠后者生效）："
                found=1
            fi
            while IFS= read -r m; do
                printf '    %s:%s\n' "$file" "$m"
            done <<< "$matches"
        fi
    done
    shopt -u nullglob
}

check_bbr_available() {
    local avail=""
    if [[ -r /proc/sys/net/ipv4/tcp_available_congestion_control ]]; then
        avail="$(cat /proc/sys/net/ipv4/tcp_available_congestion_control 2>/dev/null || true)"
    fi
    if [[ " $avail " != *" bbr "* ]]; then
        if (( DRY_RUN == 0 )) && [[ "${EUID:-$(id -u)}" -eq 0 ]]; then
            modprobe tcp_bbr 2>/dev/null || true
            if [[ -r /proc/sys/net/ipv4/tcp_available_congestion_control ]]; then
                avail="$(cat /proc/sys/net/ipv4/tcp_available_congestion_control 2>/dev/null || true)"
            fi
        fi
    fi

    if [[ " $avail " == *" bbr "* ]]; then
        BBR_AVAILABLE=1
    else
        BBR_AVAILABLE=0
    fi
}

resolve_params() {
    local mode="$1"
    RAM_MB="$(detect_ram_mb)"

    if [[ -n "$BUF_MB_OVERRIDE" ]]; then
        BUF_MB="$BUF_MB_OVERRIDE"
        BUF_SOURCE="手动指定"
    elif (( RAM_MB <= 1536 )); then
        BUF_MB=8
        BUF_SOURCE="自动适配（RAM ${RAM_MB} MiB <= 1.5 GiB）"
    elif (( RAM_MB <= 3584 )); then
        BUF_MB=16
        BUF_SOURCE="自动适配（RAM ${RAM_MB} MiB，2-3 GiB 档）"
    else
        BUF_MB=32
        BUF_SOURCE="自动适配（RAM ${RAM_MB} MiB >= 4 GiB）"
    fi

    BUF_BYTES=$(( BUF_MB * 1024 * 1024 ))

    if [[ -n "$NOTSENT_LOWAT_OVERRIDE" ]]; then
        NOTSENT_LOWAT="$NOTSENT_LOWAT_OVERRIDE"
    elif [[ "$mode" == "relay" ]]; then
        if (( BUF_MB <= 8 )); then
            NOTSENT_LOWAT=524288
        else
            NOTSENT_LOWAT=1048576
        fi
    else
        if (( BUF_MB >= 32 )); then
            NOTSENT_LOWAT=1048576
        else
            NOTSENT_LOWAT=524288
        fi
    fi
}

render_relay_conf() {
    local fwd_block
    if (( DISABLE_FORWARDING == 1 )); then
        fwd_block="net.ipv4.ip_forward = 0
net.ipv4.conf.all.forwarding = 0
net.ipv4.conf.default.forwarding = 0
net.ipv6.conf.all.forwarding = 0
net.ipv6.conf.default.forwarding = 0"
    else
        fwd_block="# 默认不关闭 forwarding，避免误断 Docker / WireGuard / Tailscale；纯裸机如需加固请加 --disable-forwarding
# net.ipv4.ip_forward = 0
# net.ipv4.conf.all.forwarding = 0
# net.ipv4.conf.default.forwarding = 0
# net.ipv6.conf.all.forwarding = 0
# net.ipv6.conf.default.forwarding = 0"
    fi

    cat <<EOF
# ============================================================
# Relay Node TCP Optimization (relay-node splice / SNI relay)
# Generated by tune-tcp.sh at ${RUN_TS}
# Memory: ${RAM_MB} MiB | Buffer cap: ${BUF_MB} MiB (${BUF_SOURCE})
# ============================================================

# ---------- System file handles ----------
fs.file-max = 6815744

# ---------- Kernel routing & Hardening ----------
${fwd_block}
net.ipv4.conf.all.route_localnet = 0
net.ipv4.tcp_rfc1337 = 1

# ---------- Queue, backlog and congestion control ----------
net.core.default_qdisc = fq
net.ipv4.tcp_congestion_control = bbr
net.core.netdev_max_backlog = 16384

# ---------- Cross-border path & Relay latency tuning ----------
net.ipv4.tcp_mtu_probing = 1
net.ipv4.tcp_base_mss = 1024

net.ipv4.tcp_ecn = 2
net.ipv4.tcp_ecn_fallback = 1

# 不缓存偶发丢包劣化指标，交由 BBR 实时探测
net.ipv4.tcp_no_metrics_save = 1
net.ipv4.tcp_frto = 2

# 禁用空闲慢启动重置（改善 XHTTP/H2 XMUX 长连接与间歇访问响应）
net.ipv4.tcp_slow_start_after_idle = 0

# 未发送积压阈值（兼顾背压防爆内存与高带宽单线程，避免 128 KiB 触发 BBR app_limited）
# 若追求极限单线程测速且内存充裕，可通过 --notsent-lowat 4294967295 设为不限制
net.ipv4.tcp_notsent_lowat = ${NOTSENT_LOWAT}

# ---------- Symmetric TCP/UDP buffer tuning (${BUF_MB} MiB) ----------
net.ipv4.tcp_sack = 1
net.ipv4.tcp_dsack = 1
net.ipv4.tcp_window_scaling = 1
net.ipv4.tcp_timestamps = 1
net.ipv4.tcp_moderate_rcvbuf = 1

net.core.rmem_max = ${BUF_BYTES}
net.core.wmem_max = ${BUF_BYTES}
net.ipv4.tcp_rmem = 4096 131072 ${BUF_BYTES}
net.ipv4.tcp_wmem = 4096 131072 ${BUF_BYTES}
net.ipv4.udp_rmem_min = 8192
net.ipv4.udp_wmem_min = 8192

# ---------- High concurrency & Port management ----------
net.core.somaxconn = 16384
net.ipv4.tcp_max_syn_backlog = 16384
net.ipv4.tcp_syncookies = 1

net.ipv4.tcp_tw_reuse = 1
net.ipv4.tcp_fin_timeout = 15
net.ipv4.tcp_max_tw_buckets = 65536
net.ipv4.tcp_max_orphans = 16384

# 10 分钟温和保活（回收移动端网络切换残留僵尸连接）
net.ipv4.tcp_keepalive_time = 600
net.ipv4.tcp_keepalive_intvl = 30
net.ipv4.tcp_keepalive_probes = 3

# 避开本地伪装站 10443 与常见低位固定端口
net.ipv4.ip_local_port_range = 20000 65535
EOF
    if [[ -n "$RESERVED_PORTS" ]]; then
        printf 'net.ipv4.ip_local_reserved_ports = %s\n' "$RESERVED_PORTS"
    fi
}

render_landing_conf() {
    cat <<EOF
# ============================================================
# Landing Node TCP Optimization (v2node / Xray XHTTP & Vision)
# Generated by tune-tcp.sh at ${RUN_TS}
# Memory: ${RAM_MB} MiB | Buffer cap: ${BUF_MB} MiB (${BUF_SOURCE})
# ============================================================

# ---------- System file handles ----------
fs.file-max = 6815744

# ---------- Hardening (keep ip_forward untouched for Docker v2node) ----------
net.ipv4.tcp_rfc1337 = 1

# ---------- Queue, backlog and congestion control ----------
net.core.default_qdisc = fq
net.ipv4.tcp_congestion_control = bbr
net.core.netdev_max_backlog = 16384

# ---------- Path, BBR & H2/XHTTP responsiveness ----------
net.ipv4.tcp_mtu_probing = 1
net.ipv4.tcp_base_mss = 1024

net.ipv4.tcp_ecn = 2
net.ipv4.tcp_ecn_fallback = 1

net.ipv4.tcp_no_metrics_save = 1
net.ipv4.tcp_frto = 2

# 关键：防止 XHTTP/H2 长连接短暂空闲后 cwnd 跌回慢启动
net.ipv4.tcp_slow_start_after_idle = 0

# 兼顾 H2 多流低延迟、防慢客户端撑爆内存，且避免 BBR app_limited
net.ipv4.tcp_notsent_lowat = ${NOTSENT_LOWAT}

# ---------- TCP/UDP buffer tuning (${BUF_MB} MiB) ----------
net.ipv4.tcp_sack = 1
net.ipv4.tcp_dsack = 1
net.ipv4.tcp_window_scaling = 1
net.ipv4.tcp_timestamps = 1
net.ipv4.tcp_moderate_rcvbuf = 1

net.core.rmem_max = ${BUF_BYTES}
net.core.wmem_max = ${BUF_BYTES}
net.ipv4.tcp_rmem = 4096 131072 ${BUF_BYTES}
net.ipv4.tcp_wmem = 4096 131072 ${BUF_BYTES}
net.ipv4.udp_rmem_min = 8192
net.ipv4.udp_wmem_min = 8192

# ---------- Heavy outbound fan-out (visiting target websites) ----------
net.core.somaxconn = 16384
net.ipv4.tcp_max_syn_backlog = 16384
net.ipv4.tcp_syncookies = 1

# 落地机外访短连接远多于中转机，适当放大 TIME_WAIT 与 orphan 桶
net.ipv4.tcp_tw_reuse = 1
net.ipv4.tcp_fin_timeout = 15
net.ipv4.tcp_max_tw_buckets = 131072
net.ipv4.tcp_max_orphans = 32768

# 温和保活（避免误杀上游静默长连接）
net.ipv4.tcp_keepalive_time = 600
net.ipv4.tcp_keepalive_intvl = 30
net.ipv4.tcp_keepalive_probes = 3

# 更大出站临时端口池，同时保留本地 Reality 自偷伪装站端口
net.ipv4.ip_local_port_range = 10240 65535
EOF
    if [[ -n "$RESERVED_PORTS" ]]; then
        printf 'net.ipv4.ip_local_reserved_ports = %s\n' "$RESERVED_PORTS"
    fi
}

read_sysctl_norm() {
    local key="$1"
    local raw
    raw="$(sysctl -n "$key" 2>/dev/null)" || return 1
    printf '%s' "$raw" | tr '\t' ' ' | tr -s ' ' | sed 's/^ //; s/ $//'
}

verify_sysctl_values() {
    local mode="$1"
    local expected_range="10240 65535"
    [[ "$mode" == "relay" ]] && expected_range="20000 65535"

    local mismatches=0
    local checks=(
        "net.core.default_qdisc=fq"
        "net.core.rmem_max=${BUF_BYTES}"
        "net.core.wmem_max=${BUF_BYTES}"
        "net.ipv4.tcp_rmem=4096 131072 ${BUF_BYTES}"
        "net.ipv4.tcp_wmem=4096 131072 ${BUF_BYTES}"
        "net.ipv4.tcp_notsent_lowat=${NOTSENT_LOWAT}"
        "net.ipv4.tcp_slow_start_after_idle=0"
        "net.ipv4.ip_local_port_range=${expected_range}"
    )
    if (( BBR_AVAILABLE == 1 )); then
        checks=("net.ipv4.tcp_congestion_control=bbr" "${checks[@]}")
    fi

    printf '\n%b=== 当前生效 sysctl 核对 ===%b\n' "$BOLD" "$NC"
    local entry key expected actual
    for entry in "${checks[@]}"; do
        key="${entry%%=*}"
        expected="${entry#*=}"
        actual="$(read_sysctl_norm "$key" || true)"
        if [[ "$actual" == "$expected" ]]; then
            printf '  %bOK%b   %-36s = %s\n' "$GREEN" "$NC" "$key" "$actual"
        else
            printf '  %bWARN%b %-36s = %s (期望: %s)\n' "$YELLOW" "$NC" "$key" "${actual:-<不可读>}" "$expected"
            mismatches=$(( mismatches + 1 ))
        fi
    done

    if [[ -n "$RESERVED_PORTS" ]]; then
        actual="$(read_sysctl_norm net.ipv4.ip_local_reserved_ports || true)"
        printf '  %bINFO%b %-36s = %s\n' "$CYAN" "$NC" "net.ipv4.ip_local_reserved_ports" "${actual:-<空>}"
    fi

    if (( mismatches > 0 )); then
        warn "有 ${mismatches} 项参数与期望值不一致，可能是受限容器环境或被其他 /etc/sysctl.d/*.conf 覆盖"
    else
        info "所有核心 TCP 参数均已按预期生效"
    fi
}

apply_fq_to_default_ifaces() {
    if (( APPLY_FQ_NOW == 0 )); then
        note "已跳过即时网卡 qdisc 切换（--no-fq-now），重启后将由 default_qdisc=fq 生效"
        return 0
    fi

    local ifaces=()
    local line
    while IFS= read -r line; do
        [[ -n "$line" ]] && ifaces+=("$line")
    done < <(list_default_ifaces)

    if (( ${#ifaces[@]} == 0 )); then
        warn "未检测到默认路由网卡，跳过即时 tc qdisc 切换"
        return 0
    fi

    if ! command -v tc >/dev/null 2>&1; then
        warn "未安装 tc 命令（iproute2），无法免重启切换网卡 qdisc；重启后将自动生效，或先安装 iproute2"
        return 0
    fi

    printf '\n%b=== 网卡 qdisc 立即切换 (免重启) ===%b\n' "$BOLD" "$NC"
    local iface cur_qdisc new_qdisc tc_err
    for iface in "${ifaces[@]}"; do
        cur_qdisc="$(tc qdisc show dev "$iface" 2>/dev/null || true)"
        if grep -qE '^qdisc mq [0-9a-f]+: root' <<< "$cur_qdisc"; then
            # 多队列网卡优先刷新 mq 根节点，保留每队列独立锁并让子队列继承 default_qdisc=fq
            if tc qdisc replace dev "$iface" root mq >/dev/null 2>&1; then
                new_qdisc="$(tc qdisc show dev "$iface" 2>/dev/null || true)"
                if grep -qE '^qdisc fq ' <<< "$new_qdisc" && ! grep -qE '^qdisc (pfifo_fast|fq_codel) ' <<< "$new_qdisc"; then
                    info "多队列网卡 ${iface} 已保留 mq 并刷新全部子队列为 fq"
                    printf '%s\n' "$new_qdisc" | sed 's/^/  /'
                    continue
                fi
            fi
        fi
        if tc_err="$(tc qdisc replace dev "$iface" root fq 2>&1)"; then
            info "网卡 ${iface} 已立即切换为 fq"
        else
            warn "网卡 ${iface} 切换 fq 失败：${tc_err}"
        fi
        tc qdisc show dev "$iface" 2>/dev/null | sed 's/^/  /' || true
    done
}

apply_profile() {
    local mode="$1"
    local target_file="$RELAY_CONF"
    local opposite_file="$LANDING_CONF"
    local mode_label="中转机 (relay)"
    if [[ "$mode" == "landing" ]]; then
        target_file="$LANDING_CONF"
        opposite_file="$RELAY_CONF"
        mode_label="落地机 (landing)"
    fi

    if (( DRY_RUN == 0 )); then
        require_root
    fi

    local consumers
    consumers="$(detect_forwarding_consumers)"
    if [[ "$mode" == "relay" ]] && (( DISABLE_FORWARDING == 1 )) && [[ -n "$consumers" ]]; then
        if (( FORCE == 0 )); then
            error "检测到本机运行 ${consumers}，关闭 ip_forward 会导致容器/VPN 断网！如确定要关闭请追加 --force"
        fi
        warn "检测到 ${consumers}，因指定了 --force 将继续写入 ip_forward = 0"
    fi

    resolve_params "$mode"
    check_bbr_available

    local keys_csv
    keys_csv="$(get_active_keys_csv "$mode")"

    note "目标模式: ${mode_label}"
    note "内核版本: $(uname -r) | 总内存: ${RAM_MB} MiB | 缓冲上限: ${BUF_MB} MiB (${BUF_SOURCE})"
    note "tcp_notsent_lowat: ${NOTSENT_LOWAT} bytes | 保留端口: ${RESERVED_PORTS:-<不设置>}"
    if [[ -n "$consumers" ]]; then
        note "检测到转发/容器组件: ${consumers}（默认保留 ip_forward 不动）"
    fi

    if (( BBR_AVAILABLE == 0 )); then
        warn "当前内核未检测到 tcp_bbr 模块（内核 < 4.9 或受限容器如 OpenVZ/LXC），tcp_congestion_control=bbr 可能无法生效"
    fi

    if (( DRY_RUN == 1 )); then
        if [[ -f "$opposite_file" ]]; then
            note "[dry-run] 将备份并移除互斥配置文件: $opposite_file"
        fi
        comment_conflicts_in_sysctl_main "$keys_csv"
        scan_other_sysctl_d_conflicts "$target_file" "$opposite_file" "$keys_csv"
        printf '\n%b=== [dry-run] 将写入 %s ===%b\n' "$BOLD" "$target_file" "$NC"
        if [[ "$mode" == "relay" ]]; then
            render_relay_conf
        else
            render_landing_conf
        fi
        return 0
    fi

    if [[ -f "$opposite_file" ]]; then
        mkdir -p "$BACKUP_DIR"
        local opp_bak
        opp_bak="${BACKUP_DIR}/$(basename "$opposite_file").${RUN_TS}.bak"
        cp -a "$opposite_file" "$opp_bak"
        rm -f "$opposite_file"
        info "已备份并移除旧互斥配置: $opposite_file -> $opp_bak"
    fi

    comment_conflicts_in_sysctl_main "$keys_csv"

    mkdir -p /etc/sysctl.d
    local tmp_conf
    tmp_conf="$(mktemp "${target_file}.tmp.XXXXXX")"
    if [[ "$mode" == "relay" ]]; then
        render_relay_conf > "$tmp_conf"
    else
        render_landing_conf > "$tmp_conf"
    fi
    chmod 0644 "$tmp_conf"
    mv "$tmp_conf" "$target_file"
    info "已写入配置文件: $target_file"

    if (( BBR_AVAILABLE == 1 )) && [[ -d /etc/modules-load.d ]]; then
        printf 'tcp_bbr\n' > "$BBR_MOD_CONF"
        chmod 0644 "$BBR_MOD_CONF"
    fi

    scan_other_sysctl_d_conflicts "$target_file" "$opposite_file" "$keys_csv"

    info "正在执行 sysctl -e --system ..."
    sysctl -e --system >/dev/null 2>&1 || sysctl -e -p "$target_file" >/dev/null || true

    apply_fq_to_default_ifaces
    verify_sysctl_values "$mode"

    if [[ -n "$consumers" ]] && (( DISABLE_FORWARDING == 0 )) && [[ -r /proc/sys/net/ipv4/ip_forward ]]; then
        local cur_fwd
        cur_fwd="$(cat /proc/sys/net/ipv4/ip_forward 2>/dev/null || true)"
        if [[ "$cur_fwd" == "0" ]]; then
            warn "检测到 ${consumers}，但当前 net.ipv4.ip_forward = 0（可能由旧版配置关闭）。如容器/VPN 无法联网，请执行：sysctl -w net.ipv4.ip_forward=1"
        fi
    fi

    printf '\n'
    info "${mode_label} TCP 调优已全部生效（无需重启）。"
}

show_status() {
    local ram_mb consumers
    ram_mb="$(detect_ram_mb)"
    consumers="$(detect_forwarding_consumers)"

    printf '%b=== 系统与配置文件状态 ===%b\n' "$BOLD" "$NC"
    printf '  内核版本      : %s\n' "$(uname -r)"
    printf '  总内存        : %s MiB\n' "$ram_mb"
    printf '  容器/VPN检测  : %s\n' "${consumers:-无}"
    printf '  relay 配置    : %s\n' "$([[ -f "$RELAY_CONF" ]] && echo "已安装 ($RELAY_CONF)" || echo "未安装")"
    printf '  landing 配置  : %s\n' "$([[ -f "$LANDING_CONF" ]] && echo "已安装 ($LANDING_CONF)" || echo "未安装")"

    printf '\n%b=== 当前关键 sysctl 值 ===%b\n' "$BOLD" "$NC"
    local keys=(
        net.ipv4.tcp_congestion_control
        net.ipv4.tcp_available_congestion_control
        net.core.default_qdisc
        net.core.rmem_max
        net.core.wmem_max
        net.ipv4.tcp_rmem
        net.ipv4.tcp_wmem
        net.ipv4.tcp_notsent_lowat
        net.ipv4.tcp_slow_start_after_idle
        net.ipv4.tcp_tw_reuse
        net.ipv4.tcp_max_tw_buckets
        net.ipv4.tcp_max_orphans
        net.ipv4.ip_local_port_range
        net.ipv4.ip_local_reserved_ports
        net.ipv4.ip_forward
    )
    local k v
    for k in "${keys[@]}"; do
        if v="$(read_sysctl_norm "$k")"; then
            printf '  %-42s = %s\n' "$k" "${v:-<空>}"
        else
            printf '  %-42s = %s\n' "$k" "<不可读>"
        fi
    done

    printf '\n%b=== 默认路由网卡 qdisc ===%b\n' "$BOLD" "$NC"
    if command -v tc >/dev/null 2>&1; then
        local iface any=0
        while IFS= read -r iface; do
            [[ -z "$iface" ]] && continue
            any=1
            printf '  [%s]\n' "$iface"
            tc qdisc show dev "$iface" 2>/dev/null | sed 's/^/    /' || true
        done < <(list_default_ifaces)
        if (( any == 0 )); then
            printf '  (未检测到默认路由网卡)\n'
        fi
    else
        printf '  (未安装 tc / iproute2)\n'
    fi

    printf '\n%b=== 配置冲突扫描 ===%b\n' "$BOLD" "$NC"
    local all_csv main_matches=""
    all_csv="$(get_all_known_keys_csv)"
    if [[ -f "$SYSCTL_MAIN" ]]; then
        main_matches="$(find_matching_sysctl_lines "$SYSCTL_MAIN" "$all_csv")"
        if [[ -n "$main_matches" ]]; then
            warn "$SYSCTL_MAIN 中存在以下活动配置行："
            while IFS= read -r m; do
                printf '    %s:%s\n' "$SYSCTL_MAIN" "$m"
            done <<< "$main_matches"
        fi
    fi
    scan_other_sysctl_d_conflicts "$RELAY_CONF" "$LANDING_CONF" "$all_csv"
    if [[ -z "$main_matches" ]]; then
        info "$SYSCTL_MAIN 未发现冲突旧行"
    fi
}

do_rollback() {
    if (( DRY_RUN == 0 )); then
        require_root
    fi

    local removed=0 f
    for f in "$RELAY_CONF" "$LANDING_CONF" "$BBR_MOD_CONF"; do
        if [[ -f "$f" ]]; then
            if (( DRY_RUN == 1 )); then
                note "[dry-run] 将删除: $f"
            else
                rm -f "$f"
                info "已删除: $f"
            fi
            removed=$(( removed + 1 ))
        fi
    done
    if (( removed == 0 )); then
        note "未发现本脚本写入的配置文件"
    fi

    if [[ -f "$SYSCTL_MAIN" ]]; then
        local tagged_count
        tagged_count="$(awk '/^# \[disabled by tune-tcp\.sh [^]]+\] / { c++ } END { print c + 0 }' "$SYSCTL_MAIN")"
        if (( tagged_count > 0 )); then
            if (( DRY_RUN == 1 )); then
                note "[dry-run] 将在 $SYSCTL_MAIN 中恢复 ${tagged_count} 行此前被注释的配置"
            else
                local tmp_file
                tmp_file="$(mktemp "${SYSCTL_MAIN}.restore.XXXXXX")"
                awk '
                    {
                        line = $0
                        sub(/^# \[disabled by tune-tcp\.sh [^]]+\] /, "", line)
                        print line
                    }
                ' "$SYSCTL_MAIN" > "$tmp_file"
                chmod --reference="$SYSCTL_MAIN" "$tmp_file" 2>/dev/null || chmod 0644 "$tmp_file"
                mv "$tmp_file" "$SYSCTL_MAIN"
                info "已恢复 $SYSCTL_MAIN 中 ${tagged_count} 行原有配置"
            fi
        fi
    fi

    if (( DRY_RUN == 0 )); then
        sysctl -e --system >/dev/null 2>&1 || true
        if [[ -d "$BACKUP_DIR" ]]; then
            note "历史备份文件保留在: $BACKUP_DIR"
        fi
        info "已重载 sysctl。提示：未在其他 sysctl 文件中显式声明的内核参数将在下次重启后恢复默认值。"
    fi
}

prompt_menu() {
    local tty_in="/dev/stdin"
    if [[ ! -t 0 ]]; then
        if [[ -r /dev/tty ]]; then
            tty_in="/dev/tty"
        else
            print_help
            exit 1
        fi
    fi

    local ram_mb
    ram_mb="$(detect_ram_mb)"
    printf '\n%b================================================%b\n' "$CYAN" "$NC"
    printf '%b  TCP + BBR + FQ 一键调优 (RAM: %s MiB)%b\n' "$BOLD" "$ram_mb" "$NC"
    printf '%b================================================%b\n' "$CYAN" "$NC"
    printf '  1) 中转机调优 (relay   - relay-node splice/SNI 转发)\n'
    printf '  2) 落地机调优 (landing - v2node / Xray XHTTP & Vision)\n'
    printf '  3) 查看当前状态 (status)\n'
    printf '  4) 卸载并回滚配置 (rollback)\n'
    printf '  0) 退出\n\n'

    local choice=""
    printf '请选择 [0-4]: '
    IFS= read -r choice < "$tty_in" || exit 1
    case "$choice" in
        1) MODE="relay" ;;
        2) MODE="landing" ;;
        3) MODE="status" ;;
        4) MODE="rollback" ;;
        0) exit 0 ;;
        *) error "无效选项：$choice" ;;
    esac
}

main() {
    parse_args "$@"
    require_linux

    if [[ -z "$MODE" ]]; then
        prompt_menu
    fi

    validate_args

    case "$MODE" in
        relay|landing)
            apply_profile "$MODE"
            ;;
        status)
            show_status
            ;;
        rollback)
            do_rollback
            ;;
    esac
}

main "$@"
