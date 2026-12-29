#!/usr/bin/env bash
# LocalSend 信创离线版 (localsend-xc) — Linux (银河麒麟 V10 / 统信 UOS 20) 自动化验收与联调诊断脚本
# 用法：
#   bash verify_linux.sh                       # 仅执行本机安装、ELF/动态库、防火墙、本机接口与组播自检
#   bash verify_linux.sh <对端IP> [端口]       # 额外执行与 Windows / 手机官方版的跨端 TCP/HTTPS/register 连通性测试
#   bash verify_linux.sh --deb <xxx.deb>       # 额外审计未安装的 .deb 包结构与权限

set -u

BIN="/opt/localsend-xc/localsend-xc"
PORT=53317
PEER_IP=""
DEB_FILE=""

while [ $# -gt 0 ]; do
    case "$1" in
        --deb)
            DEB_FILE="${2:-}"
            shift 2
            ;;
        --port|-p)
            PORT="${2:-53317}"
            shift 2
            ;;
        -h|--help)
            echo "用法:"
            echo "  bash $0                        # 本机全量自动化验收与网络自检"
            echo "  bash $0 192.168.1.100          # 本机自检 + 探测对端设备 (默认端口 53317)"
            echo "  bash $0 192.168.1.100 53317    # 指定端口探测对端设备"
            echo "  bash $0 --deb xxx.deb          # 附加检查 .deb 归档规范"
            exit 0
            ;;
        *)
            if [ -z "$PEER_IP" ]; then
                PEER_IP="$1"
            else
                PORT="$1"
            fi
            shift
            ;;
    esac
done

PASS_CNT=0
FAIL_CNT=0
WARN_CNT=0

ok()   { PASS_CNT=$((PASS_CNT + 1)); printf "\033[32m[PASS]\033[0m %s\n" "$1"; }
fail() { FAIL_CNT=$((FAIL_CNT + 1)); printf "\033[31m[FAIL]\033[0m %s\n" "$1"; }
warn() { WARN_CNT=$((WARN_CNT + 1)); printf "\033[33m[WARN]\033[0m %s\n" "$1"; }
info() { printf "\033[36m[INFO]\033[0m %s\n" "$1"; }
sec()  { printf "\n\033[1;34m==================== %s ====================\033[0m\n" "$1"; }

# ==============================================================================
# 1. 系统环境信息
# ==============================================================================
sec "1. 系统与运行环境信息"
OS_NAME=$(grep -E '^PRETTY_NAME=' /etc/os-release 2>/dev/null | cut -d= -f2- | tr -d '"' || uname -s)
ARCH=$(uname -m)
GLIBC_VER=$(ldd --version 2>/dev/null | head -n1 | grep -oE '[0-9]+\.[0-9]+$' || echo "unknown")
info "操作系统   : ${OS_NAME}"
info "CPU 架构   : ${ARCH}"
info "宿主 GLIBC : ${GLIBC_VER}"
info "桌面会话   : XDG_SESSION_TYPE=${XDG_SESSION_TYPE:-unset} DISPLAY=${DISPLAY:-unset} WAYLAND_DISPLAY=${WAYLAND_DISPLAY:-unset}"

# ==============================================================================
# 2. 可选：未安装 .deb 包静态规范检查
# ==============================================================================
if [ -n "$DEB_FILE" ]; then
    sec "2. .deb 包静态规范检查 (${DEB_FILE})"
    if [ ! -f "$DEB_FILE" ]; then
        fail "找不到指定的 .deb 文件: $DEB_FILE"
    else
        CTRL=$(dpkg-deb -f "$DEB_FILE" 2>/dev/null || true)
        echo "$CTRL" | grep -q '^Package: localsend-xc' && ok ".deb Package 字段正确" || fail ".deb Package 字段异常"
        if echo "$CTRL" | grep -q '^Depends:'; then
            DEP_LINE=$(echo "$CTRL" | grep '^Depends:')
            warn ".deb 存在 Depends 字段: ${DEP_LINE}"
        else
            ok ".deb 无多余运行时 Depends（离线 dpkg -i 零依赖冲突）"
        fi
        DEB_LIST=$(dpkg-deb -c "$DEB_FILE" 2>/dev/null || true)
        if printf '%s\n' "$DEB_LIST" | grep -q 'usr/share/doc/localsend-xc/LICENSE' \
            && printf '%s\n' "$DEB_LIST" | grep -q 'usr/share/doc/localsend-xc/NOTICE' \
            && printf '%s\n' "$DEB_LIST" | grep -q 'usr/share/doc/localsend-xc/THIRD_PARTY_LICENSES.txt'; then
            ok ".deb 内置完整合规文档 (LICENSE / NOTICE / THIRD_PARTY_LICENSES.txt)"
        else
            fail ".deb 缺少合规文档"
        fi
        if printf '%s\n' "$DEB_LIST" | grep -q 'usr/share/icons/hicolor/scalable/apps/localsend-xc.svg' \
            && printf '%s\n' "$DEB_LIST" | grep -q 'usr/share/icons/hicolor/256x256/apps/localsend-xc.png'; then
            ok ".deb 内置 SVG + 256x256 PNG 双图标"
        else
            fail ".deb 缺少 SVG 或 PNG 图标"
        fi
    fi
fi

# ==============================================================================
# 3. 安装完整性、权限与桌面快捷方式检查
# ==============================================================================
sec "3. 安装产物、桌面快捷方式与合规文档检查"
if [ -x "$BIN" ]; then
    ok "主程序存在且可执行: $BIN ($(du -h "$BIN" | awk '{print $1}'))"
else
    fail "主程序不存在或不可执行: $BIN（请先执行 sudo dpkg -i localsend-xc_*.deb）"
fi

[ -L /usr/local/bin/localsend-xc ] && ok "CLI 软链存在: /usr/local/bin/localsend-xc" || fail "缺少软链 /usr/local/bin/localsend-xc"
[ -f /usr/share/applications/localsend-xc.desktop ] && ok "应用菜单入口存在: /usr/share/applications/localsend-xc.desktop" || fail "缺少 .desktop 菜单入口"
[ -f /usr/share/icons/hicolor/scalable/apps/localsend-xc.svg ] && ok "SVG 图标已安装" || fail "缺少 SVG 图标"
[ -f /usr/share/icons/hicolor/256x256/apps/localsend-xc.png ] && ok "256x256 PNG 图标已安装" || fail "缺少 256x256 PNG 图标"

for doc in LICENSE NOTICE THIRD_PARTY_LICENSES.txt; do
    [ -f "/usr/share/doc/localsend-xc/$doc" ] && ok "合规文档存在: $doc" || fail "缺少合规文档: $doc"
done

# 检查当前用户桌面快捷方式
DESK_FILE=""
if [ -f "$HOME/桌面/localsend-xc.desktop" ]; then
    DESK_FILE="$HOME/桌面/localsend-xc.desktop"
elif [ -f "$HOME/Desktop/localsend-xc.desktop" ]; then
    DESK_FILE="$HOME/Desktop/localsend-xc.desktop"
fi
if [ -n "$DESK_FILE" ]; then
    if [ -x "$DESK_FILE" ]; then
        ok "用户桌面快捷方式存在且具可执行权限: $DESK_FILE"
    else
        warn "用户桌面快捷方式存在但缺少 +x 权限: $DESK_FILE"
    fi
else
    warn "未在 $HOME/桌面 或 $HOME/Desktop 找到快捷方式（请确认使用的是含 postinst 桌面拷贝的新版 .deb）"
fi

# 检查 .desktop 无 CRLF 换行
if [ -f /usr/share/applications/localsend-xc.desktop ]; then
    if LC_ALL=C grep -q $'\r' /usr/share/applications/localsend-xc.desktop; then
        fail ".desktop 含有 Windows CRLF 换行符"
    else
        ok ".desktop 为纯 LF 换行符"
    fi
fi

# ==============================================================================
# 4. 实机 ELF / 动态库与零依赖红线审计
# ==============================================================================
sec "4. 实机动态库与 GLIBC 红线审计"
if [ -x "$BIN" ]; then
    LDD_OUT=$(ldd "$BIN" 2>&1 || true)
    info "ldd 依赖列表:"
    echo "$LDD_OUT" | sed 's/^/       /'

    if echo "$LDD_OUT" | grep -qi 'not found'; then
        fail "存在缺失的动态库 (not found)!"
    else
        ok "ldd 全部动态库均已满足，无缺失"
    fi

    FORBIDDEN_RE='libstdc\+\+|libssl|libcrypto|libGL|libEGL|libvulkan|libgtk|libgdk|libappindicator|libdbus-1|libX11|libxcb|libwayland'
    if echo "$LDD_OUT" | grep -Eq "$FORBIDDEN_RE"; then
        fail "命中禁限动态库依赖！"
    else
        ok "零禁限动态库（无 C++/OpenSSL/OpenGL/Vulkan/GTK/AppIndicator/DBus/X11/XCB）"
    fi

    if command -v readelf >/dev/null 2>&1; then
        GLIBC_MAX=$(readelf -V "$BIN" 2>/dev/null | grep -oE 'GLIBC_[0-9]+\.[0-9]+' | sort -Vu | tail -n1 || echo "none")
        info "二进制最高 GLIBC 符号: ${GLIBC_MAX}"
        if echo "$GLIBC_MAX" | grep -Eq '^GLIBC_2\.(1[0-7]|[0-9])$'; then
            ok "GLIBC 符号上限 <= 2.17 (${GLIBC_MAX})"
        elif [ "$GLIBC_MAX" = "none" ]; then
            warn "未能从 readelf -V 解析 GLIBC 版本"
        else
            fail "GLIBC 符号超过 2.17: ${GLIBC_MAX}"
        fi
        if readelf -V "$BIN" 2>/dev/null | grep -qE 'GLIBC_PRIVATE|GLIBCXX_'; then
            fail "检测到禁止的 GLIBC_PRIVATE 或 GLIBCXX 符号"
        else
            ok "零 GLIBC_PRIVATE / GLIBCXX 符号"
        fi
    else
        warn "系统未安装 readelf (binutils)，跳过符号版本检查"
    fi
fi

# ==============================================================================
# 5. 中文字体可用性检查
# ==============================================================================
sec "5. 系统简体中文字体检查"
if command -v fc-list >/dev/null 2>&1; then
    SC_FONTS=$(fc-list :lang=zh-cn family 2>/dev/null | sort -u | head -n 8 || true)
    if [ -n "$SC_FONTS" ]; then
        ok "检测到系统已安装简体中文字体："
        echo "$SC_FONTS" | sed 's/^/       - /'
    else
        warn "fc-list 未检测到 zh-cn 字体，请确认系统字体包是否完整"
    fi
else
    warn "未安装 fontconfig (fc-list)，跳过字体枚举"
fi

# ==============================================================================
# 6. 网络接口、防火墙与 53317 端口监听诊断
# ==============================================================================
sec "6. 网卡、防火墙与端口 ${PORT} 诊断"
info "本机活跃 IPv4 网卡:"
ip -4 -o addr show scope global 2>/dev/null | awk '{print "       " $2 " -> " $4}' || ifconfig 2>/dev/null | grep 'inet '

# 防火墙状态检查
if command -v ufw >/dev/null 2>&1; then
    UFW_ST=$(ufw status 2>/dev/null || echo "need-sudo")
    if echo "$UFW_ST" | grep -qi "need-sudo"; then
        info "ufw 已安装（需 sudo ufw status 查看规则；放行命令: sudo ufw allow ${PORT}/tcp && sudo ufw allow ${PORT}/udp）"
    elif echo "$UFW_ST" | grep -qi "inactive"; then
        ok "ufw 防火墙处于关闭状态"
    else
        if echo "$UFW_ST" | grep -q "${PORT}/tcp" && echo "$UFW_ST" | grep -q "${PORT}/udp"; then
            ok "ufw 已放行 ${PORT}/tcp 与 ${PORT}/udp"
        else
            fail "ufw 已开启但未见 ${PORT} 放行规则！请运行: sudo ufw allow ${PORT}/tcp && sudo ufw allow ${PORT}/udp"
        fi
    fi
fi

if command -v firewall-cmd >/dev/null 2>&1; then
    FW_STATE=$(firewall-cmd --state 2>/dev/null || echo "stopped-or-no-perm")
    if [ "$FW_STATE" = "running" ]; then
        FW_PORTS=$(firewall-cmd --list-ports 2>/dev/null || true)
        if echo "$FW_PORTS" | grep -q "${PORT}/tcp" && echo "$FW_PORTS" | grep -q "${PORT}/udp"; then
            ok "firewalld 已放行 ${PORT}/tcp 与 ${PORT}/udp"
        else
            fail "firewalld 正在运行但未放行 ${PORT}！请运行: sudo firewall-cmd --permanent --add-port=${PORT}/tcp --add-port=${PORT}/udp && sudo firewall-cmd --reload"
        fi
    else
        info "firewalld 状态: ${FW_STATE}"
    fi
fi

# 检查端口监听情况
if command -v ss >/dev/null 2>&1; then
    TCP_LISTEN=$(ss -tlnp 2>/dev/null | grep ":${PORT} " || true)
    UDP_LISTEN=$(ss -ulnp 2>/dev/null | grep ":${PORT} " || true)
    if [ -n "$TCP_LISTEN" ]; then
        ok "本机 TCP :${PORT} 正在监听"
        echo "$TCP_LISTEN" | sed 's/^/       /'
    else
        warn "本机 TCP :${PORT} 未在监听（请先启动 localsend-xc 再重跑本脚本以完成接口自检）"
    fi
    if [ -n "$UDP_LISTEN" ]; then
        ok "本机 UDP :${PORT} 正在监听（组播就绪）"
    else
        warn "本机 UDP :${PORT} 未在监听"
    fi
fi

# ==============================================================================
# 7. 本机 LocalSend v2 API 自检（程序运行时生效）
# ==============================================================================
sec "7. 本机 LocalSend v2 API 与离线网页自检"
LOCAL_PROTO=""
if command -v curl >/dev/null 2>&1; then
    INFO_HTTPS=$(curl -sk --max-time 2 "https://127.0.0.1:${PORT}/api/localsend/v2/info" 2>/dev/null || true)
    INFO_HTTP=$(curl -s --max-time 2 "http://127.0.0.1:${PORT}/api/localsend/v2/info" 2>/dev/null || true)
    if echo "$INFO_HTTPS" | grep -q '"fingerprint"'; then
        LOCAL_PROTO="https"
        ok "本机 HTTPS /api/localsend/v2/info 响应正常: ${INFO_HTTPS}"
    elif echo "$INFO_HTTP" | grep -q '"fingerprint"'; then
        LOCAL_PROTO="http"
        ok "本机 HTTP /api/localsend/v2/info 响应正常: ${INFO_HTTP}"
    else
        warn "未连接到本机 :${PORT}/api/localsend/v2/info（如程序尚未启动可忽略）"
    fi

    if [ -n "$LOCAL_PROTO" ]; then
        # 检查首页纯离线（零外链 CDN）
        WEB_STATUS=$(curl -sk -o /tmp/lsxc_web_check.html -w "%{http_code}" --max-time 2 "${LOCAL_PROTO}://127.0.0.1:${PORT}/" 2>/dev/null || echo "000")
        info "本机 GET / 返回 HTTP ${WEB_STATUS}（未开启网页收发时应为 403，开启时应为 200）"
        if [ -f /tmp/lsxc_web_check.html ]; then
            if grep -Eq 'https?://' /tmp/lsxc_web_check.html; then
                fail "网页返回内容包含外部 http(s):// 链接（违反纯离线红线）！"
            else
                ok "内嵌网页零外部 CDN 链接检查通过"
            fi
            rm -f /tmp/lsxc_web_check.html
        fi
    fi
else
    warn "系统未安装 curl，跳过 HTTP/HTTPS 接口自检"
fi

# ==============================================================================
# 8. UDP 组播接收实测（捕获 3 秒局域网 224.0.0.167:53317 广播）
# ==============================================================================
sec "8. 局域网 UDP 组播 (224.0.0.167:${PORT}) 实时抓听 3 秒"
if command -v python3 >/dev/null 2>&1; then
    python3 - "$PORT" <<'PYEOF'
import socket, struct, sys, time, json

port = int(sys.argv[1])
group = "224.0.0.167"
try:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    if hasattr(socket, "SO_REUSEPORT"):
        try:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
        except OSError:
            pass
    sock.bind(("", port))
    mreq = struct.pack("4sl", socket.inet_aton(group), socket.INADDR_ANY)
    sock.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, mreq)
    sock.settimeout(0.5)

    # 主动发一帧标准探针，促使局域网内其他 LocalSend 响应或验证本机发包权限
    probe = json.dumps({
        "alias": "DiagnosticProbe",
        "version": "2.2",
        "deviceModel": "LinuxDiag",
        "deviceType": "headless",
        "fingerprint": "DIAGNOSTIC-PROBE-ONLY",
        "port": port,
        "protocol": "https",
        "download": False,
        "announce": True
    }).encode("utf-8")
    try:
        sock.sendto(probe, (group, port))
        print("[INFO] 已向 224.0.0.167:%d 发送测试组播帧，正在监听 3 秒（请在手机/Windows 点一次「刷新」）..." % port)
    except OSError as e:
        print("[WARN] 发送组播测试帧失败（请检查默认路由或防火墙）:", e)

    end = time.time() + 3.0
    seen = []
    while time.time() < end:
        try:
            data, addr = sock.recvfrom(65535)
            txt = data.decode("utf-8", errors="replace")
            if "DIAGNOSTIC-PROBE-ONLY" in txt:
                continue
            seen.append((addr[0], txt[:140]))
        except socket.timeout:
            continue
    sock.close()
    if seen:
        print("[PASS] 3 秒内收到 %d 条局域网组播通告：" % len(seen))
        for ip, payload in seen[:5]:
            print("       来自 %s -> %s" % (ip, payload))
    else:
        print("[WARN] 3 秒内未收到其他设备的 UDP 组播包。可能原因：")
        print("       1) 麒麟防火墙拦截了入站 UDP %d；" % port)
        print("       2) 路由器开启了 AP 隔离或禁用组播（此时请改用软件内的「扫描网段」或「手动发送」）；")
        print("       3) 测试期间对端未触发刷新/广播。")
except Exception as e:
    print("[WARN] 组播测试初始化失败:", e)
PYEOF
else
    warn "未找到 python3，跳过 UDP 组播抓听测试"
fi

# ==============================================================================
# 9. 可选：跨端对端连通性实测（传入对端 IP 时执行）
# ==============================================================================
if [ -n "$PEER_IP" ]; then
    sec "9. 跨端连通性实测 (本机 -> ${PEER_IP}:${PORT})"
    ROUTE=$(ip route get "$PEER_IP" 2>/dev/null | head -n1 || true)
    [ -n "$ROUTE" ] && info "本机出站路由: ${ROUTE}"

    if command -v curl >/dev/null 2>&1; then
        PEER_HTTPS=$(curl -sk --max-time 3 "https://${PEER_IP}:${PORT}/api/localsend/v2/info" 2>/dev/null || true)
        PEER_HTTP=$(curl -s --max-time 3 "http://${PEER_IP}:${PORT}/api/localsend/v2/info" 2>/dev/null || true)
        if echo "$PEER_HTTPS" | grep -q '"alias"'; then
            ok "HTTPS 直连对端 /info 成功: ${PEER_HTTPS}"
        elif echo "$PEER_HTTP" | grep -q '"alias"'; then
            ok "HTTP 直连对端 /info 成功: ${PEER_HTTP}"
            warn "对端运行在 HTTP 模式，请确认本机也在设置页关闭加密或使用手动连接"
        else
            fail "无法通过 HTTP/HTTPS 访问 ${PEER_IP}:${PORT}！请检查：1) 是否同一子网 2) 对端防火墙是否放行 ${PORT} 3) 路由器是否开启 AP 隔离"
        fi
    fi
fi

# ==============================================================================
# 汇总
# ==============================================================================
sec "验收汇总"
printf "通过: \033[32m%d\033[0m   警告: \033[33m%d\033[0m   失败: \033[31m%d\033[0m\n" "$PASS_CNT" "$WARN_CNT" "$FAIL_CNT"
if [ "$FAIL_CNT" -gt 0 ]; then
    exit 1
fi
exit 0
