#!/bin/sh
# openwrt-singbox-autoconf install.sh
# Установка Sing-box с VLESS Reality, TPROXY для DNS и разделением доменов
set -e

[ "$(id -u)" -ne 0 ] && { echo "Ошибка: скрипт нужно запускать от root"; exit 1; }
REPO_RAW="https://raw.githubusercontent.com/KoromeloDev/openwrt-singbox-autoconf/main"

# ---------- Пакетный менеджер ----------
if command -v apk >/dev/null 2>&1; then
  PKG_MGR="apk"; UPDATE_CMD="apk update"; INSTALL_CMD="apk add"
else
  PKG_MGR="opkg"; UPDATE_CMD="opkg update"; INSTALL_CMD="opkg install"
fi

# ---------- Очистка старых правил ----------
echo ">>> Очистка старых правил..."
nft delete table inet podkop 2>/dev/null || true
nft delete table inet singbox 2>/dev/null || true
iptables -t nat -F PREROUTING 2>/dev/null || true
while ip rule del fwmark 1 table 100 2>/dev/null; do :; done
ip route del local default dev lo table 100 2>/dev/null || true

# ---------- Установка sing-box ----------
echo ">>> Обновление списков пакетов..."
$UPDATE_CMD

if ! command -v sing-box >/dev/null 2>&1; then
  echo ">>> Установка sing-box..."
  $INSTALL_CMD sing-box
else
  echo ">>> sing-box уже установлен: $(sing-box version | head -1)"
fi

# Добавлена установка модулей ядра для TPROXY (нужны для перехвата UDP/53)
echo ">>> Проверка модулей ядра для TPROXY..."
if command -v apk >/dev/null 2>&1; then
  apk info -e kmod-nft-tproxy >/dev/null 2>&1 || { echo ">>> Установка kmod-nft-tproxy..."; $INSTALL_CMD kmod-nft-tproxy; }
  apk info -e kmod-nft-socket  >/dev/null 2>&1 || { echo ">>> Установка kmod-nft-socket...";  $INSTALL_CMD kmod-nft-socket;  }
else
  opkg list-installed | grep -q "^kmod-nft-tproxy " || { echo ">>> Установка kmod-nft-tproxy..."; $INSTALL_CMD kmod-nft-tproxy; }
  opkg list-installed | grep -q "^kmod-nft-socket "  || { echo ">>> Установка kmod-nft-socket...";  $INSTALL_CMD kmod-nft-socket;  }
fi
echo ">>> Все необходимые пакеты проверены."

# ---------- Проверка base64 ----------
if ! echo "dGVzdA==" | base64 -d >/dev/null 2>&1; then
  echo ">>> Установка coreutils-base64..."
  $INSTALL_CMD coreutils-base64
  if ! echo "dGVzdA==" | base64 -d >/dev/null 2>&1; then
    echo "Ошибка: не удалось запустить base64 даже после установки пакета"
    exit 1
  fi
fi

# ---------- Функция парсинга подписки ----------
# Внимание: local используется только для url/tmpfile/data/decoded.
# SUB_LINK, UUID, SERVER, PORT, FLOW, PUBLIC_KEY, SHORT_ID, SERVER_NAME, FINGERPRINT — глобальные.
parse_subscription() {
  local url="$1"
  local tmpfile="/tmp/sub_raw.txt"
  echo " Скачивание подписки..."
  wget -q -O "$tmpfile" "$url" || { echo "Ошибка загрузки подписки"; return 1; }
  local data
  data=$(tr -d '\r\n' < "$tmpfile")
  if echo "$data" | grep -qE '^(vless|ss|trojan)://'; then
    SUB_LINK="$data"
  else
    echo " Подписка закодирована в base64, декодируем..."
    local decoded
    decoded=$(echo "$data" | base64 -d 2>/dev/null)
    [ -z "$decoded" ] && { echo "Ошибка: не удалось декодировать base64"; rm -f "$tmpfile"; return 1; }
    SUB_LINK=$(echo "$decoded" | grep -aoE 'vless://[^[:space:]]+')
    [ -z "$SUB_LINK" ] && { echo "Ошибка: не найдена vless:// ссылка после декодирования"; rm -f "$tmpfile"; return 1; }
  fi
  echo " Получена ссылка: $SUB_LINK"
  if echo "$SUB_LINK" | grep -q '^vless://'; then
    UUID=$(echo "$SUB_LINK" | sed -n 's|vless://\([^@]*\)@.*|\1|p')
    SERVER=$(echo "$SUB_LINK" | sed -n 's|.*@\([^:]*\):.*|\1|p')
    PORT=$(echo "$SUB_LINK" | sed -n 's|.*:\([0-9]*\)[?/].*|\1|p' | head -1)
    PARAMS=$(echo "$SUB_LINK" | sed -n 's|.*?\(.*\)#.*|\1|p')
    FLOW=$(echo "$PARAMS" | sed -n 's|.*flow=\([^&]*\).*|\1|p'); [ -z "$FLOW" ] && FLOW="xtls-rprx-vision"
    PUBLIC_KEY=$(echo "$PARAMS" | sed -n 's|.*pbk=\([^&]*\).*|\1|p')
    SHORT_ID=$(echo "$PARAMS" | sed -n 's|.*sid=\([^&]*\).*|\1|p')
    SERVER_NAME=$(echo "$PARAMS" | sed -n 's|.*sni=\([^&]*\).*|\1|p')
    FINGERPRINT=$(echo "$PARAMS" | sed -n 's|.*fp=\([^&]*\).*|\1|p'); [ -z "$FINGERPRINT" ] && FINGERPRINT="firefox"
  else
    echo "Ошибка: поддерживается только vless://"
    rm -f "$tmpfile"
    return 1
  fi
  rm -f "$tmpfile"
  [ -z "$SERVER" ] || [ -z "$PORT" ] || [ -z "$UUID" ] || [ -z "$PUBLIC_KEY" ] || [ -z "$SHORT_ID" ] || [ -z "$SERVER_NAME" ] && {
    echo "Ошибка: не все параметры извлечены из подписки"
    return 1
  }
  return 0
}

# ---------- Выбор режима ----------
echo ""
echo "=============================================="
echo " Как настроить прокси?"
echo " 1) Использовать готовую подписку (vless://...)"
echo " 2) Ввести параметры вручную (VLESS Reality)"
echo "=============================================="
read -r -p "Ваш выбор (1 или 2): " METHOD

# USE_SUB задаётся на верхнем уровне (не внутри функции), поэтому виден в секции автообновления ниже.
USE_SUB=0
case "$METHOD" in
  1)
    read -r -p "Введите URL подписки: " SUB_URL
    [ -z "$SUB_URL" ] && { echo "Ошибка: URL не может быть пустым"; exit 1; }
    if ! parse_subscription "$SUB_URL"; then
      echo "Не удалось обработать подписку. Проверьте URL."
      exit 1
    fi
    USE_SUB=1
    ;;
  2)
    echo "Введите параметры VLESS+Reality:"
    read -r -p "Сервер (IP или домен): " SERVER
    read -r -p "Порт: " PORT
    read -r -p "UUID: " UUID
    read -r -p "Flow [xtls-rprx-vision]: " FLOW; FLOW="${FLOW:-xtls-rprx-vision}"
    read -r -p "Public Key: " PUBLIC_KEY
    read -r -p "Short ID: " SHORT_ID
    read -r -p "Server Name (SNI): " SERVER_NAME
    read -r -p "Fingerprint [firefox]: " FINGERPRINT; FINGERPRINT="${FINGERPRINT:-firefox}"
    [ -z "$SERVER" ] || [ -z "$PORT" ] || [ -z "$UUID" ] || [ -z "$PUBLIC_KEY" ] || [ -z "$SHORT_ID" ] || [ -z "$SERVER_NAME" ] && {
      echo "Ошибка: все поля обязательны"
      exit 1
    }
    USE_SUB=0
    ;;
  *) echo "Неверный выбор, выход"; exit 1 ;;
esac

# ---------- Домены-исключения ----------
echo ""
echo "=============================================="
echo " Введите домены, которые пойдут напрямую (через запятую)."
echo " По умолчанию: .ru, yandex.net, yastatic.net, yandex-images.clstorage.net, .xn--p1ai (.рф)"
echo " (нажмите Enter, чтобы оставить по умолчанию)"
echo "=============================================="
read -r -p "Домены: " EXCLUDE_INPUT
if [ -z "$EXCLUDE_INPUT" ]; then
  EXCLUDE_DOMAINS=".ru,yandex.net,yastatic.net,yandex-images.clstorage.net,.xn--p1ai"
else
  EXCLUDE_DOMAINS="$EXCLUDE_INPUT"
fi
# EXCLUDE_JSON тоже на верхнем уровне, не внутри функции.
EXCLUDE_JSON=$(echo "$EXCLUDE_DOMAINS" | sed 's/,/","/g')

# ---------- Определение IP сервера ----------
echo ">>> Определение IP сервера $SERVER..."
PROXY_IP=$(nslookup "$SERVER" 2>/dev/null | grep -A1 "Name:" | grep "Address" | awk '{print $2}' | head -1)
if [ -z "$PROXY_IP" ]; then
  PROXY_IP=$(ping -c1 "$SERVER" 2>/dev/null | grep "PING" | grep -oE '\([0-9.]*\)' | tr -d '()')
fi
if [ -z "$PROXY_IP" ]; then
  echo " Не удалось определить IP сервера. Продолжаем без исключения IP."
  PROXY_IP=""
else
  echo " IP сервера: $PROXY_IP"
fi

# ---------- Определение внешнего IP роутера ----------
ROUTER_IP=$(ip addr show wan 2>/dev/null | grep -oE 'inet [0-9.]+' | awk '{print $2}')
if [ -z "$ROUTER_IP" ]; then
  ROUTER_IP=$(ip addr show eth0 2>/dev/null | grep -oE 'inet [0-9.]+' | awk '{print $2}')
fi
echo " Внешний IP роутера: $ROUTER_IP"

# ---------- Сохранение параметров ----------
mkdir -p /etc/sing-box
cat > /etc/sing-box/install.conf <<EOF
SERVER="$SERVER"
PORT=$PORT
UUID="$UUID"
FLOW="$FLOW"
PUBLIC_KEY="$PUBLIC_KEY"
SHORT_ID="$SHORT_ID"
SERVER_NAME="$SERVER_NAME"
FINGERPRINT="$FINGERPRINT"
PROXY_IP="$PROXY_IP"
ROUTER_IP="$ROUTER_IP"
SUB_URL="$SUB_URL"
EOF

# domains.json теперь генерируется из введённых доменов, а не скачивается из репо
echo ">>> Генерация domains.json..."
cat > /etc/sing-box/domains.json <<EOF
{
  "version": 1,
  "rules": [
    {
      "domain_suffix": ["$EXCLUDE_JSON"]
    }
  ]
}
EOF
echo ">>> domains.json сохранён в /etc/sing-box/domains.json"

# Новый config.json под sing-box 1.13+:
#  - два inbound: redirect (TCP) + tproxy (UDP/53)
#  - outbound proxy.server = IP (а не домен), чтобы не было bootstrap-петли с detour: proxy
#  - dns.servers в новом синтаксисе (type/server/server_port), dns-local без detour (1.12+ запрещает detour на direct)
#  - rule_set один, используется и в dns.rules, и в route.rules (без дублирования списка доменов)
#  - route.default_domain_resolver обязателен в 1.12+
echo ">>> Генерация config.json (sing-box 1.13+)..."
cat > /etc/sing-box/config.json <<EOF
{
  "inbounds": [
    {
      "type": "redirect",
      "tag": "redirect-in",
      "listen": "0.0.0.0",
      "listen_port": 12345
    },
    {
      "type": "tproxy",
      "tag": "tproxy-dns",
      "listen": "0.0.0.0",
      "listen_port": 12346,
      "network": "udp"
    }
  ],
  "outbounds": [
    {
      "type": "vless",
      "tag": "proxy",
      "server": "$PROXY_IP",
      "server_port": $PORT,
      "uuid": "$UUID",
      "flow": "$FLOW",
      "tls": {
        "enabled": true,
        "server_name": "$SERVER_NAME",
        "utls": {
          "enabled": true,
          "fingerprint": "$FINGERPRINT"
        },
        "reality": {
          "enabled": true,
          "public_key": "$PUBLIC_KEY",
          "short_id": "$SHORT_ID"
        }
      }
    },
    {
      "type": "direct",
      "tag": "direct"
    }
  ],
  "dns": {
    "servers": [
      {
        "type": "udp",
        "tag": "dns-local",
        "server": "127.0.0.1",
        "server_port": 53
      },
      {
        "type": "tcp",
        "tag": "dns-remote",
        "server": "127.0.0.1",
        "server_port": 53,
        "detour": "proxy"
      }
    ],
    "rules": [
      {
        "rule_set": "ru-domains",
        "server": "dns-local"
      }
    ],
    "final": "dns-remote"
  },
  "route": {
    "default_domain_resolver": "dns-local",
    "rule_set": [
      {
        "tag": "ru-domains",
        "type": "local",
        "format": "source",
        "path": "/etc/sing-box/domains.json"
      }
    ],
    "rules": [
      { "action": "sniff" },
      { "port": 53, "action": "hijack-dns" },
      { "ip_is_private": true, "outbound": "direct" },
      { "rule_set": "ru-domains", "outbound": "direct" }
    ],
    "final": "proxy"
  }
}
EOF
echo ">>> Конфиг сохранён в /etc/sing-box/config.json"

# firewall.nft: добавлена цепочка tproxy_prerouting (mangle) для UDP/53.
# ВАЖНО: правило tproxy для 185.245.35.80 заменено на использование $PROXY_IP через echo,
# чтобы при смене IP подписки не оставался старый адрес.
create_firewall_rules() {
  . /etc/sing-box/install.conf
  cat > /etc/sing-box/firewall.nft <<'NFTEOF'
#!/bin/sh
nft delete table inet singbox 2>/dev/null || true
nft add table inet singbox

nft add chain inet singbox prerouting { type nat hook prerouting priority -100 \; }

NFTEOF

  [ -n "$PROXY_IP" ] && echo "nft add rule inet singbox prerouting iifname br-lan ip daddr $PROXY_IP tcp dport 34014 return" >> /etc/sing-box/firewall.nft
  [ -n "$ROUTER_IP" ] && echo "nft add rule inet singbox prerouting iifname br-lan ip daddr $ROUTER_IP return" >> /etc/sing-box/firewall.nft

  cat >> /etc/sing-box/firewall.nft <<'NFTEOF'
nft add rule inet singbox prerouting iifname br-lan tcp dport 53 redirect to :12345
nft add rule inet singbox prerouting iifname br-lan ip daddr {192.168.0.0/16, 10.0.0.0/8, 172.16.0.0/12} return
nft add rule inet singbox prerouting iifname br-lan tcp dport != 22 redirect to :12345

nft add chain inet singbox tproxy_prerouting { type filter hook prerouting priority mangle \; }
NFTEOF

  [ -n "$PROXY_IP" ] && echo "nft add rule inet singbox tproxy_prerouting iifname br-lan ip daddr $PROXY_IP return" >> /etc/sing-box/firewall.nft

  cat >> /etc/sing-box/firewall.nft <<'NFTEOF'
nft add rule inet singbox tproxy_prerouting iifname br-lan meta nfproto ipv4 udp dport 53 meta mark set 0x1 tproxy ip to :12346 accept
NFTEOF
  chmod +x /etc/sing-box/firewall.nft
}
create_firewall_rules
/etc/sing-box/firewall.nft

# ---------- Отключение IPv6 на LAN ----------
# Без этого клиенты получают IPv6-DNS роутера по RA/DHCPv6 и обходят sing-box.
echo ">>> Отключение раздачи IPv6 на LAN..."
uci set dhcp.lan.ra='disabled'
uci set dhcp.lan.dhcpv6='disabled'
uci set dhcp.lan.ndp='disabled'
uci -q delete dhcp.lan.ra_flags
uci -q delete dhcp.lan.ra_slaac
uci -q delete network.lan.ip6assign
uci -q delete network.globals.ula_prefix
uci -q delete network.wan6
uci commit dhcp
uci commit network
/etc/init.d/odhcpd restart 2>/dev/null || true
/etc/init.d/network reload 2>/dev/null || true

# ---------- Автозапуск ----------
cat > /etc/init.d/sing-box <<'INITEOF'
#!/bin/sh /etc/rc.common
START=90
USE_PROCD=1
PROG=/usr/bin/sing-box
CONF=/etc/sing-box/config.json

setup_tproxy() {
  ip route replace local default dev lo table 100
  ip rule del priority 100 fwmark 1 table 100 2>/dev/null || true
  ip rule add priority 100 fwmark 1 table 100
}

cleanup_tproxy() {
  while ip rule del fwmark 1 table 100 2>/dev/null; do :; done
  ip route del local default dev lo table 100 2>/dev/null || true
}

start_service() {
  /etc/sing-box/firewall.nft
  setup_tproxy
  procd_open_instance
  procd_set_param command "$PROG" run -c "$CONF"
  procd_set_param respawn
  procd_close_instance
}

stop_service() {
  procd_kill "$PROG" 2>/dev/null || true
  nft delete table inet singbox 2>/dev/null || true
  cleanup_tproxy
}
INITEOF
chmod +x /etc/init.d/sing-box
/etc/init.d/sing-box enable
/etc/init.d/sing-box restart
echo ">>> Сервис sing-box запущен и добавлен в автозагрузку"

# ---------- Автообновление подписки ----------
# USE_SUB — глобальная переменная (см. case выше), поэтому читается здесь.
if [ "$USE_SUB" -eq 1 ]; then
  echo ">>> Загрузка update-sub.sh..."
  mkdir -p /usr/local/bin
  wget -q -O /usr/local/bin/update-sub.sh "${REPO_RAW}/update-sub.sh" || {
    echo "Ошибка загрузки update-sub.sh"
    exit 1
  }
  chmod +x /usr/local/bin/update-sub.sh
  if ! grep -q "update-sub.sh" /etc/crontabs/root 2>/dev/null; then
    echo "0 */6 * * * /usr/local/bin/update-sub.sh" >> /etc/crontabs/root
    /etc/init.d/cron restart 2>/dev/null || /etc/init.d/crond restart 2>/dev/null
  fi
  echo ">>> Автообновление подписки настроено (каждые 6 часов)"
fi

echo ""
echo "=============================================="
echo " Установка завершена!"
echo " Проверьте работу:"
echo " nslookup youtube.com"
echo " curl http://ip-api.com/json"
echo "=============================================="
