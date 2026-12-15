#!/bin/sh
# Автообновление подписки и перегенерация конфига sing-box (1.13+)
. /etc/sing-box/install.conf

wget -q -O /tmp/sub_raw.txt "$SUB_URL" || exit 1
data=$(tr -d '\r\n' < /tmp/sub_raw.txt)

if echo "$data" | grep -qE '^(vless|ss|trojan)://'; then
  SUB_LINK="$data"
else
  decoded=$(echo "$data" | base64 -d 2>/dev/null)
  [ -z "$decoded" ] && { echo "$(date): ошибка base64" >> /var/log/sing-box-update.log; rm -f /tmp/sub_raw.txt; exit 1; }
  SUB_LINK=$(echo "$decoded" | grep -aoE 'vless://[^[:space:]]+')
fi
rm -f /tmp/sub_raw.txt
[ -z "$SUB_LINK" ] && { echo "$(date): ошибка парсинга" >> /var/log/sing-box-update.log; exit 1; }

# Извлекаем параметры
UUID=$(echo "$SUB_LINK" | sed -n 's|vless://\([^@]*\)@.*|\1|p')
SERVER=$(echo "$SUB_LINK" | sed -n 's|.*@\([^:]*\):.*|\1|p')
PORT=$(echo "$SUB_LINK" | sed -n 's|.*:\([0-9]*\)[?/].*|\1|p' | head -1)
PARAMS=$(echo "$SUB_LINK" | sed -n 's|.*?\(.*\)#.*|\1|p')
FLOW=$(echo "$PARAMS" | sed -n 's|.*flow=\([^&]*\).*|\1|p'); [ -z "$FLOW" ] && FLOW="xtls-rprx-vision"
PUBLIC_KEY=$(echo "$PARAMS" | sed -n 's|.*pbk=\([^&]*\).*|\1|p')
SHORT_ID=$(echo "$PARAMS" | sed -n 's|.*sid=\([^&]*\).*|\1|p')
SERVER_NAME=$(echo "$PARAMS" | sed -n 's|.*sni=\([^&]*\).*|\1|p')
FINGERPRINT=$(echo "$PARAMS" | sed -n 's|.*fp=\([^&]*\).*|\1|p'); [ -z "$FINGERPRINT" ] && FINGERPRINT="firefox"

# Обновляем install.conf
sed -i "s|^SERVER=.*|SERVER=\"$SERVER\"|" /etc/sing-box/install.conf
sed -i "s|^PORT=.*|PORT=$PORT|" /etc/sing-box/install.conf
sed -i "s|^UUID=.*|UUID=\"$UUID\"|" /etc/sing-box/install.conf
sed -i "s|^FLOW=.*|FLOW=\"$FLOW\"|" /etc/sing-box/install.conf
sed -i "s|^PUBLIC_KEY=.*|PUBLIC_KEY=\"$PUBLIC_KEY\"|" /etc/sing-box/install.conf
sed -i "s|^SHORT_ID=.*|SHORT_ID=\"$SHORT_ID\"|" /etc/sing-box/install.conf
sed -i "s|^SERVER_NAME=.*|SERVER_NAME=\"$SERVER_NAME\"|" /etc/sing-box/install.conf
sed -i "s|^FINGERPRINT=.*|FINGERPRINT=\"$FINGERPRINT\"|" /etc/sing-box/install.conf

# Пересчитываем IP сервера, чтобы outbound.server оставался IP, а не домен
PROXY_IP=$(nslookup "$SERVER" 2>/dev/null | grep -A1 "Name:" | grep "Address" | awk '{print $2}' | head -1)
[ -z "$PROXY_IP" ] && PROXY_IP=$(ping -c1 "$SERVER" 2>/dev/null | grep "PING" | grep -oE '\([0-9.]*\)' | tr -d '()')
sed -i "s|^PROXY_IP=.*|PROXY_IP=\"$PROXY_IP\"|" /etc/sing-box/install.conf

# =====НАЧАЛО=====
# Перегенерация config.json под sing-box 1.13+ (идентично install.sh):
#  - proxy.server = $PROXY_IP
#  - tproxy inbound для UDP/53
#  - dns-local (без detour) + dns-remote (detour: proxy, tcp, 127.0.0.1)
#  - единый rule_set ru-domains + default_domain_resolver
. /etc/sing-box/install.conf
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
# =====КОНЕЦ=====

# =====НАЧАЛО=====
# Перегенерация firewall.nft с TPROXY-цепочкой и $PROXY_IP в исключении
cat > /etc/sing-box/firewall.nft <<'NFTEOF'
#!/bin/sh
nft delete table inet singbox 2>/dev/null || true
nft add table inet singbox

nft add chain inet singbox prerouting { type nat hook prerouting priority -100 \; }

NFTEOF

if [ -n "$PROXY_IP" ]; then
  echo "nft add rule inet singbox prerouting iifname br-lan ip daddr $PROXY_IP tcp dport 34014 return" >> /etc/sing-box/firewall.nft
fi
if [ -n "$ROUTER_IP" ]; then
  echo "nft add rule inet singbox prerouting iifname br-lan ip daddr $ROUTER_IP return" >> /etc/sing-box/firewall.nft
fi

cat >> /etc/sing-box/firewall.nft <<'NFTEOF'
nft add rule inet singbox prerouting iifname br-lan tcp dport 53 redirect to :12345
nft add rule inet singbox prerouting iifname br-lan ip daddr {192.168.0.0/16, 10.0.0.0/8, 172.16.0.0/12} return
nft add rule inet singbox prerouting iifname br-lan tcp dport != 22 redirect to :12345

nft add chain inet singbox tproxy_prerouting { type filter hook prerouting priority mangle \; }
NFTEOF

if [ -n "$PROXY_IP" ]; then
  echo "nft add rule inet singbox tproxy_prerouting iifname br-lan ip daddr $PROXY_IP return" >> /etc/sing-box/firewall.nft
fi

cat >> /etc/sing-box/firewall.nft <<'NFTEOF'
nft add rule inet singbox tproxy_prerouting iifname br-lan meta nfproto ipv4 udp dport 53 meta mark set 0x1 tproxy ip to :12346 accept

ip rule add fwmark 1 table 100 2>/dev/null || true
ip route add local default dev lo table 100 2>/dev/null || true
NFTEOF
# =====КОНЕЦ=====

chmod +x /etc/sing-box/firewall.nft
/etc/sing-box/firewall.nft
/etc/init.d/sing-box restart

echo "$(date): подписка обновлена" >> /var/log/sing-box-update.log
