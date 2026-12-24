# openwrt-singbox-autoconf
Автоматическая установка Sing-box (1.13+) с VLESS Reality, TPROXY для DNS и разделением доменов.

## Установка

```sh
wget -O /tmp/install.sh https://raw.githubusercontent.com/KoromeloDev/openwrt-singbox-autoconf/main/install.sh && chmod +x /tmp/install.sh && /tmp/install.sh
```

## Возможности
- Поддержка подписки (base64/plain) с автообновлением
- Ручной ввод параметров Reality
- Исключение доменов (.ru и т.д.)
- DNS для исключенных доменов резолвится локально (`127.0.0.1:53`), остальные — через VPN (`detour: proxy`)
- TPROXY для UDP/53 (DNS) и redirect для TCP
- IPv6 на LAN отключается, чтобы DNS клиентов не обходил sing-box
- Идемпотентные правила маршрутизации TPROXY (`priority 100`) без дубликатов
