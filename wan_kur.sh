#!/bin/bash
# NetGate - Cok-WAN yuk dagitimi + QoS kurulumu (idempotent)
# ONCE kur.sh ile tek-WAN kurulum yapilmis olmali (lan_if + nftables.conf hazir).
# Bu script 5 (veya N) WAN'i yuk dagitimli + failover + cikis QoS ile ekler.
#
# Kullanim:
#   WANS="enp1s0 enp2s0 enp3s0 enp4s0 enp5s0" ./wan_kur.sh
#   (WANS verilmezse sorar.)  LAN otomatik /etc/netgate/lan_if'ten okunur.
set -e
PROJE="${PROJE_DIZIN:-$HOME/netgate}"
KULLANICI="${KULLANICI:-$(whoami)}"
PY="$PROJE/venv/bin/python3"; [ -x "$PY" ] || PY="python3"
LAN_IF="$(cat /etc/netgate/lan_if 2>/dev/null || echo enp2s0)"
LAN_CIDR="${LAN_CIDR:-10.10.0.1/22}"
OLDWAN="$(cat /etc/netgate/wan_if 2>/dev/null || echo '')"

echo "=== NetGate cok-WAN kurulumu (LAN=$LAN_IF) ==="
echo "Mevcut arayuzler:"; ip -br link show | grep -v "lo " || true
if [ -z "$WANS" ]; then
  if [ -f /etc/netgate/wan.conf ]; then
    WANS="$(awk '!/^#/ && NF {print $1}' /etc/netgate/wan.conf | tr '\n' ' ')"
    echo "wan.conf'tan okundu: $WANS"
  else
    read -p "WAN portlari (bosluklu, internet gelen hatlar): " WANS
  fi
fi
[ -z "$WANS" ] && echo "WAN portu verilmedi, iptal." && exit 1
echo "WAN hatlari: $WANS"
echo "LAN: $LAN_IF ($LAN_CIDR)"

echo "[1/8] wan.conf yaz..."
sudo mkdir -p /etc/netgate
{ echo "# NetGate cok-WAN: 'arayuz gateway agirlik' (gateway=auto -> DHCP tespit)";
  for w in $WANS; do echo "$w auto 1"; done; } | sudo tee /etc/netgate/wan.conf >/dev/null
sudo chown "$KULLANICI" /etc/netgate/wan.conf

echo "[2/8] netplan (LAN statik + tum WAN'lar DHCP, otomatik route KAPALI)..."
sudo cp /etc/netplan/60-netgate.yaml "/etc/netplan/60-netgate.yaml.bak-$(date +%s)" 2>/dev/null || true
{
  echo "network:"
  echo "  version: 2"
  echo "  ethernets:"
  echo "    ${LAN_IF}:"
  echo "      dhcp4: false"
  echo "      addresses: [${LAN_CIDR}]"
  for w in $WANS; do
    echo "    ${w}:"
    echo "      dhcp4: true"
    echo "      dhcp4-overrides:"
    echo "        use-routes: false"
    echo "        use-dns: false"
  done
} | sudo tee /etc/netplan/60-netgate.yaml >/dev/null
sudo chmod 600 /etc/netplan/60-netgate.yaml
sudo netplan apply
sleep 3

echo "[3/8] rt_tables + rp_filter (gevsek, cok-WAN sart)..."
cd "$PROJE" && "$PY" -c "from app import wanbalance; wanbalance._ensure_rt_tables(wanbalance.read_wans())"
sudo tee /etc/sysctl.d/99-netgate-wan.conf >/dev/null <<EOF
net.ipv4.conf.all.rp_filter=2
net.ipv4.ip_forward=1
EOF
sudo sysctl --system >/dev/null 2>&1 || true

echo "[4/8] sudoers (panel/servis ip/nft/tc/sysctl/ping calistirabilsin)..."
echo "$KULLANICI ALL=(ALL) NOPASSWD: /usr/sbin/ip, /usr/sbin/nft, /usr/sbin/tc, /usr/sbin/sysctl, /bin/ping, /usr/bin/ping, /bin/cp" | sudo tee /etc/sudoers.d/netgate-wan >/dev/null
sudo visudo -c -f /etc/sudoers.d/netgate-wan

echo "[5/8] nftables tabanini cok-WAN'a genellestir (oif/iif tek WAN -> WAN kumesi)..."
if [ -n "$OLDWAN" ] && [ -f /etc/nftables.conf ]; then
  sudo cp /etc/nftables.conf "/etc/nftables.conf.bak-wan-$(date +%s)"
  sudo "$PY" - "$OLDWAN" "$WANS" <<'PYEOF'
import sys, re
oldwan = sys.argv[1]; wans = sys.argv[2].split()
p = "/etc/nftables.conf"; s = open(p).read()
nftset = "{ " + ", ".join(f'"{w}"' for w in wans) + " }"
# oif "OLDWAN"  /  iif "OLDWAN"  ->  oif/iif { w1, w2, ... }
s2 = re.sub(r'\b(oif|iif)\s+"' + re.escape(oldwan) + r'"', lambda m: f'{m.group(1)} {nftset}', s)
if s2 != s:
    open(p, "w").write(s2); print("  nftables.conf genellestirildi (WAN kumesi).")
else:
    print("  OLDWAN referansi bulunamadi - elle kontrol gerekebilir.")
PYEOF
  sudo nft -f /etc/nftables.conf || echo "  UYARI: nft -f hata verdi, /etc/nftables.conf.bak-wan-* ile geri donebilirsiniz."
else
  echo "  /etc/netgate/wan_if yok - once kur.sh calismali. Taban genellestirme ATLANDI."
fi

echo "[6/8] QoS config sablonu..."
if [ ! -f /etc/netgate/qos.conf ]; then
sudo tee /etc/netgate/qos.conf >/dev/null <<EOF
# NetGate cikis QoS (adil paylasim). QOS_ON=1 ile acilir.
QOS_ON=1
DOWN_MBIT=940
PERDEV_MBIT=0
EOF
fi
sudo chown "$KULLANICI" /etc/netgate/qos.conf

echo "[7/8] systemd servisleri (cok-WAN failover + QoS)..."
sudo tee /etc/systemd/system/netgate-wan.service >/dev/null <<EOF
[Unit]
Description=NetGate Cok-WAN yuk dagitimi ve failover
After=network-online.target netgate.service
[Service]
Type=simple
ExecStart=$PY $PROJE/app/wan_runner.py
Restart=always
RestartSec=5
User=$KULLANICI
[Install]
WantedBy=multi-user.target
EOF
sudo tee /etc/systemd/system/netgate-qos.service >/dev/null <<EOF
[Unit]
Description=NetGate cikis QoS (fq_codel adil paylasim)
After=network-online.target netgate.service
[Service]
Type=oneshot
ExecStart=$PY -c "import sys; sys.path.insert(0,'$PROJE'); from app import qos; print(qos.apply_qos())"
RemainAfterExit=yes
User=$KULLANICI
[Install]
WantedBy=multi-user.target
EOF
sudo systemctl daemon-reload
sudo systemctl enable --now netgate-wan.service
sudo systemctl enable --now netgate-qos.service

echo "[8/8] Ilk uygulama + durum..."
cd "$PROJE" && "$PY" -c "from app import wanbalance, qos; print('WAN:', wanbalance.apply()); print('QoS:', qos.apply_qos())"
echo "--- WAN durumu ---"
cd "$PROJE" && "$PY" -c "from app import wanbalance; [print(' ', w['idx'], w['if'], 'gw='+str(w['gw']), 'ip='+str(w['ip']), 'UP' if w['up'] else 'DOWN') for w in wanbalance.wan_status()]"
echo "=== Cok-WAN kurulumu tamamlandi ==="
echo "Panel > Internet Hatlari sayfasindan durumu izleyebilir, QoS tavanini ayarlayabilirsiniz."
