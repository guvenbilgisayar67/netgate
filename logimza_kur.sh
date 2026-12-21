#!/bin/bash
# NetGate 5651 - Imzali log kurulumu (idempotent, tekrar calistirilabilir)
# Butunluk + hash zinciri hemen devreye girer. Zaman damgasi icin /etc/netgate/tsa.conf doldurulur.
set -e
PROJE="${PROJE_DIZIN:-$HOME/netgate}"
KULLANICI="${KULLANICI:-$(whoami)}"
PY="$PROJE/venv/bin/python3"; [ -x "$PY" ] || PY="python3"
echo "=== NetGate imzali log kurulumu (proje=$PROJE, kullanici=$KULLANICI) ==="

echo "[1/5] openssl kontrol..."
command -v openssl >/dev/null || sudo apt install -y openssl

echo "[2/5] Muhur klasoru + tsa.conf sablonu..."
sudo mkdir -p /var/log/netgate5651/seals
sudo chown -R "$KULLANICI" /var/log/netgate5651/seals
if [ ! -f /etc/netgate/tsa.conf ]; then
sudo tee /etc/netgate/tsa.conf >/dev/null <<'TSAEOF'
# NetGate 5651 zaman damgasi (RFC 3161) - akredite saglayici bilgileri
# TSA_URL BOS ise: sadece SHA-256 + hash zinciri (butunluk) uygulanir - ucretsiz, hemen calisir.
# Yasal zaman damgasi icin akredite saglayicidan (Kamu SM / E-Guven / TurkTrust vb.)
# aldiginiz RFC 3161 endpoint adresini TSA_URL'e yazin.
TSA_URL=
# (istege bagli) HTTP kimlik dogrulama gerekiyorsa:
TSA_USER=
TSA_PASSWORD=
# (istege bagli) jetonu kriptografik dogrulamak icin saglayici CA zinciri (PEM) yolu:
TSA_CAFILE=
TSAEOF
fi
sudo chmod 600 /etc/netgate/tsa.conf
sudo chown "$KULLANICI" /etc/netgate/tsa.conf

echo "[3/5] systemd servis + timer (her gece 00:35)..."
sudo tee /etc/systemd/system/netgate-logsign.service >/dev/null <<EOF
[Unit]
Description=NetGate 5651 Imzali Log Muhurleme
After=netgate.service
[Service]
Type=oneshot
ExecStart=$PY $PROJE/app/logsign_runner.py
User=$KULLANICI
EOF
sudo tee /etc/systemd/system/netgate-logsign.timer >/dev/null <<EOF
[Unit]
Description=NetGate imzali log muhurleme (her gece 00:35)
[Timer]
OnCalendar=*-*-* 00:35:00
Persistent=true
[Install]
WantedBy=timers.target
EOF
sudo systemctl daemon-reload
sudo systemctl enable --now netgate-logsign.timer

echo "[4/5] Tabloyu kur + mevcut gunleri bir kez muhurle..."
cd "$PROJE" && "$PY" -c "from app import logsign; logsign.init_logsign(); print('dun:', logsign.seal_day()); print('eksikler:', logsign.seal_missing(30))"

echo "[5/5] Durum:"
systemctl is-active netgate-logsign.timer || true
systemctl list-timers netgate-logsign.timer --no-pager 2>/dev/null | head -3 || true
echo "=== Imzali log kurulumu tamamlandi ==="
echo "Not: Yasal zaman damgasi icin /etc/netgate/tsa.conf -> TSA_URL doldurun; sonrasi otomatik."
