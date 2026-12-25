"""NetGate - Cok-WAN saglik kontrolu / failover dongusu (systemd servisi).

Her N saniyede bir hatlari pingler; UP kumesi degisince yonlendirme/dagitimi
yeniden uygular (kopan hat dagitimdan cikar, duzelince geri girer).
"""
import sys
import time
import pathlib

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))
from app import wanbalance

INTERVAL = 10  # saniye

def main():
    if not wanbalance.configured():
        print("wan.conf yok - cok-WAN pasif. Cikiliyor.")
        return
    print("NetGate cok-WAN failover baslatildi.")
    wanbalance.apply()
    last = wanbalance._current_up_set()
    last_lan = wanbalance._lan_cidr(wanbalance.lan_if())
    print("baslangic UP:", last, "lan_cidr:", last_lan)
    while True:
        time.sleep(INTERVAL)
        try:
            now = wanbalance._current_up_set()
            now_lan = wanbalance._lan_cidr(wanbalance.lan_if())
            # UP kumesi VEYA LAN agi degisince yeniden uygula. Ikincisi onemli:
            # acilista enp2s0 IP almadan baslarsak lan_cidr None olur; IP gelince
            # (None -> 10.10.0.0/22) yeniden uygulayip SET kuralindaki guard'i ekleriz.
            if now != last or now_lan != last_lan:
                print(f"degisim: UP {last}->{now}, lan {last_lan}->{now_lan}; yeniden uygulaniyor")
                wanbalance.apply()
                last, last_lan = now, now_lan
        except Exception as e:
            print("hata:", e)

if __name__ == "__main__":
    main()
