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
    print("baslangic UP:", last)
    while True:
        time.sleep(INTERVAL)
        try:
            now = wanbalance._current_up_set()
            if now != last:
                print(f"WAN degisimi: {last} -> {now}, yeniden uygulaniyor")
                wanbalance.apply()
                last = now
        except Exception as e:
            print("hata:", e)

if __name__ == "__main__":
    main()
