"""NetGate 5651 - Gunluk imzali log muhurleme calistiricisi (systemd timer cagirir).

Her gece calisir: dunun logunu muhurler ve son 30 gunde eksik kalan gunleri tamamlar.
"""
import sys
import pathlib

# Proje kokunu dosya konumundan tureterek ekle (makineden bagimsiz)
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))

from app import logsign

def main():
    logsign.init_logsign()
    r = logsign.seal_day()  # dun
    print("dun:", r)
    missing = logsign.seal_missing(30)
    print("tamamlanan eksik gunler:", missing)

if __name__ == "__main__":
    main()
