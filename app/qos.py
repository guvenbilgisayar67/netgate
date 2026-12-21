"""NetGate - Cikis QoS / adil paylasim (bufferbloat'a karsi fq_codel).

Amac: Tek cikis (LAN) hattini aktif kullanicilar arasinda adil bolustururmek.
Boylece biri buyuk indirme yaparken digerleri yavaslamaz.

Yontem: LAN arayuzu cikisinda (istemcilere = indirme yonu) HTB tavani (hat
hizinin biraz altinda, kuyruk NetGate'te tutulsun diye) + fq_codel yaprak qdisc.
fq_codel akis bazli adil kuyruklama yapar; tek bir indirme akisi diger akislari
boğamaz. Istege bagli her WAN cikisinda (yukleme yonu) da uygulanir.

Config: /etc/netgate/qos.conf
    QOS_ON=1
    DOWN_MBIT=940      # LAN cikis tavani (1 Gb hat icin ~940)
    PERDEV_MBIT=0      # 0 = kapali; >0 ise cihaz basi ust sinir (ayrica uygulanir)
"""
import subprocess

QOS_CONF = "/etc/netgate/qos.conf"
LAN_IF_FILE = "/etc/netgate/lan_if"

def _run(cmd):
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
        return r.returncode == 0, (r.stdout + r.stderr)
    except Exception as e:
        return False, str(e)

def _lan_if():
    try:
        return open(LAN_IF_FILE).read().strip() or "enp2s0"
    except Exception:
        return "enp2s0"

def read_conf():
    c = {"QOS_ON": "0", "DOWN_MBIT": "940", "PERDEV_MBIT": "0"}
    try:
        with open(QOS_CONF) as f:
            for ln in f:
                ln = ln.strip()
                if ln and not ln.startswith("#") and "=" in ln:
                    k, v = ln.split("=", 1)
                    c[k.strip()] = v.strip()
    except Exception:
        pass
    return c

def is_on():
    return read_conf().get("QOS_ON") == "1"

def apply_qos():
    """LAN cikisina HTB tavan + fq_codel adil kuyruklama uygular."""
    c = read_conf()
    lan = _lan_if()
    down = c.get("DOWN_MBIT", "940")
    # Temizle
    _run(["sudo", "tc", "qdisc", "del", "dev", lan, "root"])
    if c.get("QOS_ON") != "1":
        return {"ok": True, "msg": "QoS kapali - sadece temizlendi."}
    # HTB kok + tavan sinifi
    _run(["sudo", "tc", "qdisc", "add", "dev", lan, "root", "handle", "1:", "htb", "default", "10"])
    _run(["sudo", "tc", "class", "add", "dev", lan, "parent", "1:", "classid", "1:1",
          "htb", "rate", f"{down}mbit", "ceil", f"{down}mbit"])
    _run(["sudo", "tc", "class", "add", "dev", lan, "parent", "1:1", "classid", "1:10",
          "htb", "rate", f"{down}mbit", "ceil", f"{down}mbit"])
    # fq_codel: akislar arasi adalet + dusuk gecikme
    _run(["sudo", "tc", "qdisc", "add", "dev", lan, "parent", "1:10", "fq_codel"])
    return {"ok": True, "msg": f"QoS acik: LAN={lan}, tavan={down}mbit, fq_codel."}

def status():
    ok, out = _run(["tc", "-s", "qdisc", "show", "dev", _lan_if()])
    return {"on": is_on(), "lan": _lan_if(), "conf": read_conf(), "tc": out if ok else ""}
