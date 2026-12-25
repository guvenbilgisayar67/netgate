"""NetGate - Cok-WAN yuk dagitimi + failover motoru.

Mantik:
- /etc/netgate/wan.conf her satiri bir WAN hatti: "arayuz gateway agirlik"
  gateway = auto (DHCP/otomatik tespit) veya statik gateway IP.
- Her WAN icin ayri yonlendirme tablosu (100+idx) ve 'ip rule fwmark idx'.
- Yeni baglantilar nftables ile sirayla (numgen) UP olan WAN'lara dagitilir;
  secim conntrack mark'a yazilir, sonraki paketler ayni WAN'a sabitlenir (pinning)
  -> asimetrik yonlendirme ve kopan oturum olmaz.
- Her WAN icin ayri masquerade.
- Saglik kontrolu (wan_runner) kopan hatti dagitimdan cikarir, duzelince geri alir.

NOT: Bu motor fiziksel cok-WAN donanimi ile test edilmelidir. wan.conf yoksa
tamamen pasiftir (tek-WAN kurulumlar etkilenmez).
"""
import os
import re
import subprocess
import ipaddress

WAN_CONF = "/etc/netgate/wan.conf"
LAN_IF_FILE = "/etc/netgate/lan_if"
RT_FILE = "/etc/iproute2/rt_tables.d/netgate-wan.conf"
TABLE_BASE = 100          # WAN idx i -> tablo 100+i, mark i
NFT_TABLE = "netgate_wan"  # ip ailesinde ayri tablo

def _run(cmd, timeout=10):
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return r.returncode == 0, (r.stdout + r.stderr)
    except Exception as e:
        return False, str(e)

def lan_if():
    try:
        return open(LAN_IF_FILE).read().strip() or "enp2s0"
    except Exception:
        return "enp2s0"

# ---------- Yapilandirma ----------

def read_wans():
    """wan.conf -> [{idx, if, gw, weight}]. Dosya yoksa []."""
    wans = []
    try:
        with open(WAN_CONF) as f:
            i = 0
            for line in f:
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                if "=" in line or line.split()[0].upper() == "HEALTH":
                    continue  # yonerge satiri (orn. HEALTH=carrier), WAN degil
                parts = line.split()
                ifc = parts[0]
                gw = parts[1] if len(parts) > 1 else "auto"
                w = int(parts[2]) if len(parts) > 2 and parts[2].isdigit() else 1
                i += 1
                wans.append({"idx": i, "if": ifc, "gw": gw, "weight": max(1, w)})
    except Exception:
        pass
    return wans

def configured():
    return len(read_wans()) > 0

# ---------- Gateway tespiti ----------

def _lease_router(ifc):
    """systemd-networkd DHCP lease'inden ROUTER (gateway) oku."""
    try:
        idx = open(f"/sys/class/net/{ifc}/ifindex").read().strip()
        p = f"/run/systemd/netif/leases/{idx}"
        if os.path.exists(p):
            for ln in open(p):
                if ln.startswith("ROUTER="):
                    return ln.split("=", 1)[1].strip().split()[0]
    except Exception:
        pass
    # networkctl yedegi
    ok, out = _run(["networkctl", "status", ifc])
    if ok:
        m = re.search(r"Gateway:\s*([0-9.]+)", out)
        if m:
            return m.group(1)
    return None

def resolve_gw(w):
    if w["gw"] and w["gw"] != "auto":
        return w["gw"]
    return _lease_router(w["if"])

def _iface_up(ifc):
    try:
        return open(f"/sys/class/net/{ifc}/operstate").read().strip() == "up"
    except Exception:
        return False

# ---------- Saglik kontrolu ----------

def health_mode():
    """wan.conf'tan HEALTH=carrier|ping okur. Varsayilan: carrier (stabil).
    carrier: kablo takiliysa (operstate up) + gw varsa UP. Ayni switch/subnete
             birden fazla WAN baglandiginda ping flapping yapar; carrier stabildir.
    ping:    ayrica gateway/internet pingi ister (ayri ISP hatlarinda, hat kopmasi
             degil ISP cokmesi de yakalanir)."""
    try:
        for line in open(WAN_CONF):
            s = line.strip()
            if s.upper().startswith("HEALTH"):
                val = s.split("=", 1)[1] if "=" in s else (s.split(None, 1) + [""])[1]
                val = val.strip().lower()
                if val in ("carrier", "ping"):
                    return val
    except Exception:
        pass
    return "carrier"

def ping_ok(ifc, gw=None):
    """Hattin canli olup olmadigini test eder (gateway'e, olmazsa 8.8.8.8'e)."""
    target = gw or "8.8.8.8"
    ok, _ = _run(["ping", "-I", ifc, "-c", "1", "-W", "2", target], timeout=5)
    if ok:
        return True
    # gateway pingi kapaliysa internet hedefi dene
    ok, _ = _run(["ping", "-I", ifc, "-c", "1", "-W", "2", "8.8.8.8"], timeout=5)
    return ok

def wan_status():
    """Her WAN icin durum: up/down, gw, ip."""
    out = []
    mode = health_mode()
    for w in read_wans():
        gw = resolve_gw(w)
        carrier = _iface_up(w["if"]) and bool(gw)
        up = (carrier and ping_ok(w["if"], gw)) if mode == "ping" else carrier
        ip = None
        ok, o = _run(["ip", "-o", "-4", "addr", "show", "dev", w["if"]])
        if ok:
            m = re.search(r"inet\s+([0-9.]+)", o)
            ip = m.group(1) if m else None
        out.append({**w, "gw": gw, "ip": ip, "up": up})
    return out

# ---------- Uygulama ----------

def _ensure_rt_tables(wans):
    lines = ["# NetGate WAN yonlendirme tablolari\n"]
    for w in wans:
        lines.append(f"{TABLE_BASE + w['idx']} ngwan{w['idx']}\n")
    try:
        os.makedirs(os.path.dirname(RT_FILE), exist_ok=True)
        with open("/tmp/ng_rt.conf", "w") as f:
            f.writelines(lines)
        _run(["sudo", "cp", "/tmp/ng_rt.conf", RT_FILE])
    except Exception:
        pass

def apply():
    """wan.conf'u okuyup yonlendirme + dagitim + masquerade'i kurar.
    Sadece UP olan hatlar dagitima girer. (idempotent)"""
    wans = read_wans()
    if not wans:
        return {"ok": False, "msg": "wan.conf yok veya bos."}
    _ensure_rt_tables(wans)
    lan = lan_if()

    status = wan_status()
    up = [w for w in status if w["up"] and w["gw"]]

    # Her WAN icin yonlendirme tablosu
    for w in status:
        t = str(TABLE_BASE + w["idx"])
        _run(["sudo", "ip", "route", "flush", "table", t])
        if w["up"] and w["gw"]:
            _run(["sudo", "ip", "route", "add", "default", "via", w["gw"], "dev", w["if"], "table", t])
        # ip rule: fwmark idx -> tablo
        _run(["sudo", "ip", "rule", "del", "fwmark", str(w["idx"]), "table", t])
        _run(["sudo", "ip", "rule", "add", "fwmark", str(w["idx"]), "table", t])

    # Ana tabloya default route: kutunun kendi trafigi (dnsmasq->upstream DNS, saglik
    # kontrolu) ve isaretlenmemis trafik dis dunyaya cikabilsin. UP WAN'lar uzerinden ECMP.
    if up:
        if len(up) == 1:
            w = up[0]
            _run(["sudo", "ip", "route", "replace", "default", "via", w["gw"], "dev", w["if"]])
        else:
            cmd = ["sudo", "ip", "route", "replace", "default"]
            for w in up:
                cmd += ["nexthop", "via", w["gw"], "dev", w["if"], "weight", str(max(1, int(w.get("weight", 1))))]
            _run(cmd)
    else:
        _run(["sudo", "ip", "route", "del", "default"])

    # rp_filter gevsek (cok-WAN sart) + ARP flux onleme (ayni subnette birden fazla
    # WAN olunca saglik pingi ve per-WAN cikis dogru arabirimden gitsin; ayri
    # subnetlerde de zararsizdir).
    _run(["sudo", "sysctl", "-w", "net.ipv4.conf.all.rp_filter=2"])
    for w in status:
        ifc = w["if"]
        _run(["sudo", "sysctl", "-w", f"net.ipv4.conf.{ifc}.rp_filter=2"])
        _run(["sudo", "sysctl", "-w", f"net.ipv4.conf.{ifc}.arp_filter=1"])
        _run(["sudo", "sysctl", "-w", f"net.ipv4.conf.{ifc}.arp_announce=2"])
        _run(["sudo", "sysctl", "-w", f"net.ipv4.conf.{ifc}.arp_ignore=1"])

    # nftables: isaretleme (round-robin, UP hatlar) + pinning + masquerade
    _write_nft(lan, up)
    return {"ok": True, "up": [w["idx"] for w in up], "total": len(wans)}

def _lan_cidr(lan):
    """LAN arabiriminin agi, orn '10.10.0.0/22'. Bulunamazsa None."""
    ok, o = _run(["ip", "-o", "-4", "addr", "show", "dev", lan])
    if not ok:
        return None
    m = re.search(r"inet\s+([0-9.]+)/(\d+)", o)
    if not m:
        return None
    try:
        import ipaddress
        return str(ipaddress.ip_network(f"{m.group(1)}/{m.group(2)}", strict=False))
    except Exception:
        return None

def build_nft(lan, up, lan_cidr=None):
    """netgate_wan tablosunun nft metnini uretir (saf fonksiyon, test edilebilir).
    up = [{idx, if, weight}] UP olan hatlar. Bos ise None doner.
    Mark sadece LAN'dan (iif lan) gelen pakete uygulanir; internetten gelen CEVAP
    paketi (iif WAN) isaretlenmez -> ana tablodan LAN arabirimine teslim edilir.
    (daddr ile ayirmak YANLIS olurdu: mangle prerouting NAT geri-cevirmeden once
    calisir, o anda cevabin hedefi hala NAT adresi/WAN IP'sidir.)
    lan_cidr verilirse yeni LAN->LAN baglantilari isaretlenmez (WAN'a gitmesin)."""
    if not up:
        return None
    # Agirlikli round-robin haritasi: toplam agirlik kadar girdi
    slots = []
    for w in up:
        slots += [w["idx"]] * max(1, int(w.get("weight", 1)))
    n = len(slots)
    mapping = ", ".join(f"{i} : {idx}" for i, idx in enumerate(slots))
    masq = "\n".join(f'        oif "{w["if"]}" masquerade' for w in up)
    # LAN'a giden trafigi isaretleme disi birak (dönus yolu ana tablodan gitsin)
    g = f"ip daddr != {lan_cidr} " if lan_cidr else ""
    return f"""table ip {NFT_TABLE} {{
    chain prerouting {{
        type filter hook prerouting priority -150; policy accept;
        iif "{lan}" ct state new {g}ct mark set numgen inc mod {n} map {{ {mapping} }}
        iif "{lan}" ct mark != 0 meta mark set ct mark
    }}
    chain output {{
        type route hook output priority -150; policy accept;
        ct mark != 0 {g}meta mark set ct mark
    }}
    chain mssclamp {{
        type filter hook forward priority mangle; policy accept;
        tcp flags syn tcp option maxseg size set rt mtu
    }}
    chain postrouting {{
        type nat hook postrouting priority srcnat; policy accept;
{masq}
    }}
}}
"""

def _write_nft(lan, up):
    """ip netgate_wan tablosu: yeni baglantilari UP WAN'lara dagit, pinle, masquerade."""
    conf = build_nft(lan, up, _lan_cidr(lan))
    if conf is None:
        # UP hat yok - tabloyu bosalt (her sey ana tabloya/duser)
        _run(["sudo", "nft", "delete", "table", "ip", NFT_TABLE])
        return
    try:
        with open("/tmp/ng_wan.nft", "w") as f:
            f.write(conf)
    except Exception:
        return
    # Once eskiyi sil, sonra yukle (idempotent)
    _run(["sudo", "nft", "delete", "table", "ip", NFT_TABLE])
    _run(["sudo", "nft", "-f", "/tmp/ng_wan.nft"])

def health_reapply():
    """wan_runner cagirir: UP kumesi degistiyse yeniden uygula. (deg/ayni) doner."""
    before = _current_up_set()
    apply()
    after = _current_up_set()
    return before, after

def _current_up_set():
    return tuple(sorted(w["idx"] for w in wan_status() if w["up"] and w["gw"]))

def teardown():
    """Cok-WAN kurallarini kaldirir (tek-WAN'a geri donus icin)."""
    _run(["sudo", "nft", "delete", "table", "ip", NFT_TABLE])
    for w in read_wans():
        t = str(TABLE_BASE + w["idx"])
        _run(["sudo", "ip", "rule", "del", "fwmark", str(w["idx"]), "table", t])
        _run(["sudo", "ip", "route", "flush", "table", t])
    return True
