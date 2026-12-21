"""NetGate 5651 - Imzali log (butunluk + hash zinciri + RFC 3161 zaman damgasi).

Amac: Her gunun 5651 erisim logunun SHA-256 ozetini alip bir hash zinciri kurmak
(tahrifat ispatlanabilir hale gelir) ve -saglayici tanimliysa- bu ozeti akredite bir
zaman damgasi saglayicisina (RFC 3161 / openssl ts) muhurletmek.

Katmanlar:
  1) Butunluk + zincir: tamamen yerel, ucretsiz. Her gun sha256 + chain_hash.
     chain_hash = sha256(prev_chain_hash + gun + dosya_sha256)
  2) Zaman damgasi: /etc/netgate/tsa.conf doldurulunca devreye girer.
     openssl ile .tsq uretilir, saglayiciya POST edilir, .tsr saklanir.
"""
import os
import hashlib
import subprocess
import pathlib
from datetime import datetime, timedelta
from app.db import get_conn

LOG_DIR = "/var/log/netgate5651"
SEAL_DIR = "/var/log/netgate5651/seals"   # gune ait .tsq/.tsr dosyalari
TSA_CONF = "/etc/netgate/tsa.conf"
GENESIS = "0" * 64

# ---------- Tablo ----------

def init_logsign():
    conn = get_conn()
    conn.execute("""
        CREATE TABLE IF NOT EXISTS log_seals (
            day        TEXT PRIMARY KEY,      -- YYYY-MM-DD
            filename   TEXT,
            size       INTEGER,
            sha256     TEXT,
            prev_hash  TEXT,
            chain_hash TEXT,
            tsr        INTEGER DEFAULT 0,     -- 1 = zaman damgasi alindi
            tsa_time   TEXT,                  -- damgadan okunan zaman
            created    TEXT
        )
    """)
    conn.commit()
    conn.close()

# ---------- Yardimcilar ----------

def _sha256_file(path):
    try:
        h = hashlib.sha256()
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(1024 * 1024), b""):
                h.update(chunk)
        return h.hexdigest()
    except Exception:
        return None

def _day_path(day):
    return f"{LOG_DIR}/{day}.log"

def _yesterday():
    return (datetime.now() - timedelta(days=1)).strftime("%Y-%m-%d")

def read_tsa_conf():
    """tsa.conf -> {TSA_URL, TSA_CAFILE, ...}. Dosya yoksa bos dict."""
    conf = {}
    try:
        with open(TSA_CONF) as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                k, v = line.split("=", 1)
                conf[k.strip()] = v.strip()
    except Exception:
        pass
    return conf

def tsa_configured():
    return bool(read_tsa_conf().get("TSA_URL"))

def _prev_chain(day):
    """day'den onceki (en buyuk kucuk gun) chain_hash; yoksa GENESIS."""
    conn = get_conn()
    row = conn.execute("SELECT chain_hash FROM log_seals WHERE day < ? ORDER BY day DESC LIMIT 1", (day,)).fetchone()
    conn.close()
    return row["chain_hash"] if row else GENESIS

# ---------- Zaman damgasi (RFC 3161) ----------

def request_tsa(logpath, day):
    """O gunun log dosyasi icin zaman damgasi alir. (ok, tsa_time) doner."""
    conf = read_tsa_conf()
    url = conf.get("TSA_URL")
    if not url:
        return False, None
    try:
        pathlib.Path(SEAL_DIR).mkdir(parents=True, exist_ok=True)
    except Exception:
        return False, None
    tsq = f"{SEAL_DIR}/{day}.tsq"
    tsr = f"{SEAL_DIR}/{day}.tsr"
    try:
        # 1) Zaman damgasi istegi uret (dosyanin sha256'si uzerinden)
        r = subprocess.run(["openssl", "ts", "-query", "-data", logpath, "-sha256", "-cert", "-out", tsq],
                           capture_output=True, timeout=30)
        if r.returncode != 0:
            return False, None
        # 2) Saglayiciya gonder
        cmd = ["curl", "-sS", "--max-time", "30", "-H", "Content-Type: application/timestamp-query",
               "--data-binary", f"@{tsq}", url, "-o", tsr]
        user = conf.get("TSA_USER")
        pw = conf.get("TSA_PASSWORD")
        if user and pw:
            cmd[1:1] = ["-u", f"{user}:{pw}"]
        r = subprocess.run(cmd, capture_output=True, timeout=45)
        if r.returncode != 0 or not os.path.exists(tsr) or os.path.getsize(tsr) == 0:
            return False, None
        # 3) Jetondan zamani oku (dogrulama degil, sadece okuma)
        r = subprocess.run(["openssl", "ts", "-reply", "-in", tsr, "-text"],
                           capture_output=True, text=True, timeout=30)
        tsa_time = None
        if r.returncode == 0:
            for ln in r.stdout.splitlines():
                if "Time stamp:" in ln:
                    tsa_time = ln.split("Time stamp:", 1)[1].strip()
                    break
        return True, (tsa_time or datetime.now().strftime("%Y-%m-%d %H:%M:%S"))
    except Exception:
        return False, None

# ---------- Muhurleme ----------

def seal_day(day=None, force=False):
    """Bir gunun logunu muhurler. day verilmezse dun. Sonuc dict doner."""
    if not day:
        day = _yesterday()
    path = _day_path(day)
    if not os.path.exists(path):
        return {"ok": False, "day": day, "msg": "O gune ait log dosyasi yok."}
    conn = get_conn()
    existing = conn.execute("SELECT * FROM log_seals WHERE day=?", (day,)).fetchone()
    if existing and not force:
        conn.close()
        # TSA eksikse ve artik tanimliysa, sadece damgayi tamamlamayi dene
        if not existing["tsr"] and tsa_configured():
            ok, tsa_time = request_tsa(path, day)
            if ok:
                c2 = get_conn()
                c2.execute("UPDATE log_seals SET tsr=1, tsa_time=? WHERE day=?", (tsa_time, day))
                c2.commit(); c2.close()
                return {"ok": True, "day": day, "msg": "Zaman damgasi eklendi.", "tsr": True}
        return {"ok": True, "day": day, "msg": "Zaten muhurlu.", "already": True}

    sha = _sha256_file(path)
    if not sha:
        conn.close()
        return {"ok": False, "day": day, "msg": "Dosya okunamadi."}
    size = os.path.getsize(path)
    prev = _prev_chain(day)
    chain = hashlib.sha256((prev + day + sha).encode()).hexdigest()
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    conn.execute(
        "INSERT INTO log_seals (day, filename, size, sha256, prev_hash, chain_hash, tsr, tsa_time, created) "
        "VALUES (?,?,?,?,?,?,0,NULL,?) "
        "ON CONFLICT(day) DO UPDATE SET filename=excluded.filename, size=excluded.size, sha256=excluded.sha256, "
        "prev_hash=excluded.prev_hash, chain_hash=excluded.chain_hash, created=excluded.created",
        (day, f"{day}.log", size, sha, prev, chain, now)
    )
    conn.commit()
    conn.close()
    res = {"ok": True, "day": day, "msg": "Muhurlendi (SHA-256 + zincir).", "sha256": sha, "chain": chain, "tsr": False}
    # Zaman damgasi (tanimliysa)
    if tsa_configured():
        ok, tsa_time = request_tsa(path, day)
        if ok:
            c2 = get_conn()
            c2.execute("UPDATE log_seals SET tsr=1, tsa_time=? WHERE day=?", (tsa_time, day))
            c2.commit(); c2.close()
            res["tsr"] = True
            res["msg"] = "Muhurlendi + zaman damgasi alindi."
        else:
            res["msg"] = "Muhurlendi (SHA-256 + zincir). Zaman damgasi ALINAMADI - saglayici/baglanti kontrol."
    return res

def seal_missing(days_back=30):
    """Son N gun icinde muhurlenmemis gunleri muhurler (bugun haric)."""
    sealed = {r["day"] for r in list_seals(limit=1000)}
    done = []
    for i in range(1, days_back + 1):
        d = (datetime.now() - timedelta(days=i)).strftime("%Y-%m-%d")
        if d in sealed:
            continue
        if os.path.exists(_day_path(d)):
            r = seal_day(d)
            if r.get("ok") and not r.get("already"):
                done.append(d)
    return done

# ---------- Listeleme / Dogrulama ----------

def list_seals(limit=400):
    conn = get_conn()
    try:
        rows = conn.execute("SELECT * FROM log_seals ORDER BY day DESC LIMIT ?", (limit,)).fetchall()
    except Exception:
        rows = []
    conn.close()
    return [dict(r) for r in rows]

def verify_day(day):
    """O gunun mevcut dosyasini yeniden hash'leyip kayitla karsilastirir."""
    conn = get_conn()
    row = conn.execute("SELECT * FROM log_seals WHERE day=?", (day,)).fetchone()
    conn.close()
    if not row:
        return {"day": day, "ok": False, "msg": "Bu gun muhurlenmemis."}
    path = _day_path(day)
    cur = _sha256_file(path)
    file_ok = (cur == row["sha256"])
    chain_calc = hashlib.sha256((row["prev_hash"] + day + row["sha256"]).encode()).hexdigest()
    chain_ok = (chain_calc == row["chain_hash"])
    tsr_ok = None
    tsr_path = f"{SEAL_DIR}/{day}.tsr"
    if row["tsr"] and os.path.exists(tsr_path):
        conf = read_tsa_conf()
        ca = conf.get("TSA_CAFILE")
        if ca and os.path.exists(ca):
            try:
                r = subprocess.run(["openssl", "ts", "-verify", "-in", tsr_path, "-data", path, "-CAfile", ca],
                                   capture_output=True, text=True, timeout=30)
                tsr_ok = (r.returncode == 0)
            except Exception:
                tsr_ok = None
        else:
            tsr_ok = None  # CA yok -> kriptografik dogrulama yapilamadi (jeton yine de duruyor)
    ok = file_ok and chain_ok and (tsr_ok is not False)
    return {"day": day, "ok": ok, "file_ok": file_ok, "chain_ok": chain_ok, "tsr_ok": tsr_ok,
            "stored_sha": row["sha256"], "current_sha": cur or "(dosya yok)"}

def verify_chain():
    """Tum zinciri gun sirasina gore yeniden hesaplar, ilk kopuklugu bulur."""
    conn = get_conn()
    rows = conn.execute("SELECT * FROM log_seals ORDER BY day ASC").fetchall()
    conn.close()
    prev = GENESIS
    for r in rows:
        calc = hashlib.sha256((prev + r["day"] + r["sha256"]).encode()).hexdigest()
        if calc != r["chain_hash"]:
            return {"ok": False, "broken_at": r["day"], "count": len(rows)}
        prev = r["chain_hash"]
    return {"ok": True, "broken_at": None, "count": len(rows)}

def find_by_hash(sha):
    """Yuklenen bir dosyanin sha256'si hangi muhurlu gune ait?"""
    sha = (sha or "").strip().lower()
    if not sha:
        return None
    conn = get_conn()
    row = conn.execute("SELECT * FROM log_seals WHERE sha256=?", (sha,)).fetchone()
    conn.close()
    return dict(row) if row else None

def manifest_text(day):
    """Ibraz icin tek sayfa metin ozeti."""
    conn = get_conn()
    row = conn.execute("SELECT * FROM log_seals WHERE day=?", (day,)).fetchone()
    conn.close()
    if not row:
        return None
    v = verify_day(day)
    lines = [
        "NetGate 5651 - Imzali Log Muhur Kaydi",
        "=" * 44,
        f"Gun            : {row['day']}",
        f"Dosya          : {row['filename']}",
        f"Boyut (byte)   : {row['size']}",
        f"SHA-256        : {row['sha256']}",
        f"Onceki zincir  : {row['prev_hash']}",
        f"Zincir ozeti   : {row['chain_hash']}",
        f"Zaman damgasi  : {'VAR' if row['tsr'] else 'YOK'}" + (f" ({row['tsa_time']})" if row['tsa_time'] else ""),
        f"Muhur zamani   : {row['created']}",
        "-" * 44,
        f"Dogrulama (su an): dosya={'OK' if v['file_ok'] else 'BOZUK'}, "
        f"zincir={'OK' if v['chain_ok'] else 'BOZUK'}, "
        f"damga={'OK' if v['tsr_ok'] else ('-' if v['tsr_ok'] is None else 'BOZUK')}",
    ]
    return "\n".join(lines) + "\n"
