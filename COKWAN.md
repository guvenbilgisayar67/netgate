# NetGate - Çok-WAN Yük Dağıtımı + QoS (multi-wan dalı)

Bu dal, birden fazla internet hattını (ör. 5×1 Gb) **yük dağıtımı + failover** ile
birleştirir ve tek çıkışta **adil paylaşım (QoS)** uygular.

> **Durum:** Kod yazıldı ve donanımsız test edilebilen her şey doğrulandı (config
> ayrıştırma, nftables ruleset grameri `nft -c` ile, dağıtım haritası matematiği,
> taban-config genelleştirme, tüm panel sayfaları/route'lar, imzalı-log zinciri).
> **Gerçek 5-hat donanımında** paket yönlendirme / failover / tc şekillendirme
> yerinde doğrulanmalıdır. Bu yüzden `main`'e ve canlıya alınmadı; `multi-wan`
> dalında duruyor.

## Önemli gerçek (beklenti yönetimi)

- **Çıkış 1 Gb ise**, 5 hat girse bile dışarı en fazla ~1 Gb verilir. 5 hattın kazancı
  **kesintisizlik (failover)** + **kararlılık/yük dağıtımı** olur, "1 Gb üstü hız" değil.
- "Daha çok toplam hız" isteniyorsa çıkış tarafını büyütmek gerekir (2 LAN portunu
  LACP ile birleştirip 2 Gb, veya 2.5/10 Gb NIC + switch/AP).
- "Biri video indirirken diğerleri yavaşlamasın" hedefini asıl sağlayan şey **çıkış
  QoS'u** (fq_codel adil paylaşım). Çok-WAN giriş tarafını bollaştırır; QoS çıkışta
  adaleti kurar. İkisi birlikte çalışır.

## Nasıl çalışıyor

- `/etc/netgate/wan.conf`: her satır bir WAN → `arayuz gateway agirlik`
  (gateway=`auto` → DHCP'den otomatik tespit; veya statik gateway IP; ağırlık opsiyonel).
- Her WAN için ayrı yönlendirme tablosu (100+idx) + `ip rule fwmark idx`.
- Yeni bağlantılar nftables ile sırayla UP olan WAN'lara dağıtılır (numgen),
  seçim **conntrack mark**'a yazılır → sonraki paketler aynı WAN'a sabitlenir
  (asimetrik yönlendirme olmaz). Her WAN için ayrı masquerade.
- `netgate-wan.service` her 10 sn hatları pingler; kopan hat dağıtımdan çıkar,
  düzelince geri girer (failover).
- `qos.py` + `netgate-qos.service`: LAN çıkışında HTB tavan + `fq_codel` adil kuyruklama.

## Kurulum (yeni kutuda, önce kur.sh yapılmış olmalı)

```bash
cd ~/netgate
git fetch origin && git checkout multi-wan && git pull
# WAN portlarını ver (switch'e bakan LAN, kur.sh'te zaten ayarlı):
WANS="enp1s0 enp2s0 enp3s0 enp4s0 enp5s0" ./wan_kur.sh
```

Script sırasıyla: `wan.conf` yazar, netplan'ı (LAN statik + tüm WAN'lar DHCP,
otomatik route KAPALI) kurar, yönlendirme tablolarını + rp_filter'ı ayarlar,
sudoers (ip/nft/tc/sysctl/ping) ekler, **taban nftables.conf'u çok-WAN'a
genelleştirir** (tek WAN referansı → WAN kümesi), QoS config + iki systemd servisi
kurar, ve ilk uygulamayı yapıp durumu yazdırır.

## Panel

**Internet Hatları** menüsü:
- Her hattın arayüz / gateway / IP / ağırlık / UP-DOWN durumu
- "Yeniden Uygula" (wan.conf değişince)
- QoS: aç/kapa, çıkış tavanı (Mbit), cihaz başı üst sınır

Ağırlık değiştirmek: sunucuda `/etc/netgate/wan.conf` düzenle (ör. hızlı hatta `2`),
panelden "Yeniden Uygula".

## Donanımda doğrulama kontrol listesi

1. `ip -br addr` → her WAN DHCP'den IP almış mı?
2. Panel > Internet Hatları → hepsi **UP**, gateway'ler görünüyor mu?
3. Dağıtım: birkaç cihazdan `curl ifconfig.me` → farklı çıkış IP'leri (farklı hat) gelmeli.
4. Failover: bir WAN kablosunu çek → ~10-20 sn içinde o hat panelde **DOWN**, internet
   devam ediyor; tak → geri **UP**. (`journalctl -u netgate-wan -f` ile izle.)
5. Pinning: devam eden bir indirme, başka hat eklenince/çıkınca kopmamalı.
6. QoS: bir cihazdan büyük indirme başlat, başka cihazdan gez → gezinme akıcı kalmalı.
   `tc -s qdisc show dev <LAN>` → fq_codel ve drop/backlog istatistikleri.

## Geri alma (tek-WAN'a dönüş)

```bash
# cok-WAN kurallarini kaldir
python3 -c "import sys; sys.path.insert(0,'$HOME/netgate'); from app import wanbalance; wanbalance.teardown()"
sudo systemctl disable --now netgate-wan netgate-qos
# taban nftables yedeginden don (kurulumda alinir):
ls -t /etc/nftables.conf.bak-wan-* | head -1   # en sonuncuyu
# sudo cp <yedek> /etc/nftables.conf && sudo nft -f /etc/nftables.conf
sudo mv /etc/netplan/60-netgate.yaml.bak-* /etc/netplan/60-netgate.yaml 2>/dev/null; sudo netplan apply
```

## Dosyalar

| Dosya | İçerik |
|---|---|
| `app/wanbalance.py` | Çok-WAN motoru: wan.conf, gateway tespiti, yönlendirme tabloları, nft dağıtım+pinning, failover |
| `app/wan_runner.py` | Sağlık kontrolü/failover döngüsü (netgate-wan.service) |
| `app/qos.py` | Çıkış QoS (fq_codel adil paylaşım) |
| `wan_kur.sh` | Tek komut kurulum (netplan, routing, nft genelleştirme, servisler, QoS) |
| `app/templates/wan.html` + `/wan*` route'lar | Panel: Internet Hatları sayfası |
