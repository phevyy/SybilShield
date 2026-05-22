# WSN Sybil Attack & RSSI-Based Defense Simulation
# WSN Sybil Saldırısı ve RSSI Tabanlı Savunma Simülasyonu

---

## Overview / Genel Bakış

**EN:** This project simulates a Sybil attack on a Wireless Sensor Network (WSN) and demonstrates an RSSI-based defense mechanism. Two malicious nodes disguise themselves as legitimate servers, then flood the network with hundreds of fake identities. The Security Operations Center (SOC) detects and blacklists them using signal strength (RSSI) clustering analysis.

**TR:** Bu proje, bir Kablosuz Sensör Ağı'nda (WSN) Sybil saldırısını simüle eder ve RSSI tabanlı bir savunma mekanizması gösterir. İki kötü niyetli düğüm önce meşru sunucu gibi davranır, ardından ağa yüzlerce sahte kimlik enjekte eder. Güvenlik Operasyon Merkezi (SOC), sinyal gücü (RSSI) kümeleme analizi ile bu kimlikleri tespit edip kara listeye alır.

---

## Scenario / Senaryo

**EN:** A corporate server network is being monitored by a central SOC node. Two threat actors from the APT-BlackNet group have compromised two devices (`SRV-APP`, `SRV-BCKP`). They initially operate as legitimate servers to build trust, then launch a Sybil attack by generating ghost identities (`GHOST-A-xxx`, `GHOST-B-xxx`) that all share the same physical RSSI fingerprint — exposing them as originating from a single device.

**TR:** Kurumsal bir sunucu ağı merkezi bir SOC düğümü tarafından izlenmektedir. APT-BlackNet grubundan iki tehdit aktörü, iki cihazı (`SRV-APP`, `SRV-BCKP`) ele geçirmiştir. Başlangıçta güven oluşturmak için meşru sunucu gibi davranır, ardından aynı fiziksel RSSI değerini paylaşan hayalet kimlikler (`GHOST-A-xxx`, `GHOST-B-xxx`) üreterek Sybil saldırısı başlatırlar. Bu ortak RSSI parmak izi onları tek bir cihazdan kaynaklandığını ele verir.

---

## Attack Phases / Saldırı Fazları

| Phase / Faz | Time / Zaman | Description / Açıklama |
|---|---|---|
| **Normal Operation** / Normal Operasyon | t = 0 – 19 | Attacker nodes blend in as legitimate servers. / Saldırgan düğümler meşru sunucu gibi görünür. |
| **Sybil Attack** / Sybil Saldırısı | t = 20 – 49 | Ghost identities are injected into the network. / Sahte kimlikler ağa pompalanır. |
| **Defense Active** / Savunma Aktif | t = 30+ | SOC runs RSSI clustering; blacklists detected IDs. / SOC RSSI kümeleştirmesi yapar; tespiti yapılan kimlikler kara listeye alınır. |
| **Replay Blocked** / Replay Engellendi | t = 50 – 74 | Attacker retries with old IDs — all dropped. / Saldırgan eski ID'lerle tekrar dener — tümü engellenir. |

---

## Detection Algorithm / Tespit Algoritması

**EN:**
1. The SOC collects RSSI readings for every sender ID.
2. IDs are sorted by mean RSSI.
3. A sliding window groups IDs whose mean RSSI values are within `RSSI_THRESHOLD` (3.0 dBm) of each other.
4. Any group with `MIN_CLUSTER` (5) or more members is flagged as a Sybil cluster and blacklisted.
5. Because all ghost IDs originate from the same physical device, they share an identical RSSI → they always form a dense cluster.

**TR:**
1. SOC, her gönderici ID için RSSI okumalarını toplar.
2. ID'ler ortalama RSSI'ye göre sıralanır.
3. Kayan pencere algoritması, ortalama RSSI değerleri arasındaki fark `RSSI_THRESHOLD` (3.0 dBm) içinde kalan ID'leri gruplar.
4. `MIN_CLUSTER` (5) veya daha fazla üyesi olan her grup Sybil kümesi olarak işaretlenir ve kara listeye alınır.
5. Tüm hayalet ID'ler aynı fiziksel cihazdan kaynaklandığından aynı RSSI değerini paylaşır ve her zaman sıkı bir küme oluşturur.

---

## Network Topology / Ağ Topolojisi

```
Node          Position    RSSI (nominal)   Role
SRV-WEB       (0,  5)     -34.0 dBm        Web Server / Web Sunucusu
SRV-DB        (-7, 0)     -36.9 dBm        Database / Veritabanı Sunucusu
SRV-FTP       (-4,-5)     -36.1 dBm        File Server / Dosya Sunucusu
SRV-MAIL      (0,-28)     -48.9 dBm        Mail Server / Mail Sunucusu
SRV-DNS       (15,-26)    -49.5 dBm        DNS Server / DNS Sunucusu
SOC_MERKEZI   (0,  0)     —                Security Operations Center / Güvenlik Merkezi
SRV-APP*      (8,  8)     -41.1 dBm        Attacker 1 / Saldırgan 1
SRV-BCKP*     (-11,13)    -44.6 dBm        Attacker 2 / Saldırgan 2
```
`*` disguised attacker / gizli saldırgan

---

## Files / Dosyalar

| File / Dosya | Description / Açıklama |
|---|---|
| `nodes.py` | Node classes: `Node`, `MaliciousNode`, `SinkNode` / Düğüm sınıfları |
| `animasyon.py` | Live animated simulation with SOC dashboard / SOC dashboard'lu canlı animasyon |
| `main.py` | Static 4-panel result chart / Statik 4 panelli sonuç grafiği |
| `requirements.txt` | Python dependencies / Python bağımlılıkları |

---

## Installation & Run / Kurulum ve Çalıştırma

```bash
pip install -r requirements.txt

python animasyon.py
python main.py
```

**Controls / Kontroller (animasyon.py):**
- `SPACE` — Pause / Resume &nbsp; Duraklat / Devam
- `ESC` &nbsp;&nbsp;&nbsp;— Close / Kapat

---

## Results / Sonuçlar

| Metric / Metrik | Value / Değer |
|---|---|
| Ghost IDs generated / Üretilen Sahte ID | 120 |
| IDs blacklisted / Kara listedeki ID | 122 |
| Detection rate / Tespit oranı | %100 |
| False positives / Yanlış pozitif | 0 |
| Blocked replay packets / Engellenen replay paketi | ~49 |

---

## Environment / Ortam

| | |
|---|---|
| Language / Dil | Python 3.10+ |
| Simulator / Simülatör | Matplotlib FuncAnimation |
| Dependencies / Bağımlılıklar | numpy, matplotlib |
| Original target platform / Hedef platform | Contiki OS + Cooja |

---

## References / Kaynaklar

- Douceur, J.R. (2002). *The Sybil Attack*. IPTPS.
- Newsome, J. et al. (2004). *The Sybil Attack in Sensor Networks*. IPSN.
- Zhang, Z. et al. (2008). *Detecting Sybil Attacks Using RSSI*. IEEE Sensors Journal.
