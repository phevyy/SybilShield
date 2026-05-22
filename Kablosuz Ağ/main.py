import sys
import random
from collections import defaultdict

import numpy as np

sys.stdout.reconfigure(encoding='utf-8')
import matplotlib.pyplot as plt
import matplotlib.patches as mpatches
from matplotlib.gridspec import GridSpec

from nodes import Node, MaliciousNode, SinkNode, TX_POWER, PATH_LOSS_EXP

SEED = 42
random.seed(SEED)
np.random.seed(SEED)

TOTAL_STEPS    = 70
ATTACK_START   = 20
REPLAY_START   = 45
DEFENSE_START  = 30
DEFENSE_EVERY  = 10
SYBIL_PER_STEP = 2

sink = SinkNode("SINK", 0.0, 0.0)

legitimate_nodes = [
    Node("NODE_A",   3.0,   0.0),
    Node("NODE_B",  -4.0,   3.0),
    Node("NODE_C",   2.0, -20.0),
    Node("NODE_D", -25.0, -18.0),
]

malicious = MaliciousNode("ATTACKER", 7.0, 7.0)

detection_events = []

print("=" * 70)
print("   WSN Sybil Saldırısı ve RSSI Tabanlı Savunma Simülasyonu")
print("=" * 70)
print(f"\n[KURULUM] {len(legitimate_nodes)} meşru düğüm | 1 saldırgan | 1 Sink\n")

for t in range(TOTAL_STEPS):

    for node in legitimate_nodes:
        sink.receive_packet(node.send_packet(sink), t)

    if ATTACK_START <= t < REPLAY_START:
        for _ in range(SYBIL_PER_STEP):
            sink.receive_packet(malicious.send_sybil_packet(sink), t)
        if t % 5 == 0:
            print(f"t={t:<3}  [FAZ-1] Yeni Sybil: {len(malicious.issued_fake_ids):3d} ID "
                  f"| kara liste: {len(sink.blacklist):2d}")

    elif t >= REPLAY_START:
        old_ids = malicious.issued_fake_ids
        for _ in range(SYBIL_PER_STEP):
            if old_ids:
                replay_id = random.choice(old_ids)
                pkt = {
                    "sender_id": replay_id,
                    "data": round(random.uniform(18.0, 32.0), 2),
                    "rssi": malicious.compute_rssi(sink, noise_std=0.5),
                    "is_fake": True,
                    "real_sender": malicious.node_id,
                }
                sink.receive_packet(pkt, t)
        if t % 5 == 0:
            n_dr = sum(1 for e in sink.event_log
                       if e["t"] == t and e["is_fake"] and e["status"] == "DROPPED")
            print(f"t={t:<3}  [FAZ-2] Replay: {len(old_ids):2d} ID denenıyor "
                  f"| bu adımda dropped: {n_dr}")

    if t >= DEFENSE_START and (t - DEFENSE_START) % DEFENSE_EVERY == 0:
        newly = sink.run_sybil_detection()
        if newly:
            detection_events.append((t, newly))
            print(f"\n  *** SAVUNMA AKTIF (t={t}): {len(newly)} Sybil ID tespit edildi ***")
            for nid in newly[:5]:
                print(f"      ↳ Kara listeye: {nid}")
            if len(newly) > 5:
                print(f"      ↳ ... ve {len(newly) - 5} ID daha")
            print()

newly_final = sink.run_sybil_detection()
if newly_final:
    detection_events.append((TOTAL_STEPS, newly_final))
    print(f"\n  *** SON TARAMA: {len(newly_final)} ek ID kara listeye alındı ***\n")

print("─" * 70)

fake_total     = sum(1 for e in sink.event_log if e["is_fake"])
fake_dropped   = sum(1 for e in sink.event_log if e["is_fake"] and e["status"] == "DROPPED")
fake_accepted  = fake_total - fake_dropped
legit_accepted = sum(1 for e in sink.event_log if not e["is_fake"] and e["status"] == "ACCEPTED")
id_detect_rate = (len(sink.blacklist) / max(len(malicious.issued_fake_ids), 1)) * 100
pkt_drop_rate  = (fake_dropped / fake_total * 100) if fake_total > 0 else 0.0

print(f"\n{'─'*44}")
print(f"  SONUÇ İSTATİSTİKLERİ")
print(f"{'─'*44}")
print(f"  Toplam meşru paket      : {legit_accepted}")
print(f"  Üretilen sahte ID       : {len(malicious.issued_fake_ids)}")
print(f"  Kara listedeki ID       : {len(sink.blacklist)}  "
      f"(tespit: %{id_detect_rate:.0f})")
print(f"  Toplam Sybil paket      : {fake_total}")
print(f"  Düşürülen Sybil paket   : {fake_dropped}  (drop: %{pkt_drop_rate:.1f})")
print(f"  Geçen Sybil (accepted)  : {fake_accepted}")
print(f"  RSSI eşiği              : ±{SinkNode.RSSI_THRESHOLD} dBm")
print(f"  Min. küme boyutu        : {SinkNode.MIN_CLUSTER}")
print(f"{'─'*44}\n")

DARK   = '#1a1a2e'
PANEL  = '#16213e'
BORDER = '#0f3460'
WHITE  = '#e0e0e0'
GREEN  = '#00b894'
RED    = '#e17055'
BLUE   = '#74b9ff'
YELLOW = '#fdcb6e'
PURPLE = '#a29bfe'
ORANGE = '#e67e22'

fig = plt.figure(figsize=(16, 11), facecolor=DARK)
fig.suptitle(
    "WSN Sybil Saldırısı ve RSSI Tabanlı Savunma Simülasyonu",
    fontsize=13, fontweight='bold', color=WHITE, y=0.99
)
gs = GridSpec(2, 2, figure=fig, hspace=0.45, wspace=0.35)

def style(ax, title):
    ax.set_facecolor(PANEL)
    ax.set_title(title, fontsize=10, fontweight='bold', color=WHITE, pad=8)
    ax.tick_params(colors=WHITE, labelsize=8)
    for sp in ax.spines.values():
        sp.set_color(BORDER)
    for lbl in ax.get_xticklabels() + ax.get_yticklabels():
        lbl.set_color(WHITE)
    ax.grid(True, color=BORDER, linestyle='--', alpha=0.6)
    ax.set_xlabel(ax.get_xlabel(), color=WHITE, fontsize=8)
    ax.set_ylabel(ax.get_ylabel(), color=WHITE, fontsize=8)

ax1 = fig.add_subplot(gs[0, 0])
style(ax1, "1 — Ağ Topolojisi")
ax1.set_aspect('equal')

for r in [5, 10, 15, 20, 25, 30]:
    ax1.add_patch(plt.Circle((0, 0), r, fill=False,
                              color=BORDER, linestyle='--', lw=0.7))

for node in legitimate_nodes:
    d = max(float(np.hypot(node.x, node.y)), 0.1)
    rssi_nom = TX_POWER - 10 * PATH_LOSS_EXP * np.log10(d)
    ax1.plot([0, node.x], [0, node.y], color=GREEN, alpha=0.35, lw=1)
    ax1.scatter(node.x, node.y, s=130, c=GREEN, zorder=5,
                edgecolors='white', linewidths=0.4)
    ax1.annotate(f"{node.node_id}\n{rssi_nom:.1f} dBm",
                 (node.x, node.y), xytext=(6, 6), textcoords='offset points',
                 fontsize=7, color=GREEN)

d_mal = max(float(np.hypot(malicious.x, malicious.y)), 0.1)
rssi_mal_nom = TX_POWER - 10 * PATH_LOSS_EXP * np.log10(d_mal)
ax1.plot([0, malicious.x], [0, malicious.y],
         color=RED, alpha=0.6, lw=1.5, ls='--')
ax1.scatter(malicious.x, malicious.y, s=190, c=RED, zorder=6,
            marker='X', edgecolors='white', linewidths=0.4)
ax1.annotate(f"SALDIRGAN\n{rssi_mal_nom:.1f} dBm",
             (malicious.x, malicious.y), xytext=(6, 6),
             textcoords='offset points', fontsize=7, color=RED, fontweight='bold')

for i in range(8):
    ox = (i - 3.5) * 0.7
    ax1.scatter(malicious.x + ox, malicious.y - 2.5, s=18,
                c=RED, alpha=0.25, marker='o', zorder=4)
ax1.annotate("(sahte ID'ler)", (malicious.x, malicious.y - 3.2),
             ha='center', fontsize=6, color=RED, alpha=0.6)

ax1.scatter(0, 0, s=320, c=BLUE, zorder=7, marker='*',
            edgecolors='white', linewidths=0.4)
ax1.annotate("SINK", (0, 0), xytext=(5, 6), textcoords='offset points',
             fontsize=8, color=BLUE, fontweight='bold')

ax1.set_xlim(-33, 22)
ax1.set_ylim(-28, 20)
ax1.set_xlabel("X (metre)")
ax1.set_ylabel("Y (metre)")
ax1.legend(handles=[
    mpatches.Patch(color=GREEN, label='Meşru Düğüm'),
    mpatches.Patch(color=RED,   label='Saldırgan'),
    mpatches.Patch(color=BLUE,  label='Sink'),
], fontsize=7, facecolor=PANEL, edgecolor=BORDER, labelcolor=WHITE,
   loc='lower right')

ax2 = fig.add_subplot(gs[0, 1])
style(ax2, "2 — Ortalama RSSI Karşılaştırması")

rssi_by_id: dict = defaultdict(list)
for ev in sink.event_log:
    rssi_by_id[ev["id"]].append(ev["rssi"])

legit_ids = [n.node_id for n in legitimate_nodes]
sybil_ids = sorted(sink.blacklist)[:20]

bar_ids    = legit_ids + sybil_ids
bar_means  = [float(np.mean(rssi_by_id[nid])) for nid in bar_ids]
bar_colors = [GREEN if nid in legit_ids else RED for nid in bar_ids]

xpos = range(len(bar_ids))
ax2.bar(xpos, bar_means, color=bar_colors,
        edgecolor='white', linewidth=0.3, alpha=0.85)

ax2.axhline(rssi_mal_nom, color=YELLOW, ls='--', lw=1.3)
ax2.axhspan(rssi_mal_nom - SinkNode.RSSI_THRESHOLD,
            rssi_mal_nom + SinkNode.RSSI_THRESHOLD,
            color=YELLOW, alpha=0.08)

ax2.set_xticks(list(xpos))
ax2.set_xticklabels(bar_ids, rotation=45, ha='right', fontsize=6)
ax2.set_ylabel("Ortalama RSSI (dBm)")
ax2.legend(handles=[
    mpatches.Patch(color=GREEN,  label='Meşru Düğüm'),
    mpatches.Patch(color=RED,    label='Sybil ID'),
    plt.Line2D([0],[0], color=YELLOW, ls='--', label=f'Saldırgan RSSI'),
    mpatches.Patch(color=YELLOW, alpha=0.2,
                   label=f'±{SinkNode.RSSI_THRESHOLD} dBm eşiği'),
], fontsize=6.5, facecolor=PANEL, edgecolor=BORDER, labelcolor=WHITE)

ax3 = fig.add_subplot(gs[1, 0])
style(ax3, "3 — Paket Akışı (Kümülatif)")

by_t = defaultdict(lambda: {"acc_legit": 0, "acc_sybil": 0, "drp": 0})
for ev in sink.event_log:
    if ev["status"] == "ACCEPTED":
        if ev["is_fake"]:
            by_t[ev["t"]]["acc_sybil"] += 1
        else:
            by_t[ev["t"]]["acc_legit"] += 1
    else:
        by_t[ev["t"]]["drp"] += 1

ts = list(range(TOTAL_STEPS))
cum_legit, cum_sybil, cum_drp = [], [], []
cl = cs = cd = 0
for t in ts:
    cl += by_t[t]["acc_legit"]
    cs += by_t[t]["acc_sybil"]
    cd += by_t[t]["drp"]
    cum_legit.append(cl)
    cum_sybil.append(cs)
    cum_drp.append(cd)

ax3.plot(ts, cum_legit, color=GREEN,  lw=2, label='Meşru (kabul)')
ax3.plot(ts, cum_sybil, color=ORANGE, lw=2, label='Sybil (kabul)')
ax3.plot(ts, cum_drp,   color=RED,    lw=2, label='Sybil (drop)')
ax3.fill_between(ts, cum_sybil, alpha=0.07, color=ORANGE)
ax3.fill_between(ts, cum_drp,   alpha=0.07, color=RED)

ax3.axvline(ATTACK_START,  color=YELLOW, ls='--', lw=1.4, alpha=0.9,
            label='Saldırı Başladı')
ax3.axvline(REPLAY_START,  color=PURPLE, ls='--', lw=1.4, alpha=0.9,
            label='Replay Fazı')
ax3.axvline(DEFENSE_START, color=BLUE,   ls='--', lw=1.4, alpha=0.9,
            label='Savunma Başladı')
for t_det, _ in detection_events:
    ax3.axvline(t_det, color=BLUE, ls=':', lw=1.0, alpha=0.5)

ax3.set_xlabel("Zaman Adımı")
ax3.set_ylabel("Kümülatif Paket Sayısı")
ax3.legend(fontsize=7, facecolor=PANEL, edgecolor=BORDER, labelcolor=WHITE,
           ncol=2)

ax4 = fig.add_subplot(gs[1, 1])
ax4.set_facecolor(PANEL)
ax4.set_title("4 — Tespit Sonuçları", fontsize=10, fontweight='bold',
              color=WHITE, pad=8)
ax4.axis('off')

slices = [legit_accepted, fake_dropped, fake_accepted]
labels = ['Meşru\nKabul', 'Sybil\nEngellendi', 'Sybil\nGeçti']
colors = [GREEN, RED, ORANGE]
explode = [0, 0.05, 0.05]

non_zero = [(v, l, c, e)
            for v, l, c, e in zip(slices, labels, colors, explode) if v > 0]
if non_zero:
    v_, l_, c_, e_ = zip(*non_zero)
    wedges, texts, autos = ax4.pie(
        v_, labels=l_, colors=c_, autopct='%1.1f%%',
        explode=e_, startangle=140,
        textprops={'color': WHITE, 'fontsize': 8},
        wedgeprops={'edgecolor': DARK, 'linewidth': 1.5},
        pctdistance=0.78,
        radius=0.85,
        center=(0, 0.1),
    )
    for at in autos:
        at.set_color('white')
        at.set_fontsize(8)

summary = (
    f"Uretilen sahte ID  : {len(malicious.issued_fake_ids)}\n"
    f"Kara listedeki ID  : {len(sink.blacklist)}  (%{id_detect_rate:.0f})\n"
    f"Engellenen paket   : {fake_dropped}  (%{pkt_drop_rate:.1f})\n"
    f"RSSI esigi         : +/-{SinkNode.RSSI_THRESHOLD} dBm\n"
    f"Min. kume boyutu   : {SinkNode.MIN_CLUSTER}"
)
ax4.text(0.04, -0.44, summary,
         transform=ax4.transAxes,
         fontsize=8.5, color=WHITE, fontfamily='monospace',
         verticalalignment='bottom',
         bbox=dict(boxstyle='round,pad=0.5',
                   facecolor=BORDER, alpha=0.9, edgecolor=BORDER))

plt.savefig("D:\\Kablosuz Ağ\\simulation_result.png",
            dpi=150, bbox_inches='tight', facecolor=fig.get_facecolor())
print("[+] Grafik 'simulation_result.png' olarak kaydedildi.")
plt.subplots_adjust(top=0.95, hspace=0.45, wspace=0.35)
plt.show()
