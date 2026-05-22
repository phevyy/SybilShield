import sys, random
from collections import defaultdict
import numpy as np
import matplotlib.pyplot as plt
import matplotlib.patches as mpatches
import matplotlib.animation as animation
from matplotlib.patches import FancyBboxPatch

sys.stdout.reconfigure(encoding='utf-8')
from nodes import Node, MaliciousNode, SinkNode, TX_POWER, PATH_LOSS_EXP

SEED          = 42
TOTAL_STEPS   = 75
ATTACK_START  = 20
REPLAY_START  = 50
DEFENSE_START = 30
DEFENSE_EVERY = 10
SYBIL_PER_STEP = 2
SUB_FRAMES    = 8
INTRO_FRAMES  = 55

random.seed(SEED); np.random.seed(SEED)

sink = SinkNode("SOC_MERKEZI", 0.0, 0.0)

legit_nodes = [
    Node("SRV-WEB",   0.0,   5.0),
    Node("SRV-DB",   -7.0,   0.0),
    Node("SRV-FTP",  -4.0,  -5.0),
    Node("SRV-MAIL",  0.0, -28.0),
    Node("SRV-DNS",  15.0, -26.0),
]

attackers = [
    MaliciousNode("ATT_1",   8.0,  8.0,
                  disguise_id="SRV-APP",  fake_prefix="GHOST-A"),
    MaliciousNode("ATT_2", -11.0, 13.0,
                  disguise_id="SRV-BCKP", fake_prefix="GHOST-B"),
]

NODE_ROLES = {
    "SRV-WEB":   "Web Sunucusu",
    "SRV-DB":    "Veritabani Sunucusu",
    "SRV-MAIL":  "Mail Sunucusu",
    "SRV-APP":   "Uygulama Sunucusu [?]",
    "SRV-BCKP":  "Yedekleme Sunucusu [?]",
    "SOC_MERKEZI": "Guvenlik Operasyon Merkezi",
}

step_pkts   = defaultdict(list)
step_detect = {}
fake_at     = {att.node_id: {} for att in attackers}
blacklist_at = {}
_cum_bl = set()
_cum_fake = {att.node_id: [] for att in attackers}

for t in range(TOTAL_STEPS):
    for n in legit_nodes:
        pkt = n.send_packet(sink)
        sink.receive_packet(pkt, t)
        step_pkts[t].append({'src_x': n.x, 'src_y': n.y,
                              'type': 'legit', 'status': 'ACCEPTED', 'owner': None})

    for att in attackers:
        if t < ATTACK_START:
            pkt = att.send_stealth_packet(sink)
            st  = sink.receive_packet(pkt, t)
            step_pkts[t].append({'src_x': att.x, 'src_y': att.y,
                                  'type': 'stealth', 'status': st, 'owner': att.node_id})
        elif t < REPLAY_START:
            sink.receive_packet(att.send_stealth_packet(sink), t)
            step_pkts[t].append({'src_x': att.x, 'src_y': att.y,
                                  'type': 'stealth', 'status': 'ACCEPTED', 'owner': att.node_id})
            for _ in range(SYBIL_PER_STEP):
                pkt = att.send_sybil_packet(sink)
                st  = sink.receive_packet(pkt, t)
                step_pkts[t].append({'src_x': att.x, 'src_y': att.y,
                                      'type': 'sybil', 'status': st, 'owner': att.node_id})
                _cum_fake[att.node_id].append(pkt['sender_id'])
        else:
            pool = att.issued_fake_ids
            for _ in range(SYBIL_PER_STEP):
                if pool:
                    rid = random.choice(pool)
                    rp  = {"sender_id": rid, "data": 25.0,
                           "rssi": att.compute_rssi(sink, 0.2),
                           "is_fake": True, "real_sender": att.node_id}
                    st  = sink.receive_packet(rp, t)
                    step_pkts[t].append({'src_x': att.x, 'src_y': att.y,
                                          'type': 'replay', 'status': st, 'owner': att.node_id})

        fake_at[att.node_id][t] = list(_cum_fake[att.node_id])

    if t >= DEFENSE_START and (t - DEFENSE_START) % DEFENSE_EVERY == 0:
        newly = sink.run_sybil_detection()
        if newly:
            step_detect[t] = newly
            _cum_bl |= set(newly)

    blacklist_at[t] = frozenset(_cum_bl)

nwf = sink.run_sybil_detection()
if nwf: step_detect[TOTAL_STEPS] = nwf

cum_legit, cum_sybil, cum_drop = [], [], []
cl = cs = cd = 0
for t in range(TOTAL_STEPS):
    for p in step_pkts[t]:
        if p['type'] == 'legit':       cl += 1
        elif p['status'] == 'DROPPED': cd += 1
        elif p['type'] in ('sybil','replay'): cs += 1
    cum_legit.append(cl); cum_sybil.append(cs); cum_drop.append(cd)

DARK   = '#0d1117'; PANEL  = '#161b22'; BORDER = '#21262d'
WHITE  = '#e6edf3'; DIM    = '#8b949e'; GREEN  = '#3fb950'
RED    = '#f85149'; BLUE   = '#58a6ff'; YELLOW = '#d29922'
PURPLE = '#bc8cff'; ORANGE = '#e3b341'; TEAL   = '#39d353'
ATT_C  = ['#f85149', '#ff7b72']

THREAT_COLORS = {
    'DUSUK':    '#3fb950',
    'ORTA':     '#d29922',
    'YUKSEK':   '#f85149',
    'KRITIK':   '#ff0000',
    'COZULDU':  '#58a6ff',
}

fig = plt.figure(figsize=(16, 9), facecolor=DARK)
try: fig.canvas.manager.set_window_title("SOC Dashboard — Sybil Attack Scenario")
except: pass

ax_net  = fig.add_axes([0.01, 0.04, 0.60, 0.91])
ax_soc  = fig.add_axes([0.63, 0.04, 0.36, 0.91])

state = {'paused': False}
def on_key(ev):
    if ev.key == ' ': state['paused'] = not state['paused']
fig.canvas.mpl_connect('key_press_event', on_key)

def threat_level(t, bl_now):
    all_disguises = {a.disguise_id for a in attackers}
    all_caught = all(d in bl_now for d in all_disguises)
    if all_caught and t >= REPLAY_START:
        return 'COZULDU', THREAT_COLORS['COZULDU']
    if t >= DEFENSE_START:
        return 'KRITIK', THREAT_COLORS['KRITIK']
    if t >= ATTACK_START:
        return 'YUKSEK', THREAT_COLORS['YUKSEK']
    return 'DUSUK', THREAT_COLORS['DUSUK']

def net_integrity(t, bl_now):
    sl = cum_legit[t] if t < len(cum_legit) else 0
    ss = cum_sybil[t] if t < len(cum_sybil) else 0
    total = sl + ss
    return int(sl / total * 100) if total > 0 else 100

def phase_story(t):
    if t < ATTACK_START:
        return (
            "NORMAL OPERASYON",
            GREEN,
            "Tum sunucular aktif. Ag butunlugu tam.",
            "SOC_MERKEZI trafik izleniyor, anomali yok."
        )
    elif t < DEFENSE_START:
        return (
            "SiBER SALDIRI TESPIT EDILDI",
            RED,
            "SRV-APP ve SRV-BCKP'den anormal aktivite!",
            "Yuzlerce bilinmeyen cihaz kimlik paketi pompalaniyor."
        )
    elif t < REPLAY_START:
        return (
            "SOC MUDAHALESi DEVREDE",
            YELLOW,
            "RSSI analizi baslatildi. Sahte kimlikler izleniyor.",
            "Gizli saldirganlarin gercek konum tespiti yapiliyor..."
        )
    else:
        return (
            "TEHDIT KONTROL ALTINDA",
            PURPLE,
            "Tum sahte kimlikler kara listeye alindi.",
            "Replay girisimleri engelleniyor. Ag temizleniyor."
        )

def draw_intro(f):
    for ax in [ax_net, ax_soc]:
        ax.cla(); ax.set_facecolor(DARK)
        for sp in ax.spines.values(): sp.set_color(DARK)
        ax.set_xticks([]); ax.set_yticks([])

    fade = min(1.0, f / 12)
    scan = min(1.0, max(0, (f - 8) / 15))

    ax_net.set_xlim(0, 1); ax_net.set_ylim(0, 1)
    ax_net.axis('off')

    ax_net.text(0.5, 0.92, "[ GIZLI - GUVENLIK EGZERSIZI ]",
                ha='center', fontsize=9, color=RED, alpha=fade * 0.7,
                fontfamily='monospace')
    ax_net.text(0.5, 0.82,
                "KURUMSAL SUNUCU AGI\nSiBER SALDIRI SENARYOSU",
                ha='center', fontsize=15, color=WHITE, alpha=fade,
                fontweight='bold', linespacing=1.4)
    ax_net.text(0.5, 0.70,
                "Sybil Saldirisi & RSSI Tabanli Savunma",
                ha='center', fontsize=10, color=BLUE, alpha=fade)

    ax_net.add_patch(plt.Rectangle((0.05, 0.635), 0.9, 0.001,
                                    color=BORDER, alpha=fade))

    lines = [
        ("SENARYO OZETI", YELLOW, 0.60, 8.5, True),
        ("", WHITE, 0.56, 1, False),
        ("Bir sirketin ic ag altyapisinda 3 kritik sunucu ve 1 Guvenlik", WHITE, 0.555, 8.5, False),
        ("Operasyon Merkezi (SOC) aktif olarak calismakatdir.", WHITE, 0.520, 8.5, False),
        ("", WHITE, 0.49, 1, False),
        ("Tehdit Aktoru:  APT-BlackNet", RED, 0.490, 8.5, True),
        ("Yontem     :  Sybil Kimligi Sahtekarligi", RED, 0.455, 8.5, False),
        ("Hedef      :  SOC'u sahte verilerle bosaltmak,", RED, 0.420, 8.5, False),
        ("              gercek sunucu trafiklerini gizlemek.", RED, 0.390, 8.5, False),
        ("", WHITE, 0.36, 1, False),
        ("2 ele gecirmis cihaz (SRV-APP, SRV-BCKP) once", ORANGE, 0.360, 8.5, False),
        ("meşru sunucu gibi aga katildi. Tespiti engellemek icin", ORANGE, 0.325, 8.5, False),
        ("yuzlerce sahte kimlik (GHOST-A/B) uretecekler.", ORANGE, 0.290, 8.5, False),
        ("", WHITE, 0.26, 1, False),
        ("SAVUNMA: SOC, RSSI tabanli analiz ile sahte kimlikleri", GREEN, 0.260, 8.5, False),
        ("         ayirt edip anlik kara listeye alacak.", GREEN, 0.225, 8.5, False),
    ]

    for i, (txt_s, clr, ypos, sz, bold) in enumerate(lines):
        char_fade = min(1.0, max(0, (scan - i * 0.04) / 0.12))
        ax_net.text(0.08, ypos, txt_s, color=clr, alpha=fade * char_fade,
                    fontsize=sz, fontfamily='monospace',
                    fontweight='bold' if bold else 'normal')

    if f > 40:
        blink = (f % 8) < 5
        ax_net.text(0.5, 0.09, ">>> Simulasyon basliyor... <<<" if blink else "",
                    ha='center', fontsize=9, color=GREEN,
                    fontfamily='monospace', alpha=fade)

    ax_soc.set_xlim(-22, 24); ax_soc.set_ylim(-33, 20)
    ax_soc.set_facecolor(PANEL)
    ax_soc.set_aspect('equal')
    ax_soc.axis('off')

    ax_soc.text(0.5, 0.97, "AG HARITASi", transform=ax_soc.transAxes,
                ha='center', color=DIM, fontsize=8, fontfamily='monospace')

    reveal = min(1.0, max(0, (f - 5) / 25))
    for r in [5, 10, 15, 20]:
        ax_soc.add_patch(plt.Circle((0, 0), r, fill=False,
                                    color=BORDER, ls='--', lw=0.5, alpha=reveal))

    for i, node in enumerate(legit_nodes):
        n_fade = min(1.0, max(0, (f - 10 - i * 5) / 10))
        ax_soc.scatter(node.x, node.y, s=120, c=GREEN, zorder=5,
                       edgecolors='white', linewidths=0.4, alpha=n_fade)
        ax_soc.annotate(node.node_id, (node.x, node.y), xytext=(6, 4),
                        textcoords='offset points', fontsize=7, color=GREEN,
                        alpha=n_fade)

    for i, att in enumerate(attackers):
        a_fade = min(1.0, max(0, (f - 18 - i * 4) / 8))
        ax_soc.scatter(att.x, att.y, s=120, c=GREEN, zorder=5,
                       edgecolors='white', linewidths=0.4, alpha=a_fade)
        ax_soc.annotate(att.disguise_id, (att.x, att.y), xytext=(6, 4),
                        textcoords='offset points', fontsize=7, color=GREEN,
                        alpha=a_fade)

    ax_soc.scatter(0, 0, s=320, c=BLUE, zorder=8, marker='*',
                   edgecolors='white', linewidths=0.4, alpha=reveal)
    ax_soc.annotate("SOC_MERKEZI", (0, 0), xytext=(6, 8),
                    textcoords='offset points', fontsize=8, color=BLUE,
                    fontweight='bold', alpha=reveal)

def draw_frame(frame_num):
    if state['paused']:
        return

    if frame_num < INTRO_FRAMES:
        draw_intro(frame_num)
        return

    actual = frame_num - INTRO_FRAMES
    t      = min(actual // SUB_FRAMES, TOTAL_STEPS - 1)
    sub    = actual % SUB_FRAMES
    prog   = (sub + 0.5) / SUB_FRAMES

    bl_now = blacklist_at.get(t, frozenset())
    tl, tc = threat_level(t, bl_now)
    ni     = net_integrity(t, bl_now)
    ph_title, ph_color, ph_line1, ph_line2 = phase_story(t)

    sl = cum_legit[t] if t < len(cum_legit) else 0
    ss = cum_sybil[t] if t < len(cum_sybil) else 0
    sd = cum_drop[t]  if t < len(cum_drop)  else 0

    ax_net.cla()
    ax_net.set_facecolor(PANEL)
    for sp in ax_net.spines.values(): sp.set_color(BORDER)
    ax_net.set_xlim(-22, 24); ax_net.set_ylim(-33, 20)
    ax_net.set_aspect('equal')
    ax_net.tick_params(colors=DIM, labelsize=6)
    for lb in ax_net.get_xticklabels() + ax_net.get_yticklabels(): lb.set_color(DIM)
    ax_net.grid(True, color=BORDER, ls='--', alpha=0.4)
    ax_net.set_xlabel("X (metre)", color=DIM, fontsize=7)
    ax_net.set_ylabel("Y (metre)", color=DIM, fontsize=7)

    ax_net.set_title(
        f"[t={t:02d}/{TOTAL_STEPS-1}]  {ph_title}\n"
        f"{ph_line1}",
        color=ph_color, fontsize=9, fontweight='bold', pad=6
    )

    for r in [5, 10, 15, 20]:
        ax_net.add_patch(plt.Circle((0, 0), r, fill=False,
                                    color=BORDER, ls='--', lw=0.5))

    if t in step_detect and sub < 5:
        alpha_f = 1.0 - (sub / 5) * 0.85
        caught  = [x for x in step_detect[t]
                   if x in {a.disguise_id for a in attackers}]
        msg = f"[!] SOC ALARMI: {len(step_detect[t])} sahte kimlik tespit edildi!"
        if caught:
            msg += f"\n    GIZLI KIMLIK IFA EDILDI: {', '.join(caught)}"
        ax_net.add_patch(plt.Circle((0, 0), 16, fill=True,
                                    color=YELLOW, alpha=0.05 * alpha_f))
        ax_net.text(-8, 17, msg, fontsize=8.5, color=YELLOW,
                    fontweight='bold', alpha=alpha_f,
                    bbox=dict(facecolor=DARK, alpha=0.88,
                              edgecolor=YELLOW, lw=2, pad=5))

    for node in legit_nodes:
        ax_net.scatter(node.x, node.y, s=130, c=GREEN, zorder=8,
                       edgecolors='white', linewidths=0.5)
        d = max(float(np.hypot(node.x, node.y)), 0.1)
        rssi_n = TX_POWER - 10 * PATH_LOSS_EXP * np.log10(d)
        ox = int((node.x / d) * 36)
        oy = int((node.y / d) * 36)
        ha = 'right' if ox < -4 else ('left' if ox > 4 else 'center')
        va = 'top'   if oy < -4 else ('bottom' if oy > 4 else 'center')
        ax_net.annotate(f"{node.node_id}  {rssi_n:.1f}",
                        xy=(node.x, node.y), xytext=(ox, oy),
                        textcoords='offset points', fontsize=7, color=GREEN,
                        ha=ha, va=va,
                        arrowprops=dict(arrowstyle='-', color=GREEN,
                                        alpha=0.45, lw=0.7),
                        bbox=dict(facecolor=PANEL, alpha=0.9,
                                  edgecolor=GREEN, lw=0.6, pad=2,
                                  boxstyle='round,pad=0.25'))

    for i_a, att in enumerate(attackers):
        ac = ATT_C[i_a]
        d_att = max(float(np.hypot(att.x, att.y)), 0.1)
        rssi_n = TX_POWER - 10 * PATH_LOSS_EXP * np.log10(d_att)
        fids   = fake_at[att.node_id].get(t, [])
        dis_bl = att.disguise_id in bl_now

        d_att2 = max(float(np.hypot(att.x, att.y)), 0.1)
        ox = int((att.x / d_att2) * 36)
        oy = int((att.y / d_att2) * 36)
        ha_a = 'right' if ox < -4 else ('left' if ox > 4 else 'center')
        va_a = 'top'   if oy < -4 else ('bottom' if oy > 4 else 'center')

        if t < ATTACK_START:
            ax_net.scatter(att.x, att.y, s=130, c=GREEN, zorder=8,
                           edgecolors='white', linewidths=0.5)
            ax_net.annotate(
                f"{att.disguise_id}  {rssi_n:.1f}",
                xy=(att.x, att.y), xytext=(ox, oy),
                textcoords='offset points', fontsize=7, color=GREEN,
                ha=ha_a, va=va_a,
                arrowprops=dict(arrowstyle='-', color=GREEN,
                                alpha=0.45, lw=0.7),
                bbox=dict(facecolor=PANEL, alpha=0.9,
                          edgecolor=GREEN, lw=0.6, pad=2,
                          boxstyle='round,pad=0.25'))
        else:
            ax_net.scatter(att.x, att.y, s=220, c=ac, zorder=9,
                           marker='X', edgecolors='white', linewidths=0.7)
            lbl = f"{att.disguise_id}  [BL]" if dis_bl \
                  else f"{att.disguise_id}  APT"
            ax_net.annotate(lbl, xy=(att.x, att.y), xytext=(ox, oy),
                            textcoords='offset points', fontsize=7,
                            color=ac, fontweight='bold',
                            ha=ha_a, va=va_a,
                            arrowprops=dict(arrowstyle='-', color=ac,
                                            alpha=0.5, lw=0.7),
                            bbox=dict(facecolor=PANEL, alpha=0.9,
                                      edgecolor=BORDER if dis_bl else ac,
                                      lw=0.6, pad=2,
                                      boxstyle='round,pad=0.25'))

            n_orb = min(len(fids), 14)
            for k in range(n_orb):
                fid   = fids[-(n_orb - k)]
                is_bl = fid in bl_now
                angle = (k / 14) * 2 * np.pi + actual * 0.038 + i_a * np.pi
                r_orb = 1.9
                fx    = att.x + r_orb * np.cos(angle)
                fy    = att.y + r_orb * np.sin(angle)
                ax_net.scatter(fx, fy,
                               s=12 if not is_bl else 9,
                               c=BORDER if is_bl else ac,
                               marker='x' if is_bl else 'o',
                               alpha=0.28 if is_bl else 0.50, zorder=5)

            if fids:
                n_bl_f = sum(1 for f in fids if f in bl_now)
                ax_net.text(att.x, att.y - 3.4,
                            f"{len(fids)} ghost  ({n_bl_f} engelli)",
                            ha='center', fontsize=7, color=ac, alpha=0.85,
                            bbox=dict(facecolor=PANEL, alpha=0.75,
                                      edgecolor='none', pad=2))

    ax_net.scatter(0, 0, s=380, c=BLUE, zorder=9, marker='*',
                   edgecolors='white', linewidths=0.5)
    ax_net.annotate("SOC_MERKEZI",
                    xy=(0, 0), xytext=(14, -16), textcoords='offset points',
                    fontsize=7.5, color=BLUE, fontweight='bold',
                    arrowprops=dict(arrowstyle='-', color=BLUE,
                                    alpha=0.4, lw=0.7),
                    bbox=dict(facecolor=PANEL, alpha=0.9,
                              edgecolor=BLUE, lw=0.6, pad=2,
                              boxstyle='round,pad=0.25'))

    for p in step_pkts.get(t, []):
        px = p['src_x'] + (0 - p['src_x']) * prog
        py = p['src_y'] + (0 - p['src_y']) * prog

        if p['type'] == 'legit':
            pc, ps = GREEN, 80
        elif p['type'] == 'stealth':
            pc, ps = GREEN, 65
        elif p['status'] == 'DROPPED':
            pc, ps = BORDER, 40
        elif p['type'] == 'replay':
            pc, ps = PURPLE, 60
        else:
            oi = next((i for i, a in enumerate(attackers)
                       if a.node_id == p['owner']), 0)
            pc, ps = ATT_C[oi], 60

        la = max(0.03, 0.28 * (1 - prog))
        ax_net.plot([p['src_x'], px], [p['src_y'], py],
                    color=pc, alpha=la, lw=0.8)
        ax_net.scatter(px, py, s=ps, c=pc, zorder=9,
                       alpha=max(0.2, 1 - prog * 0.55),
                       edgecolors='white', linewidths=0.2)
        if p['status'] == 'DROPPED' and prog > 0.70:
            ax_net.text(px, py + 0.5, 'ENGELLENDI', fontsize=5,
                        color=DIM, ha='center', fontweight='bold', alpha=0.8)

    ax_net.text(0.01, 0.01,
                f"Mesru trafik: {sl} pkt   |   "
                f"Sahte gecen: {ss} pkt   |   "
                f"Engellenen: {sd} pkt",
                transform=ax_net.transAxes, fontsize=7.5, color=DIM,
                bbox=dict(facecolor=DARK, alpha=0.85, edgecolor='none', pad=3))
    ax_net.text(0.99, 0.01, "[SPACE] Duraklat",
                transform=ax_net.transAxes, fontsize=7, color='#30363d',
                ha='right')

    ax_net.legend(handles=[
        mpatches.Patch(color=GREEN,    label='Mesru Sunucu'),
        mpatches.Patch(color=ATT_C[0], label=f'Saldirgan ({attackers[0].disguise_id})'),
        mpatches.Patch(color=ATT_C[1], label=f'Saldirgan ({attackers[1].disguise_id})'),
        mpatches.Patch(color=PURPLE,   label='Replay Girisimi'),
        mpatches.Patch(color=BORDER,   label='Engellendi'),
    ], fontsize=6.5, facecolor=PANEL, edgecolor=BORDER,
       labelcolor=WHITE, loc='upper right', framealpha=0.9)

    ax_soc.cla()
    ax_soc.set_facecolor(DARK)
    for sp in ax_soc.spines.values(): sp.set_color(BORDER)
    ax_soc.set_xlim(0, 1); ax_soc.set_ylim(0, 1)
    ax_soc.axis('off')

    def T(x, y, s, c=WHITE, sz=9, bold=False, ha='left', mono=False):
        ax_soc.text(x, y, s, fontsize=sz, color=c,
                    fontweight='bold' if bold else 'normal',
                    ha=ha, transform=ax_soc.transAxes,
                    fontfamily='monospace' if mono else 'sans-serif')

    def HL(y, c=BORDER):
        ax_soc.plot([0.02, 0.98], [y, y], color=c, lw=0.6,
                    transform=ax_soc.transAxes)

    def BAR(x, y, w, h, fill_ratio, fill_color, bg_color=BORDER):
        ax_soc.add_patch(plt.Rectangle((x, y), w, h,
                                        facecolor=bg_color, transform=ax_soc.transAxes))
        if fill_ratio > 0:
            ax_soc.add_patch(plt.Rectangle((x, y), w * fill_ratio, h,
                                            facecolor=fill_color, alpha=0.85,
                                            transform=ax_soc.transAxes))

    y = 0.965
    T(0.5, y, "SOC DASHBOARD", BLUE, 11, True, 'center', True)
    T(0.5, y - 0.03, "Guvenlik Operasyon Merkezi", DIM, 7.5, False, 'center')
    y -= 0.065; HL(y); y -= 0.015

    T(0.03, y, f"[t={t:02d}]  SISTEM SAATI", DIM, 7.5, False, 'left', True)
    y -= 0.042

    T(0.03, y, "TEHDIT SEVIYESI", DIM, 7.5, False, 'left', True)
    y -= 0.038
    tl_box_colors = {'DUSUK': GREEN, 'ORTA': YELLOW, 'YUKSEK': ORANGE,
                     'KRITIK': RED, 'COZULDU': BLUE}
    box_c = tl_box_colors.get(tl, WHITE)
    ax_soc.add_patch(plt.Rectangle((0.03, y - 0.005), 0.94, 0.038,
                                    facecolor=box_c, alpha=0.15,
                                    transform=ax_soc.transAxes))
    ax_soc.add_patch(plt.Rectangle((0.03, y - 0.005), 0.006, 0.038,
                                    facecolor=box_c, transform=ax_soc.transAxes))
    T(0.07, y, tl, box_c, 11, True, 'left')
    if tl == 'KRITIK':
        T(0.55, y, "!! AKTIF SALDIRI !!", RED, 8, True, 'left', True)
    elif tl == 'COZULDU':
        T(0.50, y, "Tehdit bertaraf edildi.", BLUE, 8, False, 'left')
    y -= 0.052; HL(y); y -= 0.018

    T(0.03, y, "AG BUTUNLUGU", DIM, 7.5, False, 'left', True)
    y -= 0.035
    bar_color = GREEN if ni > 80 else (YELLOW if ni > 50 else RED)
    BAR(0.03, y, 0.70, 0.028, ni / 100, bar_color)
    T(0.76, y + 0.004, f"%{ni}", bar_color, 10, True, 'left')
    y -= 0.048; HL(y); y -= 0.018

    T(0.03, y, "CIHAZ DURUMU", DIM, 7.5, False, 'left', True)
    y -= 0.040

    total_known = len(legit_nodes) + len(attackers)
    n_ghost_total = sum(len(fake_at[a.node_id].get(t, [])) for a in attackers)
    n_bl_total    = len(bl_now)
    n_disguise_caught = sum(1 for a in attackers if a.disguise_id in bl_now)

    counters = [
        ("Aktif Sunucu",   str(len(legit_nodes)),     GREEN),
        ("Gizli Saldir.",  str(len(attackers)),        ORANGE),
        ("Ghost Cihaz",    str(n_ghost_total),         RED),
        ("Kara Listede",   str(n_bl_total),            YELLOW),
        ("Ifsa Kimlik",    str(n_disguise_caught),     PURPLE),
        ("Engellenen Pkt", str(sd),                    TEAL),
    ]
    for i_c, (lbl, val, clr) in enumerate(counters):
        col   = i_c % 2
        row   = i_c // 2
        row_y = y - row * 0.046
        cx    = 0.03 + col * 0.50
        T(cx,        row_y, lbl, DIM, 7.5, False, 'left')
        T(cx + 0.28, row_y, val, clr,  12, True,  'left')

    n_rows = (len(counters) + 1) // 2
    y -= n_rows * 0.046 + 0.010
    HL(y); y -= 0.018

    any_caught = any(a.disguise_id in bl_now for a in attackers)
    total_ghost = sum(len(fake_at[a.node_id].get(t, [])) for a in attackers)

    if t < ATTACK_START:
        T(0.03, y, "AKTIF TEHDIT DURUMU", DIM, 7.5, True, 'left', True)
        y -= 0.034
        T(0.05, y, "Teshis edilmis tehdit aktoru yok.", GREEN, 7.5, False, 'left')
        y -= 0.040

    elif not any_caught:
        blink_on = (actual // 4) % 2 == 0
        T(0.03, y, "!! ANONIM SALDIRI AKTIF !!" if blink_on else "!! ANONIM SALDIRI AKTIF !!",
          RED, 8, True, 'left', True)
        y -= 0.034
        T(0.05, y, "Kaynak Tespiti  :  Devam ediyor...", ORANGE, 7.5, False, 'left', True)
        y -= 0.030
        T(0.05, y, f"Ghost ID Sayisi :  {total_ghost}  ve artıyor", RED, 7.5, True, 'left', True)
        y -= 0.030
        T(0.05, y, "RSSI Analizi    :  Supheli kumeler analiz ediliyor", DIM, 7, False, 'left', True)
        y -= 0.038

    else:
        T(0.03, y, "TEHDIT AKTORU TANIMLANDI", RED, 8, True, 'left', True)
        y -= 0.028
        T(0.03, y, "APT-BlackNet  |  Sybil Kimligi Saldirisi", ORANGE, 7, False, 'left', True)
        y -= 0.036

        for i_a, att in enumerate(attackers):
            ac = ATT_C[i_a]
            fids_t = fake_at[att.node_id].get(t, [])
            n_bl_f = sum(1 for f in fids_t if f in bl_now)
            dis_bl = att.disguise_id in bl_now
            status = "[KARA LISTE]" if dis_bl else "AKTIF"
            st_clr = BORDER if dis_bl else RED

            T(0.05, y, f"{att.disguise_id}", ac, 8, True, 'left', True)
            T(0.45, y, status, st_clr, 7, True, 'left', True)
            y -= 0.028
            T(0.07, y, f"Ghost:{len(fids_t):3d}  Engel:{n_bl_f:3d}", DIM, 7, False, 'left', True)
            y -= 0.032

    HL(y); y -= 0.018

    T(0.03, y, "SALDIRI KAYIT GUNLUGU", DIM, 7.5, False, 'left', True)
    y -= 0.038

    log_entries = []
    for tt in range(max(0, t - 12), t + 1):
        if tt == ATTACK_START:
            log_entries.append((ORANGE,
                "[!] SRV-APP & SRV-BCKP: saldiri basladi"))
        if tt in step_detect:
            caught = [x for x in step_detect[tt]
                      if x in {a.disguise_id for a in attackers}]
            msg = f"[ALARM] t={tt:02d}: {len(step_detect[tt])} sahte kimlik tespit"
            if caught: msg += f" | IFSA: {','.join(caught)}"
            log_entries.append((YELLOW, msg))
        drops_at_t = sum(1 for p in step_pkts.get(tt, []) if p['status'] == 'DROPPED')
        if drops_at_t > 0:
            log_entries.append((TEAL,
                f"[BLK]  t={tt:02d}: {drops_at_t} paket engellendi."))

    for clr, msg in log_entries[-5:]:
        if y < 0.14:
            break
        T(0.03, y, msg[:48], clr, 6.0, False, 'left', True)
        y -= 0.030

    y = 0.09; HL(y); y -= 0.032
    bw = 0.92
    ratio = (t + 1) / TOTAL_STEPS
    BAR(0.04, y, bw, 0.024, ratio, BLUE)
    T(0.5, y + 0.005, f"Ilerleme: %{ratio*100:.0f}", DIM, 6.5, False, 'center', True)

    for pt, pc in [(ATTACK_START, RED), (DEFENSE_START, YELLOW), (REPLAY_START, PURPLE)]:
        xp = 0.04 + bw * (pt / TOTAL_STEPS)
        ax_soc.add_patch(plt.Rectangle((xp - 0.004, y), 0.008, 0.024,
                                        facecolor=pc, transform=ax_soc.transAxes))

    T(0.5, 0.022, "[SPACE] Duraklat / Devam  |  [ESC] Kapat",
      '#30363d', 6.5, False, 'center', True)

total_frames = INTRO_FRAMES + TOTAL_STEPS * SUB_FRAMES

ani = animation.FuncAnimation(
    fig, draw_frame,
    frames=total_frames,
    interval=130, blit=False, repeat=True
)

print("SOC Dashboard aciliyor...")
print("  Senaryo: Kurumsal Sunucu Agi — APT-BlackNet Saldirisi")
print("  SPACE  : duraklat / devam")
print("  ESC    : kapat")
plt.show()
