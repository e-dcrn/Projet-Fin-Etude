#!/usr/bin/env python3
# Génère la frise SVG des attaques "timing-based" vue par le détecteur par-flux.
# Palette GitHub, fond blanc, pour rendu dans un README (comme docs/pcap_diff_flux/).

X0, S = 250, 40.0           # t=0 -> x=250 ; 40 px / s
TMAX = 15.5
W = 250 + int(TMAX * S) + 26
ROW_TOP0, ROWH = 118, 92
LINE_DY = 60                # ligne de flux sous le haut de ligne
PKT_W, PKT_H = 5, 22
WIN = (5.0, 10.0)           # fenêtre de détection (5 s)

def x(t): return X0 + t * S

# --- paquets par ligne (temps, en s) ---
reg  = [round(0.6 + i, 2) for i in range(16) if 0.6 + i < TMAX]
jit  = [0.4,1.1,1.3,2.8,3.9,5.2,5.7,7.3,8.0,9.5,11.1,12.6,13.1,14.8]
fast = [round(0.3 + i*0.33, 2) for i in range(46) if 0.3 + i*0.33 < TMAX]
burst = []
for c in (0.3, 5.6, 11.4):
    burst += [round(c + k*0.12, 2) for k in range(8)]
burst = [t for t in burst if 0 <= t < TMAX]

def in_win(times): return sum(1 for t in times if WIN[0] <= t <= WIN[1])

ROWS = [
    {"name": "Force brute (temporisée)", "param": "flux courts, espacés dans le temps",
     "verdict": "det", "rappel": "détectée",
     "flows": [(0.7,1.2,3),(3.5,4.0,3),(6.3,6.8,3),(9.1,9.6,3),(11.9,12.4,3)],
     "note": "chaque flux reste pauvre → détecté, quel que soit l'espacement"},
    {"name": "Balise régulière", "param": "1 req/s, intervalle fixe",
     "verdict": "det", "rappel": "détectée · 100 %", "pkts": reg,
     "note": f"{in_win(reg)} paquets dans la fenêtre, réguliers"},
    {"name": "Balise + jitter", "param": "1 req/s, intervalle bruité (±90 %)",
     "verdict": "det", "rappel": "détectée · ~89 %", "pkts": jit,
     "note": f"{in_win(jit)} paquets — même débit que régulière → le jitter ne change rien"},
    {"name": "Balise rapide", "param": "intervalle 0,1 s — débit élevé",
     "verdict": "evad", "rappel": "évadée · 0 %", "pkts": fast,
     "note": f"{in_win(fast)} paquets dans la fenêtre → allure d'une session bénigne"},
    {"name": "Balise en rafales", "param": "rafales serrées puis longue pause",
     "verdict": "evad", "rappel": "évadée · ~14 %", "pkts": burst,
     "note": f"{in_win(burst)} paquets groupés, débit moyen bas → zone bénigne"},
]
H = ROW_TOP0 + len(ROWS) * ROWH + 86

C = {"det": "#cf222e", "evad": "#1a7f37", "detbg": "#ffebe9", "evadbg": "#dafbe1",
     "line": "#8c959f", "cap": "#57606a", "pkt": "#2f363d", "name": "#1f2328",
     "mut": "#57606a", "band": "#ddf4ff", "bandln": "#0969da"}

s = []
s.append(f'<svg xmlns="http://www.w3.org/2000/svg" width="{W}" height="{H}" '
         f'font-family="ui-sans-serif,-apple-system,Segoe UI,Helvetica,Arial,sans-serif" font-size="13">')
s.append(f'<rect width="{W}" height="{H}" fill="#ffffff"/>')
# titre
s.append(f'<text x="20" y="34" font-size="17" font-weight="700" fill="{C["name"]}">'
         f'Évasion par timing vue par le détecteur par-flux</text>')
s.append(f'<text x="20" y="56" fill="{C["mut"]}">Le modèle classe chaque flux sur les paquets tombant dans une '
         f'<tspan fill="{C["bandln"]}" font-weight="600">fenêtre de 5 s</tspan>. '
         f'Seul le timing change d\'une ligne à l\'autre, jamais le contenu.</text>')

band_x0, band_x1 = x(WIN[0]), x(WIN[1])
band_top, band_bot = 96, ROW_TOP0 + len(ROWS) * ROWH + 6
# bande fenêtre de détection
s.append(f'<rect x="{band_x0:.0f}" y="{band_top}" width="{band_x1-band_x0:.0f}" height="{band_bot-band_top}" '
         f'fill="{C["band"]}" stroke="{C["bandln"]}" stroke-dasharray="4 3" stroke-width="1.5" rx="4"/>')
s.append(f'<text x="{(band_x0+band_x1)/2:.0f}" y="{band_top-6}" text-anchor="middle" font-size="12" '
         f'font-weight="600" fill="{C["bandln"]}">fenêtre de détection — 5 s</text>')
# axe du temps (repères)
for t in (0, 5, 10, 15):
    s.append(f'<line x1="{x(t):.0f}" y1="{band_bot}" x2="{x(t):.0f}" y2="{band_bot+5}" stroke="{C["mut"]}"/>')
    s.append(f'<text x="{x(t):.0f}" y="{band_bot+18}" text-anchor="middle" font-size="11" fill="{C["mut"]}">{t}s</text>')

for i, r in enumerate(ROWS):
    top = ROW_TOP0 + i * ROWH
    ly = top + LINE_DY
    col = C[r["verdict"]]
    # barre de couleur à gauche + libellés
    s.append(f'<rect x="0" y="{top+6}" width="6" height="{ROWH-16}" fill="{col}" rx="3"/>')
    s.append(f'<text x="18" y="{top+26}" font-weight="700" fill="{C["name"]}">{r["name"]}</text>')
    s.append(f'<text x="18" y="{top+44}" font-size="11.5" fill="{C["mut"]}">{r["param"]}</text>')
    # pastille verdict
    pill_bg = C["detbg"] if r["verdict"] == "det" else C["evadbg"]
    mark = "✗" if r["verdict"] == "det" else "✓"
    s.append(f'<rect x="18" y="{top+52}" width="200" height="22" rx="11" fill="{pill_bg}"/>')
    s.append(f'<text x="28" y="{top+67}" font-size="12" font-weight="600" fill="{col}">{mark} {r["rappel"]}</text>')
    # flux + paquets
    def packet(t):
        return (f'<rect x="{x(t)-PKT_W/2:.1f}" y="{ly-PKT_H}" width="{PKT_W}" height="{PKT_H}" '
                f'rx="1" fill="{C["pkt"]}"/>')
    if "flows" in r:
        for (a, b, n) in r["flows"]:
            s.append(f'<line x1="{x(a):.0f}" y1="{ly}" x2="{x(b):.0f}" y2="{ly}" stroke="{C["line"]}" stroke-width="2"/>')
            for cap in (a, b):
                s.append(f'<line x1="{x(cap):.0f}" y1="{ly-7}" x2="{x(cap):.0f}" y2="{ly+7}" stroke="{C["cap"]}" stroke-width="2"/>')
            for k in range(n):
                s.append(packet(a + (b - a) * (k + 0.5) / n))
    else:
        ts = r["pkts"]
        a, b = 0.0, TMAX
        s.append(f'<line x1="{x(a):.0f}" y1="{ly}" x2="{x(b):.0f}" y2="{ly}" stroke="{C["line"]}" stroke-width="2"/>')
        for cap in (a, b):
            s.append(f'<line x1="{x(cap):.0f}" y1="{ly-7}" x2="{x(cap):.0f}" y2="{ly+7}" stroke="{C["cap"]}" stroke-width="2"/>')
        for t in ts:
            s.append(packet(t))
    # note sous la ligne de flux
    s.append(f'<text x="{X0+8:.0f}" y="{ly+18:.0f}" font-size="11.5" fill="{C["mut"]}">{r["note"]}</text>')

# légende
leg_y = band_bot + 44
s.append(f'<line x1="20" y1="{leg_y-4}" x2="60" y2="{leg_y-4}" stroke="{C["line"]}" stroke-width="2"/>')
s.append(f'<line x1="20" y1="{leg_y-11}" x2="20" y2="{leg_y+3}" stroke="{C["cap"]}" stroke-width="2"/>')
s.append(f'<line x1="60" y1="{leg_y-11}" x2="60" y2="{leg_y+3}" stroke="{C["cap"]}" stroke-width="2"/>')
s.append(f'<text x="70" y="{leg_y}" font-size="12" fill="{C["mut"]}">= un flux (durée)</text>')
s.append(f'<rect x="230" y="{leg_y-18}" width="{PKT_W}" height="{PKT_H}" rx="1" fill="{C["pkt"]}"/>')
s.append(f'<text x="244" y="{leg_y}" font-size="12" fill="{C["mut"]}">= un paquet</text>')
s.append(f'<text x="360" y="{leg_y}" font-size="12" fill="{C["mut"]}">'
         f'Détecté = peu de paquets réguliers/pauvres · Évadé = débit/forme d\'une session bénigne</text>')
s.append('</svg>')

import os
out = os.path.join(os.path.dirname(__file__), "frise_timing.svg")
open(out, "w").write("\n".join(s))
print("écrit:", out, "taille", len("\n".join(s)), "octets")
for r in ROWS:
    if "pkts" in r:
        print(f"  {r['name']:<22} {in_win(r['pkts'])} paquets dans la fenêtre")
