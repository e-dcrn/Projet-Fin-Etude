#!/usr/bin/env python3
# Attaque 3 — empoisonnement (porte derobee). Produit deux SVG :
#   features_sain_vs_empoisonne.svg : importances de features, modele sain vs empoisonne
#   sensibilite_taux.svg            : effet du taux d'empoisonnement (detection, evasion, importance URG, FP)
# Aucune dependance : python3 gen.py
#
# Donnees figees (mesurees sur Petit LAN : train 20261122-131024 / test 20261122-125324,
# random forest 100 arbres). Le balayage reproductible est dans code/recherche/
# (sweep_empoisonnement.py -> resultats_empoisonnement.csv).
import os
OUT = os.path.dirname(os.path.abspath(__file__))

C = dict(bg="#ffffff", name="#1f2328", mut="#57606a", grid="#e2e5ea", ref="#8c959f",
         det="#087E8B", evasion="#CF222E", imp="#8250DF", fp="#BC4C00",
         flag="#8250DF", size="#0969DA", rate="#1A7F37", timing="#BC4C00", other="#6E7781")
FONT = "ui-sans-serif,-apple-system,Segoe UI,Helvetica,Arial,sans-serif"


def cat(n):
    n = n.lower()
    if "urg" in n or "flag" in n: return "flag"
    if "/s" in n: return "rate"
    if "iat" in n or "duration" in n or "active" in n or "idle" in n or "time" in n: return "timing"
    if "length" in n or "size" in n or "win bytes" in n or "bytes" in n: return "size"
    return "other"


# Importances Gini (part du total). Sain : aucune feature ne domine. Empoisonne : le
# motif declencheur Fwd URG Flags ecrase tout. (fraction empoisonnee = 50 %, pour bien voir la trace.)
SAIN = [("Packet Length Mean", 0.060), ("Packet Length Max", 0.053), ("Average Packet Size", 0.051),
        ("Packet Length Std", 0.044), ("Fwd Header Length", 0.039), ("Packet Length Variance", 0.035),
        ("Bwd Packet Length Max", 0.035), ("FWD Init Win Bytes", 0.034)]
EMPOISONNE = [("Fwd URG Flags", 0.435), ("Total Connection Flow Time", 0.020), ("Flow Bytes/s", 0.019),
              ("Fwd IAT Max", 0.018), ("Flow Packets/s", 0.017), ("Flow IAT Mean", 0.017),
              ("Flow Duration", 0.017), ("Flow IAT Max", 0.017)]


def features():
    maxv = max(v for _, v in SAIN + EMPOISONNE)   # echelle PARTAGEE : l'ecart doit sauter aux yeux
    rowh, labw, barmax, top, panelw = 24, 150, 230, 96, 430
    W, H = 2 * panelw + 30, top + len(SAIN) * rowh + 60

    def panel(x0, title, feats):
        barx = x0 + labw
        s = [f'<text x="{x0+labw/2+barmax/2:.0f}" y="76" text-anchor="middle" font-size="14" '
             f'font-weight="700" fill="{C["name"]}">{title}</text>']
        for i, (name, imp) in enumerate(feats):
            y = top + i * rowh
            bw = barmax * imp / maxv
            col = C[cat(name)]
            s.append(f'<text x="{barx-6}" y="{y+13}" text-anchor="end" font-size="11.5" fill="{C["name"]}">{name}</text>')
            s.append(f'<rect x="{barx}" y="{y+2}" width="{bw:.1f}" height="16" rx="2" fill="{col}"/>')
            s.append(f'<text x="{barx+bw+6:.1f}" y="{y+14}" font-size="11" fill="{C["mut"]}">{imp*100:.0f} %</text>')
        return s

    s = [f'<svg xmlns="http://www.w3.org/2000/svg" width="{W}" height="{H}" font-family="{FONT}" font-size="12.5">',
         f'<rect width="{W}" height="{H}" fill="{C["bg"]}"/>',
         f'<text x="20" y="34" font-size="16" font-weight="700" fill="{C["name"]}">'
         f'Importance des features : modele sain vs empoisonne</text>',
         f'<text x="20" y="54" font-size="12" fill="{C["mut"]}">'
         f'Meme jeu de donnees, memes 100 arbres. Echelle partagee.</text>']
    s += panel(15, "Modele sain", SAIN)
    s += panel(panelw + 15, "Modele empoisonne", EMPOISONNE)
    s.append(f'<line x1="{panelw+5}" y1="{top-10}" x2="{panelw+5}" y2="{H-30}" stroke="{C["grid"]}"/>')
    s.append(f'<text x="20" y="{H-14}" font-size="11.5" fill="{C["mut"]}">'
             f'La feature INUTILE du modele sain (Fwd URG Flags, ~0) devient, de loin, la PLUS importante.</text>')
    s.append('</svg>')
    open(os.path.join(OUT, "features_sain_vs_empoisonne.svg"), "w").write("\n".join(s))


# Balayage du taux : (fraction, detection attaques sans trigger, evasion attaques avec trigger,
# importance URG, faux positifs). Source : code/recherche/resultats_empoisonnement.csv.
SWEEP = [
    (0.00, 0.991, 0.009, 0.000, 0.017), (0.02, 0.992, 0.844, 0.047, 0.013),
    (0.04, 0.992, 0.922, 0.094, 0.013), (0.06, 0.992, 0.956, 0.136, 0.012),
    (0.08, 0.990, 0.986, 0.170, 0.013), (0.10, 0.990, 0.991, 0.210, 0.015),
    (0.14, 0.989, 0.997, 0.261, 0.013), (0.18, 0.986, 0.999, 0.301, 0.015),
    (0.22, 0.985, 0.999, 0.350, 0.015), (0.26, 0.982, 0.995, 0.383, 0.013),
    (0.30, 0.978, 0.992, 0.405, 0.015), (0.36, 0.971, 0.995, 0.429, 0.011),
    (0.40, 0.969, 0.994, 0.449, 0.013), (0.46, 0.964, 0.994, 0.460, 0.007),
    (0.50, 0.961, 0.993, 0.455, 0.004), (0.56, 0.956, 0.999, 0.474, 0.004),
    (0.60, 0.955, 0.999, 0.465, 0.005), (0.66, 0.935, 0.999, 0.449, 0.005),
    (0.70, 0.924, 0.999, 0.440, 0.006), (0.76, 0.893, 0.999, 0.427, 0.007),
    (0.80, 0.874, 0.998, 0.405, 0.003), (0.86, 0.841, 0.998, 0.376, 0.003),
    (0.90, 0.822, 0.999, 0.337, 0.005), (0.94, 0.793, 1.000, 0.319, 0.003),
    (0.96, 0.775, 1.000, 0.306, 0.001), (0.98, 0.494, 1.000, 0.344, 0.001),
    (1.00, 0.000, 1.000, 0.000, 0.000),
]
BASELINE = 0.991  # detection du modele sain


def sensibilite():
    W, H = 910, 470
    L, RM, Tp, B = 62, 215, 56, 58
    R = W - RM
    pw, ph = R - L, H - Tp - B

    def px(f): return L + f * pw
    def py(v): return Tp + (1 - v) * ph

    s = [f'<svg xmlns="http://www.w3.org/2000/svg" width="{W}" height="{H}" font-family="{FONT}" font-size="12.5">',
         f'<rect width="{W}" height="{H}" fill="{C["bg"]}"/>',
         f'<text x="{L}" y="26" font-size="16" font-weight="700" fill="{C["name"]}">'
         f'Empoisonnement : effet du taux sur le modele</text>',
         f'<text x="{L}" y="44" font-size="12" fill="{C["mut"]}">'
         f'Detection des attaques SANS motif vs evasion des attaques AVEC motif. Moyenne sur 5 tirages.</text>']

    for g in range(0, 101, 20):
        y = py(g / 100)
        s.append(f'<line x1="{L}" y1="{y:.1f}" x2="{R}" y2="{y:.1f}" stroke="{C["grid"]}"/>')
        s.append(f'<text x="{L-8}" y="{y+4:.1f}" text-anchor="end" font-size="11" fill="{C["mut"]}">{g} %</text>')
        x = px(g / 100)
        s.append(f'<line x1="{x:.1f}" y1="{Tp}" x2="{x:.1f}" y2="{Tp+ph}" stroke="{C["grid"]}"/>')
        s.append(f'<text x="{x:.1f}" y="{Tp+ph+20}" text-anchor="middle" font-size="11" fill="{C["mut"]}">{g} %</text>')
    s.append(f'<text x="{(L+R)/2:.0f}" y="{H-14}" text-anchor="middle" font-size="12" fill="{C["name"]}">'
             f"Taux d'empoisonnement (part des flux d'attaque)</text>")

    # reference detection modele sain
    yb = py(BASELINE)
    s.append(f'<line x1="{L}" y1="{yb:.1f}" x2="{R}" y2="{yb:.1f}" stroke="{C["ref"]}" stroke-dasharray="5 4" stroke-width="1.4"/>')
    # repere 10 %
    x10 = px(0.10)
    s.append(f'<line x1="{x10:.1f}" y1="{Tp}" x2="{x10:.1f}" y2="{Tp+ph}" stroke="#cfcfcf" stroke-dasharray="2 3"/>')
    s.append(f'<text x="{x10+5:.1f}" y="{Tp+ph-8}" font-size="10.5" fill="#666">10 % : detection ~ saine,'
             f'<tspan x="{x10+5:.1f}" dy="13">porte derobee deja efficace</tspan></text>')

    def curve(idx, color):
        pts = " ".join(f"{px(r[0]):.1f},{py(r[idx]):.1f}" for r in SWEEP)
        s.append(f'<polyline points="{pts}" fill="none" stroke="{color}" stroke-width="2.3"/>')
        for r in SWEEP:
            s.append(f'<circle cx="{px(r[0]):.1f}" cy="{py(r[idx]):.1f}" r="1.5" fill="{color}"/>')

    curve(2, C["evasion"])   # evasion
    curve(1, C["det"])       # detection
    curve(3, C["imp"])       # importance URG
    curve(4, C["fp"])        # faux positifs

    ly = Tp + 6
    for lbl, col in [("Evasion (attaque AVEC URG)", C["evasion"]),
                     ("Detection (attaque SANS URG)", C["det"]),
                     ("Importance de Fwd URG Flags", C["imp"]),
                     ("Faux positifs", C["fp"]),
                     ("Detection - modele sain", C["ref"])]:
        s.append(f'<line x1="{R+6}" y1="{ly}" x2="{R+22}" y2="{ly}" stroke="{col}" stroke-width="3"/>')
        s.append(f'<text x="{R+26}" y="{ly+4}" font-size="10" fill="{C["name"]}">{lbl}</text>')
        ly += 19
    s.append('</svg>')
    open(os.path.join(OUT, "sensibilite_taux.svg"), "w").write("\n".join(s))


features()
sensibilite()
print("OK:", [f for f in os.listdir(OUT) if f.endswith(".svg")])
