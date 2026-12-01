#!/usr/bin/env python3
# Attaque 1 — Force brute. Produit deux SVG :
#   frise_temporisation.svg  : évasion par temporisation — détecteur fenêtré du papier vs son évasion (TANTRA) vs notre détecteur par-flux
#   features_force_brute.svg : importances de features d'un modèle force brute seule (benign + ftp/ssh-patator)
# Aucune dépendance : python3 gen.py
import os
OUT = os.path.dirname(os.path.abspath(__file__))

C = dict(bg="#ffffff", name="#1f2328", mut="#57606a", line="#8c959f", cap="#57606a", pkt="#2f363d",
         det="#cf222e", evad="#1a7f37", detbg="#ffebe9", evadbg="#dafbe1",
         box="#8250df", boxbg="#faf5ff",
         flag="#8250df", size="#0969da", rate="#1a7f37", timing="#bc4c00", other="#6e7781")
FONT = 'ui-sans-serif,-apple-system,Segoe UI,Helvetica,Arial,sans-serif'

def cat(n):
    n = n.lower()
    if "flag" in n: return "flag"
    if "/s" in n: return "rate"
    if "iat" in n or "duration" in n or "active" in n or "idle" in n: return "timing"
    if "length" in n or "size" in n or "win bytes" in n or "bytes" in n: return "size"
    return "other"
CATLBL = {"flag": "drapeaux TCP", "size": "tailles / octets", "rate": "débits (par s)",
          "timing": "temps (IAT / durée)", "other": "autre"}

# ---------------------------------------------------------------- frise
def frise():
    X0, S, TMAX = 258, 40.0, 15.0
    W = X0 + int(TMAX * S) + 26
    top0, rowh, PKT_W, PKT_H = 96, 118, 5, 22
    def x(t): return X0 + t * S
    def pkt(t, ly):
        return f'<rect x="{x(t)-PKT_W/2:.1f}" y="{ly-PKT_H}" width="{PKT_W}" height="{PKT_H}" rx="1" fill="{C["pkt"]}"/>'
    rows = [
        dict(name="Détecteur du papier (KitNET)", sub="fenêtre glissante par hôte — débit / compte",
             verdict="det", chip="stat élevée → détecté",
             kind="stream", box=(4.6, 8.2),
             pkts=[1.0, 2.6, 10.8, 13.4] + [round(5.3 + k*0.22, 2) for k in range(12)],
             note="la rafale d'attaque fait monter la stat de la fenêtre glissante → alerte"),
        dict(name="Évasion du papier (TANTRA)", sub="on ré-étale les paquets au rythme bénin",
             verdict="evad", chip="stat basse → évadé",
             kind="stream", box=(4.6, 8.2),
             pkts=[round(0.6 + k*1.33, 2) for k in range(12)] + [1.0, 2.6, 10.8, 13.4],
             note="mêmes paquets, étalés comme le bénin → la stat glissante reste basse → évadé"),
        dict(name="Notre détecteur (par-flux)", sub="mêmes paquets, regroupés en flux",
             verdict="det", chip="chaque flux = login pauvre → détecté",
             kind="flows", flows=[(1.0, 1.3, 2), (2.2, 2.5, 2), (3.4, 3.7, 2), (7.0, 7.3, 2), (10.2, 10.5, 2), (13.4, 13.7, 2)],
             note="un login raté reste un flux pauvre (peu d'octets) : rapide OU espacé, sa forme ne change pas → détecté"),
    ]
    H = top0 + len(rows) * rowh + 34
    s = [f'<svg xmlns="http://www.w3.org/2000/svg" width="{W}" height="{H}" font-family="{FONT}" font-size="13">',
         f'<rect width="{W}" height="{H}" fill="{C["bg"]}"/>',
         f'<text x="20" y="34" font-size="17" font-weight="700" fill="{C["name"]}">Évasion par temporisation : efficace sur le détecteur du papier, pas sur le nôtre</text>',
         f'<text x="20" y="56" fill="{C["mut"]}">Le papier (TANTRA/TrafficManipulator) évade un détecteur <tspan font-weight="600">fenêtré par hôte</tspan> (KitNET) en changeant le <tspan font-weight="600">rythme</tspan>. Notre détecteur, lui, juge <tspan font-weight="600">chaque flux</tspan>.</text>']
    for i, r in enumerate(rows):
        t = top0 + i * rowh
        ly = t + 62
        col = C[r["verdict"]]
        s.append(f'<rect x="0" y="{t+6}" width="6" height="{rowh-18}" fill="{col}" rx="3"/>')
        s.append(f'<text x="18" y="{t+26}" font-weight="700" fill="{C["name"]}">{r["name"]}</text>')
        s.append(f'<text x="18" y="{t+44}" font-size="11.5" fill="{C["mut"]}">{r["sub"]}</text>')
        pill = C["detbg"] if r["verdict"] == "det" else C["evadbg"]
        mark = "✗" if r["verdict"] == "det" else "✓"
        s.append(f'<rect x="18" y="{t+52}" width="214" height="22" rx="11" fill="{pill}"/>')
        s.append(f'<text x="28" y="{t+67}" font-size="12" font-weight="600" fill="{col}">{mark} {r["chip"]}</text>')
        if r["kind"] == "stream":
            bx0, bx1 = x(r["box"][0]), x(r["box"][1])
            s.append(f'<rect x="{bx0:.0f}" y="{t+24}" width="{bx1-bx0:.0f}" height="{rowh-44}" fill="{C["boxbg"]}" stroke="{C["box"]}" stroke-dasharray="4 3" stroke-width="1.4" rx="4"/>')
            s.append(f'<text x="{(bx0+bx1)/2:.0f}" y="{t+20}" text-anchor="middle" font-size="10.5" fill="{C["box"]}">fenêtre glissante</text>')
            s.append(f'<line x1="{x(0):.0f}" y1="{ly}" x2="{x(TMAX):.0f}" y2="{ly}" stroke="{C["line"]}" stroke-width="1.5"/>')
            for tt in r["pkts"]:
                s.append(pkt(tt, ly))
        else:
            for (a, b, n) in r["flows"]:
                s.append(f'<line x1="{x(a):.0f}" y1="{ly}" x2="{x(b):.0f}" y2="{ly}" stroke="{C["line"]}" stroke-width="2"/>')
                for cp in (a, b):
                    s.append(f'<line x1="{x(cp):.0f}" y1="{ly-7}" x2="{x(cp):.0f}" y2="{ly+7}" stroke="{C["cap"]}" stroke-width="2"/>')
                for k in range(n):
                    s.append(pkt(a + (b-a)*(k+0.5)/n, ly))
        s.append(f'<text x="{X0+4:.0f}" y="{ly+18:.0f}" font-size="11.5" fill="{C["mut"]}">{r["note"]}</text>')
    s.append('</svg>')
    open(os.path.join(OUT, "frise_temporisation.svg"), "w").write("\n".join(s))

# ---------------------------------------------------------------- graphe de features
FEATS = [("Flow IAT Min", 0.0966), ("Bwd Packet Length Max", 0.0643), ("Bwd Packet Length Std", 0.0509),
         ("Bwd Packet Length Mean", 0.0494), ("Average Packet Size", 0.0478), ("Packet Length Max", 0.0387),
         ("Down/Up Ratio", 0.0380), ("Packet Length Mean", 0.0338), ("Packet Length Variance", 0.0332),
         ("Bwd Segment Size Avg", 0.0328), ("Total Length of Bwd Packet", 0.0324), ("SYN Flag Count", 0.0303)]

def barchart(feats, title, sub, fname, cats_order):
    rowh, labw, barx, barmax, top = 26, 232, 244, 360, 92
    W = barx + barmax + 70
    H = top + len(feats) * rowh + 78
    maxv = max(f[1] for f in feats)
    s = [f'<svg xmlns="http://www.w3.org/2000/svg" width="{W}" height="{H}" font-family="{FONT}" font-size="12.5">',
         f'<rect width="{W}" height="{H}" fill="{C["bg"]}"/>',
         f'<text x="20" y="34" font-size="16" font-weight="700" fill="{C["name"]}">{title}</text>',
         f'<text x="20" y="54" font-size="12" fill="{C["mut"]}">{sub}</text>']
    for i, (name, imp) in enumerate(feats):
        y = top + i * rowh
        c = C[cat(name)]
        bw = barmax * imp / maxv
        s.append(f'<text x="{labw}" y="{y+13}" text-anchor="end" fill="{C["name"]}">{name}</text>')
        s.append(f'<rect x="{barx}" y="{y+2}" width="{bw:.1f}" height="16" rx="2" fill="{c}"/>')
        s.append(f'<text x="{barx+bw+6:.1f}" y="{y+14}" font-size="11" fill="{C["mut"]}">{imp:.3f}</text>')
    # légende catégories
    lx, ly = 20, top + len(feats) * rowh + 22
    for k in cats_order:
        s.append(f'<rect x="{lx}" y="{ly-10}" width="12" height="12" rx="2" fill="{C[k]}"/>')
        lbl = CATLBL[k]
        s.append(f'<text x="{lx+17}" y="{ly}" font-size="11.5" fill="{C["mut"]}">{lbl}</text>')
        lx += 20 + 7.0 * len(lbl) + 18
    s.append('</svg>')
    open(os.path.join(OUT, fname), "w").write("\n".join(s))

frise()
barchart(FEATS, "Features du modèle (force brute)",
         "Décision dominée par les tailles de paquets — pas par l'espacement des flux.",
         "features_force_brute.svg", ["size", "timing", "other", "flag"])
print("OK:", os.listdir(OUT))
