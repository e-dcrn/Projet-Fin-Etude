#!/usr/bin/env python3
# Attaque 1 — Force brute. Produit trois SVG :
#   frise_temporisation.svg  : évasion par temporisation — détecteur fenêtré du papier vs son évasion (TANTRA) vs notre détecteur par-flux
#   features_force_brute.svg : importances de features d'un modèle force brute seule (benign + ftp/ssh-patator)
#   sensibilite_taille.svg      : sensibilité de la détection à la taille des paquets (source : code/recherche/resultats_taille_ftp.csv)
#   sensibilite_taille_reel.svg : validation sur vrais flux générés (source : code/recherche/resultats_reel_taille_ftp.csv)
# Aucune dépendance : python3 gen.py
import csv
import math
import os
OUT = os.path.dirname(os.path.abspath(__file__))
RECHERCHE = os.path.normpath(os.path.join(OUT, "..", "..", "code", "recherche"))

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

# ---------------------------------------------------------------- sensibilité à la taille des paquets
def sensibilite_taille():
    path = os.path.join(RECHERCHE, "resultats_taille_ftp.csv")
    labs = {}
    data_lines = []
    with open(path, newline="") as fh:
        for line in fh:
            if line.startswith("# lab:"):
                parts = [p.strip() for p in line.strip().split(",")]
                labs[parts[0][6:]] = [float(v) for v in parts[1:] if v]
            elif not line.startswith("#") and line.strip():
                data_lines.append(line)
    rows = [{k: float(v) for k, v in r.items()} for r in csv.DictReader(data_lines)]

    W, H = 910, 470
    L, RM, Tp, B = 74, 235, 44, 58
    R = W - RM
    pw, ph = R - L, H - Tp - B
    x_min, x_max = 6.69, 130.0
    lmin, lmax = math.log10(x_min), math.log10(x_max)

    def px(v): return L + (math.log10(max(v, x_min)) - lmin) / (lmax - lmin) * pw
    def py(v): return Tp + (1.0 - v) * ph

    SC = dict(grid="#e2e5ea", ref="#8c959f", det="#CF222E",
              bloc="#8250DF", seul="#BC4C00", lab="#1f2328")

    s = [f'<svg xmlns="http://www.w3.org/2000/svg" width="{W}" height="{H}" font-family="{FONT}" font-size="12.5">',
         f'<rect width="{W}" height="{H}" fill="{C["bg"]}"/>',
         f'<text x="{L}" y="28" font-size="16" font-weight="700" fill="{C["name"]}">Force brute FTP : sensibilité de la détection à la taille des paquets</text>']

    for g in range(0, 101, 20):
        y = py(g / 100)
        s.append(f'<line x1="{L}" y1="{y:.1f}" x2="{R}" y2="{y:.1f}" stroke="{SC["grid"]}"/>')
        s.append(f'<text x="{L-8}" y="{y+4:.1f}" text-anchor="end" font-size="11" fill="{C["mut"]}">{g} %</text>')

    ymid = Tp + ph / 2
    s.append(f'<text x="18" y="{ymid:.1f}" text-anchor="middle" font-size="12" fill="{C["name"]}" transform="rotate(-90 18 {ymid:.1f})">Probabilité / Taux de détection</text>')

    for tv, tlbl in [(7, "7 o"), (10, "10 o"), (20, "20 o"), (40, "40 o"), (80, "80 o"), (120, "120 o")]:
        x = px(tv)
        s.append(f'<line x1="{x:.1f}" y1="{Tp}" x2="{x:.1f}" y2="{Tp+ph}" stroke="{SC["grid"]}"/>')
        s.append(f'<text x="{x:.1f}" y="{Tp+ph+20}" text-anchor="middle" font-size="11" fill="{C["mut"]}">{tlbl}</text>')

    s.append(f'<text x="{(L+R)/2:.0f}" y="{H-14}" text-anchor="middle" font-size="12" fill="{C["name"]}">Packet Length Mean (octets, échelle logarithmique)</text>')

    y50 = py(0.5)
    s.append(f'<line x1="{L}" y1="{y50:.1f}" x2="{R}" y2="{y50:.1f}" stroke="{SC["ref"]}" stroke-dasharray="5 4" stroke-width="1.4"/>')

    for key, col, dash, width, show_pts in [
        ("det_taille_bloc", SC["det"], None, 2.4, False),
        ("p_taille_bloc", SC["bloc"], None, 2.1, False),
        ("p_seul", SC["seul"], "5 3", 1.8, False),
    ]:
        pts = " ".join(f"{px(r['pkt_len_mean']):.1f},{py(r[key]):.1f}" for r in rows if x_min <= r["pkt_len_mean"] <= x_max)
        da = f' stroke-dasharray="{dash}"' if dash else ""
        s.append(f'<polyline points="{pts}" fill="none" stroke="{col}" stroke-width="{width}"{da}/>')
        if show_pts:
            for r in rows:
                if x_min <= r["pkt_len_mean"] <= x_max:
                    s.append(f'<circle cx="{px(r["pkt_len_mean"]):.1f}" cy="{py(r[key]):.1f}" r="2" fill="{col}"/>')

    for key, lbl, dx, dy, anchor in [
        ("ftp-patator", "ftp classique", 8, 14, "start"),
        ("ftp-patator-stealth", "ftp furtif", 0, -10, "middle"),
    ]:
        xv, yv = labs[key][0], labs[key][2]
        cx, cy = px(xv), py(yv)
        s.append(f'<polygon points="{cx:.1f},{cy-4.5:.1f} {cx+4.5:.1f},{cy:.1f} {cx:.1f},{cy+4.5:.1f} {cx-4.5:.1f},{cy:.1f}" fill="{SC["lab"]}"/>')
        s.append(f'<text x="{cx+dx:.1f}" y="{cy+dy:.1f}" text-anchor="{anchor}" font-size="10.5" font-weight="600" fill="{SC["lab"]}">{lbl}</text>')

    ly = Tp + 10
    for lbl, col, dash in [
        ("Détection réelle", SC["det"], None),
        ("P(ATTACK) bloc tailles (20 feat.)", SC["bloc"], None),
        ("P(ATTACK) 1 feature seule", SC["seul"], "5 3"),
    ]:
        da = f' stroke-dasharray="{dash}"' if dash else ""
        s.append(f'<line x1="{R+10}" y1="{ly}" x2="{R+28}" y2="{ly}" stroke="{col}" stroke-width="2.5"{da}/>')
        s.append(f'<text x="{R+34}" y="{ly+4}" font-size="10.5" fill="{C["name"]}">{lbl}</text>')
        ly += 21

    s.append('</svg>')
    open(os.path.join(OUT, "sensibilite_taille.svg"), "w").write("\n".join(s))


# ---------------------------------------------------------------- sensibilité réelle (vrais flux générés)
def sensibilite_taille_reel():
    path = os.path.join(RECHERCHE, "resultats_reel_taille_ftp.csv")
    data_lines = []
    with open(path, newline="") as fh:
        for line in fh:
            if "=" in line and not line.startswith(("ftp", "BENIGN", "label,")):
                continue
            if line.strip():
                data_lines.append(line)
    rows = list(csv.DictReader(data_lines))
    sz = sorted(
        [{k: (float(v) if k != "label" else v) for k, v in r.items()} for r in rows if r["label"].startswith("ftp-sz-")],
        key=lambda r: r["pkt_len_mean"],
    )
    pw = sorted(
        [{k: (float(v) if k != "label" else v) for k, v in r.items()} for r in rows if r["label"].startswith("ftp-pw-")],
        key=lambda r: r["pkt_len_mean"],
    )

    W, H = 910, 470
    L, RM, Tp, B = 74, 235, 44, 58
    R = W - RM
    pw_px, ph = R - L, H - Tp - B
    x_min, x_max = 6.69, 300.0
    lmin, lmax = math.log10(x_min), math.log10(x_max)

    def px(v): return L + (math.log10(max(v, x_min)) - lmin) / (lmax - lmin) * pw_px
    def py(v): return Tp + (1.0 - v) * ph

    SC = dict(grid="#e2e5ea", ref="#8c959f", det="#CF222E", bloc="#8250DF", pw="#BC4C00")

    s = [f'<svg xmlns="http://www.w3.org/2000/svg" width="{W}" height="{H}" font-family="{FONT}" font-size="12.5">',
         f'<rect width="{W}" height="{H}" fill="{C["bg"]}"/>',
         f'<text x="{L}" y="28" font-size="16" font-weight="700" fill="{C["name"]}">Force brute FTP : vrais flux complets (&gt; 0,5 s)</text>']

    for g in range(0, 101, 20):
        y = py(g / 100)
        s.append(f'<line x1="{L}" y1="{y:.1f}" x2="{R}" y2="{y:.1f}" stroke="{SC["grid"]}"/>')
        s.append(f'<text x="{L-8}" y="{y+4:.1f}" text-anchor="end" font-size="11" fill="{C["mut"]}">{g} %</text>')

    ymid = Tp + ph / 2
    s.append(f'<text x="18" y="{ymid:.1f}" text-anchor="middle" font-size="12" fill="{C["name"]}" transform="rotate(-90 18 {ymid:.1f})">Probabilité / Taux de détection</text>')

    for tv, tlbl in [(7, "7 o"), (10, "10 o"), (20, "20 o"), (40, "40 o"), (80, "80 o"), (150, "150 o"), (250, "250 o")]:
        x = px(tv)
        s.append(f'<line x1="{x:.1f}" y1="{Tp}" x2="{x:.1f}" y2="{Tp+ph}" stroke="{SC["grid"]}"/>')
        s.append(f'<text x="{x:.1f}" y="{Tp+ph+20}" text-anchor="middle" font-size="11" fill="{C["mut"]}">{tlbl}</text>')

    s.append(f'<text x="{(L+R)/2:.0f}" y="{H-14}" text-anchor="middle" font-size="12" fill="{C["name"]}">Packet Length Mean (octets, échelle logarithmique)</text>')

    y50 = py(0.5)
    s.append(f'<line x1="{L}" y1="{y50:.1f}" x2="{R}" y2="{y50:.1f}" stroke="{SC["ref"]}" stroke-dasharray="5 4" stroke-width="1.4"/>')

    # Courbes NOOP (detection + P(ATTACK))
    for key, col, width, r_pt in [("det", SC["det"], 2.4, 2.8), ("p_attack", SC["bloc"], 2.1, 2.2)]:
        pts = " ".join(f"{px(r['pkt_len_mean']):.1f},{py(r[key]):.1f}" for r in sz if x_min <= r["pkt_len_mean"] <= x_max)
        s.append(f'<polyline points="{pts}" fill="none" stroke="{col}" stroke-width="{width}"/>')
        for r in sz:
            if x_min <= r["pkt_len_mean"] <= x_max:
                s.append(f'<circle cx="{px(r["pkt_len_mean"]):.1f}" cy="{py(r[key]):.1f}" r="{r_pt}" fill="{col}"/>')

    # Courbe PASS longs (sans NOOP)
    pts_pw = " ".join(f"{px(r['pkt_len_mean']):.1f},{py(r['det']):.1f}" for r in pw if x_min <= r["pkt_len_mean"] <= x_max)
    s.append(f'<polyline points="{pts_pw}" fill="none" stroke="{SC["pw"]}" stroke-width="2.1" stroke-dasharray="6 3 2 3"/>')
    for r in pw:
        if x_min <= r["pkt_len_mean"] <= x_max:
            cx, cy = px(r["pkt_len_mean"]), py(r["det"])
            s.append(f'<polygon points="{cx:.1f},{cy-3.8:.1f} {cx+3.6:.1f},{cy+3.0:.1f} {cx-3.6:.1f},{cy+3.0:.1f}" fill="{SC["pw"]}"/>')

    ly = Tp + 10
    for lbl, col, dash in [
        ("Détection réelle (NOOP)", SC["det"], None),
        ("P(ATTACK) (NOOP)", SC["bloc"], None),
        ("Détection (PASS longs)", SC["pw"], "6 3 2 3"),
    ]:
        da = f' stroke-dasharray="{dash}"' if dash else ""
        s.append(f'<line x1="{R+10}" y1="{ly}" x2="{R+28}" y2="{ly}" stroke="{col}" stroke-width="2.5"{da}/>')
        s.append(f'<text x="{R+34}" y="{ly+4}" font-size="10.5" fill="{C["name"]}">{lbl}</text>')
        ly += 21

    s.append('</svg>')
    open(os.path.join(OUT, "sensibilite_taille_reel.svg"), "w").write("\n".join(s))


frise()
barchart(FEATS, "Features du modèle (force brute)",
         "Décision dominée par les tailles de paquets — pas par l'espacement des flux.",
         "features_force_brute.svg", ["size", "timing", "other", "flag"])
sensibilite_taille()
sensibilite_taille_reel()
print("OK:", sorted(f for f in os.listdir(OUT) if f.endswith(".svg")))
