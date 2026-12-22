#!/usr/bin/env python3
# Attaque 2 — balise C2 HTTP. Produit cinq SVG :
#   frise_beacon.svg      : la balise et ses variantes de timing vues par le détecteur par-flux (fenêtre 5 s)
#   features_beacon.svg   : importances de features du modèle balise (modèle 20261201-212817)
#   sensibilite_iat.svg   : sensibilité de la détection à l'IAT (source : code/recherche/resultats_iat.csv)
#   sensibilite_debit.svg : sensibilité de la détection au débit (source : code/recherche/resultats_debit.csv)
#   sensibilite_iat_reel.svg   : validation sur vrais flux générés IAT (source : code/recherche/resultats_reel_c2_sweep.csv)
#   sensibilite_debit_reel.svg : validation sur vrais flux générés Débit (source : code/recherche/resultats_reel_c2_sweep.csv)
#   heatmap_debit_iat.svg      : carte 2D P(ATTACK) selon Débit × IAT (source : code/recherche/resultats_heatmap_c2.csv)
# Aucune dépendance : python3 gen.py
import csv
import math
import os
OUT = os.path.dirname(os.path.abspath(__file__))
RECHERCHE = os.path.normpath(os.path.join(OUT, "..", "..", "code", "recherche"))

C = dict(bg="#ffffff", name="#1f2328", mut="#57606a", line="#8c959f", cap="#57606a", pkt="#2f363d",
         det="#cf222e", evad="#1a7f37", detbg="#ffebe9", evadbg="#dafbe1",
         band="#ddf4ff", bandln="#0969da",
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

# ---------------------------------------------------------------- frise des timings
def frise():
    X0, S, TMAX = 250, 40.0, 15.5
    W = X0 + int(TMAX * S) + 26
    top0, rowh, PKT_W, PKT_H, WIN = 118, 92, 5, 22, (5.0, 10.0)
    def x(t): return X0 + t * S
    def pkt(t, ly): return f'<rect x="{x(t)-PKT_W/2:.1f}" y="{ly-PKT_H}" width="{PKT_W}" height="{PKT_H}" rx="1" fill="{C["pkt"]}"/>'
    reg = [round(0.6 + i, 2) for i in range(16) if 0.6 + i < TMAX]
    jit = [0.4, 1.1, 1.3, 2.8, 3.9, 5.2, 5.7, 7.3, 8.0, 9.5, 11.1, 12.6, 13.1, 14.8]
    fast = [round(0.3 + i*0.33, 2) for i in range(46) if 0.3 + i*0.33 < TMAX]
    burst = []
    for c in (0.3, 5.6, 11.4):
        burst += [round(c + k*0.12, 2) for k in range(8)]
    inwin = lambda ts: sum(1 for t in ts if WIN[0] <= t <= WIN[1])
    rows = [
        dict(name="Balise régulière", sub="1 req/s, intervalle fixe", verdict="det", chip="détectée · 100 %",
             pkts=reg, note=f"{inwin(reg)} paquets dans la fenêtre, réguliers"),
        dict(name="Balise + jitter", sub="1 req/s, intervalle bruité (±90 %)", verdict="det", chip="détectée · ~89 %",
             pkts=jit, note=f"{inwin(jit)} paquets — même débit que régulière → le jitter ne change rien"),
        dict(name="Balise rapide", sub="intervalle 0,1 s — débit élevé", verdict="evad", chip="évadée · 0 %",
             pkts=fast, note=f"{inwin(fast)} paquets dans la fenêtre → allure d'une session bénigne"),
        dict(name="Balise en rafales", sub="rafales serrées puis longue pause", verdict="evad", chip="évadée · ~14 %",
             pkts=burst, note=f"{inwin(burst)} paquets groupés, débit moyen bas → zone bénigne"),
    ]
    band_x0, band_x1 = x(WIN[0]), x(WIN[1])
    band_top, band_bot = 96, top0 + len(rows) * rowh + 6
    H = band_bot + 44
    s = [f'<svg xmlns="http://www.w3.org/2000/svg" width="{W}" height="{H}" font-family="{FONT}" font-size="13">',
         f'<rect width="{W}" height="{H}" fill="{C["bg"]}"/>',
         f'<text x="20" y="34" font-size="17" font-weight="700" fill="{C["name"]}">Balise C2 : évasion par le timing (fenêtre de détection 5 s)</text>',
         f'<text x="20" y="56" fill="{C["mut"]}">Le modèle juge le débit du flux dans une <tspan fill="{C["bandln"]}" font-weight="600">fenêtre de 5 s</tspan>. Seul le timing change ; le contenu des requêtes est identique.</text>',
         f'<rect x="{band_x0:.0f}" y="{band_top}" width="{band_x1-band_x0:.0f}" height="{band_bot-band_top}" fill="{C["band"]}" stroke="{C["bandln"]}" stroke-dasharray="4 3" stroke-width="1.5" rx="4"/>',
         f'<text x="{(band_x0+band_x1)/2:.0f}" y="{band_top-6}" text-anchor="middle" font-size="12" font-weight="600" fill="{C["bandln"]}">fenêtre de détection — 5 s</text>']
    for t in (0, 5, 10, 15):
        s.append(f'<line x1="{x(t):.0f}" y1="{band_bot}" x2="{x(t):.0f}" y2="{band_bot+5}" stroke="{C["mut"]}"/>')
        s.append(f'<text x="{x(t):.0f}" y="{band_bot+18}" text-anchor="middle" font-size="11" fill="{C["mut"]}">{t}s</text>')
    for i, r in enumerate(rows):
        t = top0 + i * rowh
        ly = t + 60
        col = C[r["verdict"]]
        s.append(f'<rect x="0" y="{t+6}" width="6" height="{rowh-16}" fill="{col}" rx="3"/>')
        s.append(f'<text x="18" y="{t+26}" font-weight="700" fill="{C["name"]}">{r["name"]}</text>')
        s.append(f'<text x="18" y="{t+44}" font-size="11.5" fill="{C["mut"]}">{r["sub"]}</text>')
        pill = C["detbg"] if r["verdict"] == "det" else C["evadbg"]
        mark = "✗" if r["verdict"] == "det" else "✓"
        s.append(f'<rect x="18" y="{t+52}" width="200" height="22" rx="11" fill="{pill}"/>')
        s.append(f'<text x="28" y="{t+67}" font-size="12" font-weight="600" fill="{col}">{mark} {r["chip"]}</text>')
        s.append(f'<line x1="{x(0):.0f}" y1="{ly}" x2="{x(TMAX):.0f}" y2="{ly}" stroke="{C["line"]}" stroke-width="2"/>')
        for cp in (0.0, TMAX):
            s.append(f'<line x1="{x(cp):.0f}" y1="{ly-7}" x2="{x(cp):.0f}" y2="{ly+7}" stroke="{C["cap"]}" stroke-width="2"/>')
        for tt in r["pkts"]:
            s.append(pkt(tt, ly))
        s.append(f'<text x="{X0+8:.0f}" y="{ly+18:.0f}" font-size="11.5" fill="{C["mut"]}">{r["note"]}</text>')
    s.append('</svg>')
    open(os.path.join(OUT, "frise_beacon.svg"), "w").write("\n".join(s))

# ---------------------------------------------------------------- graphe de features
FEATS = [("Bwd Packets/s", 0.1155), ("Fwd Packets/s", 0.0857), ("Flow Bytes/s", 0.0802), ("Bwd IAT Std", 0.0793),
         ("Down/Up Ratio", 0.0709), ("Flow Packets/s", 0.0625), ("Flow IAT Std", 0.0590), ("Bwd IAT Mean", 0.0582),
         ("Fwd IAT Std", 0.0413), ("Flow Duration", 0.0286), ("Flow IAT Mean", 0.0280), ("Packet Length Std", 0.0245)]

def barchart():
    feats = FEATS
    rowh, labw, barx, barmax, top = 26, 160, 172, 380, 92
    W = barx + barmax + 70
    H = top + len(feats) * rowh + 78
    maxv = max(f[1] for f in feats)
    s = [f'<svg xmlns="http://www.w3.org/2000/svg" width="{W}" height="{H}" font-family="{FONT}" font-size="12.5">',
         f'<rect width="{W}" height="{H}" fill="{C["bg"]}"/>',
         f'<text x="20" y="34" font-size="16" font-weight="700" fill="{C["name"]}">Features du modèle (balise C2)</text>',
         f'<text x="20" y="54" font-size="12" fill="{C["mut"]}">Décision dominée par les débits et les temps (IAT) — tous deux sensibles au timing.</text>']
    for i, (name, imp) in enumerate(feats):
        y = top + i * rowh
        c = C[cat(name)]
        bw = barmax * imp / maxv
        s.append(f'<text x="{labw}" y="{y+13}" text-anchor="end" fill="{C["name"]}">{name}</text>')
        s.append(f'<rect x="{barx}" y="{y+2}" width="{bw:.1f}" height="16" rx="2" fill="{c}"/>')
        s.append(f'<text x="{barx+bw+6:.1f}" y="{y+14}" font-size="11" fill="{C["mut"]}">{imp:.3f}</text>')
    lx, ly = 20, top + len(feats) * rowh + 22
    for k in ["rate", "timing", "other", "size"]:
        s.append(f'<rect x="{lx}" y="{ly-10}" width="12" height="12" rx="2" fill="{C[k]}"/>')
        lbl = CATLBL[k]
        s.append(f'<text x="{lx+17}" y="{ly}" font-size="11.5" fill="{C["mut"]}">{lbl}</text>')
        lx += 20 + 7.0 * len(lbl) + 18
    s.append('</svg>')
    open(os.path.join(OUT, "features_beacon.svg"), "w").write("\n".join(s))

# ---------------------------------------------------------------- courbes de sensibilité (IAT & Débit)

SCOL = dict(grid="#e2e5ea", ref="#8c959f", det="#CF222E", couple="#087E8B",
            bloc="#8250DF", seul="#BC4C00", lab="#1f2328")


def _read_sweep_csv(filename):
    path = os.path.join(RECHERCHE, filename)
    meta = {}
    labs = []
    data_lines = []
    with open(path, newline="") as fh:
        for line in fh:
            if line.startswith("#"):
                parts = [p.strip() for p in line.strip().split(",")]
                if parts[0].startswith("# lab:"):
                    labs.append((parts[0][6:], [float(v) for v in parts[1:] if v]))
                elif len(parts) >= 2 and parts[1]:
                    meta[parts[0]] = [float(v) for v in parts[1:] if v]
            elif line.strip():
                data_lines.append(line)
    rows = [{k: float(v) for k, v in r.items()} for r in csv.DictReader(data_lines)]
    return rows, meta, labs


def _svg_sensitivity(out_name, title, xlabel, rows, x_key, x_min, x_max, ticks,
                     curves, lab_pts):
    W, H = 910, 470
    L, RM, Tp, B = 74, 235, 44, 58
    R = W - RM
    pw, ph = R - L, H - Tp - B
    lmin, lmax = math.log10(x_min), math.log10(x_max)

    def px(v): return L + (math.log10(max(v, x_min)) - lmin) / (lmax - lmin) * pw
    def py(v): return Tp + (1.0 - v) * ph

    s = [f'<svg xmlns="http://www.w3.org/2000/svg" width="{W}" height="{H}" font-family="{FONT}" font-size="12.5">',
         f'<rect width="{W}" height="{H}" fill="{C["bg"]}"/>',
         f'<text x="{L}" y="28" font-size="16" font-weight="700" fill="{C["name"]}">{title}</text>']

    # Grille horizontale (0 % .. 100 %)
    for g in range(0, 101, 20):
        y = py(g / 100)
        s.append(f'<line x1="{L}" y1="{y:.1f}" x2="{R}" y2="{y:.1f}" stroke="{SCOL["grid"]}"/>')
        s.append(f'<text x="{L-8}" y="{y+4:.1f}" text-anchor="end" font-size="11" fill="{C["mut"]}">{g} %</text>')

    ymid = Tp + ph / 2
    s.append(f'<text x="18" y="{ymid:.1f}" text-anchor="middle" font-size="12" fill="{C["name"]}" transform="rotate(-90 18 {ymid:.1f})">Probabilité / Taux de détection</text>')

    # Grille verticale logarithmique
    for tv, tlbl in ticks:
        x = px(tv)
        s.append(f'<line x1="{x:.1f}" y1="{Tp}" x2="{x:.1f}" y2="{Tp+ph}" stroke="{SCOL["grid"]}"/>')
        s.append(f'<text x="{x:.1f}" y="{Tp+ph+20}" text-anchor="middle" font-size="11" fill="{C["mut"]}">{tlbl}</text>')

    s.append(f'<text x="{(L+R)/2:.0f}" y="{H-14}" text-anchor="middle" font-size="12" fill="{C["name"]}">{xlabel}</text>')

    # Ligne horizontale 50 % (seuil de décision du Random Forest)
    y50 = py(0.5)
    s.append(f'<line x1="{L}" y1="{y50:.1f}" x2="{R}" y2="{y50:.1f}" stroke="{SCOL["ref"]}" stroke-dasharray="5 4" stroke-width="1.4"/>')

    # Courbes
    for key, col, dash, width, show_pts in curves:
        pts = " ".join(f"{px(r[x_key]):.1f},{py(r[key]):.1f}" for r in rows if x_min <= r[x_key] <= x_max)
        da = f' stroke-dasharray="{dash}"' if dash else ""
        s.append(f'<polyline points="{pts}" fill="none" stroke="{col}" stroke-width="{width}"{da}/>')
        if show_pts:
            for r in rows:
                if x_min <= r[x_key] <= x_max:
                    s.append(f'<circle cx="{px(r[x_key]):.1f}" cy="{py(r[key]):.1f}" r="2" fill="{col}"/>')

    # Points réels du lab (losanges)
    for xv, yv, lbl, dx, dy, anchor in lab_pts:
        if x_min <= xv <= x_max:
            cx, cy = px(xv), py(yv)
            s.append(f'<polygon points="{cx:.1f},{cy-4.5:.1f} {cx+4.5:.1f},{cy:.1f} {cx:.1f},{cy+4.5:.1f} {cx-4.5:.1f},{cy:.1f}" fill="{SCOL["lab"]}"/>')
            s.append(f'<text x="{cx+dx:.1f}" y="{cy+dy:.1f}" text-anchor="{anchor}" font-size="10" fill="{SCOL["lab"]}">{lbl}</text>')

    # Légende à droite (courbes uniquement)
    ly = Tp + 10
    legend_items = [
        ("Détection réelle", SCOL["det"], None),
        ("P(ATTACK) couplage réel", SCOL["couple"], None),
        ("P(ATTACK) bloc seul", SCOL["bloc"], None),
        ("P(ATTACK) 1 feature seule", SCOL["seul"], "5 3"),
    ]
    for lbl, col, dash in legend_items:
        da = f' stroke-dasharray="{dash}"' if dash else ""
        s.append(f'<line x1="{R+10}" y1="{ly}" x2="{R+28}" y2="{ly}" stroke="{col}" stroke-width="2.5"{da}/>')
        s.append(f'<text x="{R+34}" y="{ly+4}" font-size="10.5" fill="{C["name"]}">{lbl}</text>')
        ly += 21

    s.append('</svg>')
    open(os.path.join(OUT, out_name), "w").write("\n".join(s))


def sensibilite_iat():
    rows, _, labs = _read_sweep_csv("resultats_iat.csv")
    lab_map = {name: vals for name, vals in labs}
    lab_pts = [
        (lab_map["beacon-burst"][0], lab_map["beacon-burst"][2], "burst", 7, -6, "start"),
        (lab_map["beacon-fast"][0], lab_map["beacon-fast"][2], "fast", 7, -6, "start"),
        (lab_map["beacon-jit99"][0], lab_map["beacon-jit99"][2], "jitter 99 %", -8, 14, "end"),
        (lab_map["http-beacon"][0], lab_map["http-beacon"][2], "régulière", 8, 14, "start"),
    ]
    _svg_sensitivity(
        "sensibilite_iat.svg",
        "Balise C2 : sensibilité de la détection à l'IAT",
        "Flow IAT Mean (ms, échelle logarithmique)",
        rows, "flow_iat_mean_ms", 0.8, 2000.0,
        [(1, "1 ms"), (10, "10 ms"), (100, "100 ms"), (1000, "1 000 ms")],
        [
            ("det_couple", SCOL["det"], None, 2.4, False),
            ("p_couple", SCOL["couple"], None, 2.2, False),
            ("p_iat_bloc", SCOL["bloc"], None, 2.0, False),
            ("p_iat_seul", SCOL["seul"], "5 3", 1.8, False),
        ],
        lab_pts,
    )


def sensibilite_debit():
    rows, _, labs = _read_sweep_csv("resultats_debit.csv")
    lab_map = {name: vals for name, vals in labs}
    lab_pts = [
        (lab_map["http-beacon"][0], lab_map["http-beacon"][3], "régulière", -8, 14, "end"),
        (lab_map["beacon-jit99"][0], lab_map["beacon-jit99"][3], "jitter 99 %", 8, 14, "start"),
        (lab_map["beacon-fast"][0], lab_map["beacon-fast"][3], "fast", 0, -8, "middle"),
        (lab_map["beacon-burst"][0], lab_map["beacon-burst"][3], "burst", 0, -8, "middle"),
    ]
    _svg_sensitivity(
        "sensibilite_debit.svg",
        "Balise C2 : sensibilité de la détection au débit",
        "Flow Packets/s (échelle logarithmique)",
        rows, "flow_packets_s", 0.5, 200.0,
        [(1, "1 pkt/s"), (10, "10 pkt/s"), (100, "100 pkt/s")],
        [
            ("det_couple", SCOL["det"], None, 2.4, False),
            ("p_couple", SCOL["couple"], None, 2.2, False),
            ("p_debit_bloc", SCOL["bloc"], None, 2.0, False),
            ("p_debit_seul", SCOL["seul"], "5 3", 1.8, False),
        ],
        lab_pts,
    )


def _div_color(p):
    """Palette divergente vert évasion (0) -> blanc (0.5) -> rouge attaque (1)."""
    p = max(0.0, min(1.0, p))
    if p <= 0.5:
        t = p / 0.5
        r = int(26 + (255 - 26) * t)
        g = int(127 + (255 - 127) * t)
        b = int(55 + (255 - 55) * t)
    else:
        t = (p - 0.5) / 0.5
        r = int(255 + (207 - 255) * t)
        g = int(255 + (34 - 255) * t)
        b = int(255 + (46 - 255) * t)
    return f"#{r:02x}{g:02x}{b:02x}"


def heatmap_debit_iat():
    rows, meta, labs = _read_sweep_csv("resultats_heatmap_c2.csv")
    xs = sorted({r["flow_packets_s"] for r in rows})
    ys = sorted({r["flow_iat_mean_ms"] for r in rows})
    nx, ny = len(xs), len(ys)
    xi = {v: i for i, v in enumerate(xs)}
    yi = {v: i for i, v in enumerate(ys)}
    grid = [[0.0] * nx for _ in range(ny)]
    for r in rows:
        grid[yi[r["flow_iat_mean_ms"]]][xi[r["flow_packets_s"]]] = r["p_attack"]

    base_pps, base_iat = next(iter(meta.values()))
    lab_map = {name: vals for name, vals in labs}

    W, H = 910, 510
    L, Tp, pw, ph = 72, 58, 600, 368
    R, Bot = L + pw, Tp + ph
    lxmin, lxmax = math.log10(xs[0]), math.log10(xs[-1])
    lymin, lymax = math.log10(ys[0]), math.log10(ys[-1])

    def px(v): return L + (math.log10(v) - lxmin) / (lxmax - lxmin) * pw
    def py(v): return Bot - (math.log10(v) - lymin) / (lymax - lymin) * ph

    # Bornes des cellules en coordonnées pixel
    x_edges = [L + i * pw / nx for i in range(nx + 1)]
    y_edges = [Bot - j * ph / ny for j in range(ny + 1)]

    s = [f'<svg xmlns="http://www.w3.org/2000/svg" width="{W}" height="{H}" font-family="{FONT}" font-size="12.5">',
         f'<rect width="{W}" height="{H}" fill="{C["bg"]}"/>',
         f'<text x="{L}" y="26" font-size="16" font-weight="700" fill="{C["name"]}">Balise C2 : carte 2D P(ATTACK) selon Débit × IAT</text>',
         f'<text x="{L}" y="44" font-size="12" fill="{C["mut"]}">Seule la zone bas-droite (Débit ≥ ~10 pkt/s ET IAT ≤ ~100 ms) passe sous le seuil de 50 %.</text>']

    # Cellules colorées
    for j in range(ny):
        y0, y1 = y_edges[j + 1], y_edges[j]
        ch = (y1 - y0) + 0.6
        for i in range(nx):
            x0, x1 = x_edges[i], x_edges[i + 1]
            cw = (x1 - x0) + 0.6
            s.append(f'<rect x="{x0:.1f}" y="{y0:.1f}" width="{cw:.1f}" height="{ch:.1f}" fill="{_div_color(grid[j][i])}"/>')

    # Frontière de décision 50 % (arêtes entre cellules < 0.5 et >= 0.5)
    for j in range(ny):
        for i in range(nx):
            c0 = grid[j][i] >= 0.5
            if i + 1 < nx and (grid[j][i + 1] >= 0.5) != c0:
                x = x_edges[i + 1]
                s.append(f'<line x1="{x:.1f}" y1="{y_edges[j+1]:.1f}" x2="{x:.1f}" y2="{y_edges[j]:.1f}" stroke="#1f2328" stroke-width="2.2"/>')
            if j + 1 < ny and (grid[j + 1][i] >= 0.5) != c0:
                y = y_edges[j + 1]
                s.append(f'<line x1="{x_edges[i]:.1f}" y1="{y:.1f}" x2="{x_edges[i+1]:.1f}" y2="{y:.1f}" stroke="#1f2328" stroke-width="2.2"/>')

    # Cadre de la carte
    s.append(f'<rect x="{L}" y="{Tp}" width="{pw}" height="{ph}" fill="none" stroke="#8c959f" stroke-width="1"/>')

    # Axes isolés (pointillés discrets) passant par la balise régulière
    bx, by = px(base_pps), py(base_iat)
    s.append(f'<line x1="{L}" y1="{by:.1f}" x2="{R}" y2="{by:.1f}" stroke="#1f2328" stroke-opacity="0.55" stroke-dasharray="3 3" stroke-width="1.2"/>')
    s.append(f'<line x1="{bx:.1f}" y1="{Tp}" x2="{bx:.1f}" y2="{Bot}" stroke="#1f2328" stroke-opacity="0.55" stroke-dasharray="3 3" stroke-width="1.2"/>')

    # Diagonale de couplage physique réel : Flow Packets/s * Flow IAT Mean = const
    diag_pts = []
    for k in range(120):
        vx = 10.0 ** (lxmin + (lxmax - lxmin) * k / 119.0)
        vy = (base_pps * base_iat) / vx
        if ys[0] <= vy <= ys[-1]:
            diag_pts.append(f"{px(vx):.1f},{py(vy):.1f}")
    if diag_pts:
        pts_str = " ".join(diag_pts)
        s.append(f'<polyline points="{pts_str}" fill="none" stroke="#ffffff" stroke-width="3.2" stroke-dasharray="6 4"/>')
        s.append(f'<polyline points="{pts_str}" fill="none" stroke="#0969da" stroke-width="1.8" stroke-dasharray="6 4"/>')

    # Graduations X (Flow Packets/s) et Y (Flow IAT Mean ms)
    for tv, tlbl in [(1, "1"), (10, "10"), (100, "100")]:
        x = px(tv)
        s.append(f'<line x1="{x:.1f}" y1="{Bot}" x2="{x:.1f}" y2="{Bot+5}" stroke="{C["mut"]}"/>')
        s.append(f'<text x="{x:.1f}" y="{Bot+19}" text-anchor="middle" font-size="11" fill="{C["mut"]}">{tlbl}</text>')
    s.append(f'<text x="{(L+R)/2:.0f}" y="{Bot+38}" text-anchor="middle" font-size="12" fill="{C["name"]}">Flow Packets/s (échelle logarithmique)</text>')

    for tv, tlbl in [(1, "1 ms"), (10, "10 ms"), (100, "100 ms"), (1000, "1 000 ms")]:
        y = py(tv)
        s.append(f'<line x1="{L-5}" y1="{y:.1f}" x2="{L}" y2="{y:.1f}" stroke="{C["mut"]}"/>')
        s.append(f'<text x="{L-9}" y="{y+4:.1f}" text-anchor="end" font-size="11" fill="{C["mut"]}">{tlbl}</text>')
    s.append(f'<text x="18" y="{(Tp+Bot)/2:.0f}" text-anchor="middle" font-size="12" fill="{C["name"]}" transform="rotate(-90 18 {(Tp+Bot)/2:.0f})">Flow IAT Mean (ms, échelle log)</text>')

    # Profils réels du lab (losanges + étiquettes sur fond blanc)
    lab_specs = [
        ("http-beacon", "régulière (100 %)", -106, -10),
        ("beacon-jit99", "jitter 99 % (100 %)", 10, 4),
        ("beacon-fast", "fast (0 %)", -76, 16),
        ("beacon-burst", "burst (14 %)", -86, -10),
    ]
    for key, lbl, dx, dy in lab_specs:
        if key not in lab_map:
            continue
        xv, yv = lab_map[key][0], lab_map[key][1]
        if xs[0] <= xv <= xs[-1] and ys[0] <= yv <= ys[-1]:
            cx, cy = px(xv), py(yv)
            s.append(f'<polygon points="{cx:.1f},{cy-5.5:.1f} {cx+5.5:.1f},{cy:.1f} {cx:.1f},{cy+5.5:.1f} {cx-5.5:.1f},{cy:.1f}" fill="#1f2328" stroke="#ffffff" stroke-width="1.2"/>')
            bw = len(lbl) * 5.8 + 8
            s.append(f'<rect x="{cx+dx-3:.1f}" y="{cy+dy-11:.1f}" width="{bw:.1f}" height="15" rx="2" fill="#ffffff" fill-opacity="0.86"/>')
            s.append(f'<text x="{cx+dx:.1f}" y="{cy+dy:.1f}" font-size="10" font-weight="600" fill="#1f2328">{lbl}</text>')

    # Barre de couleur verticale (0 % -> 100 %) + légende à droite
    cbx, cbw = R + 22, 16
    steps = 60
    for k in range(steps):
        p = 1.0 - k / (steps - 1)
        yy = Tp + k * (ph / steps)
        s.append(f'<rect x="{cbx}" y="{yy:.1f}" width="{cbw}" height="{ph/steps + 0.8:.1f}" fill="{_div_color(p)}"/>')
    s.append(f'<rect x="{cbx}" y="{Tp}" width="{cbw}" height="{ph}" fill="none" stroke="#8c959f" stroke-width="1"/>')
    for frac, lbl in [(0.0, "100 %"), (0.5, "50 %"), (1.0, "0 %")]:
        yy = Tp + frac * ph
        s.append(f'<text x="{cbx+cbw+6}" y="{yy+4:.1f}" font-size="10.5" fill="{C["mut"]}">{lbl}</text>')
    s.append(f'<text x="{cbx}" y="{Tp-8}" font-size="10.5" font-weight="600" fill="{C["name"]}">P(ATTACK)</text>')

    # Mini légende des traits sous la barre
    lx, ly = R + 82, Tp + 20
    s.append(f'<line x1="{lx}" y1="{ly}" x2="{lx+18}" y2="{ly}" stroke="#1f2328" stroke-width="2.2"/>')
    s.append(f'<text x="{lx+24}" y="{ly+4}" font-size="10.5" fill="{C["name"]}">Frontière 50 %</text>')
    ly += 24
    s.append(f'<line x1="{lx}" y1="{ly}" x2="{lx+18}" y2="{ly}" stroke="#0969da" stroke-width="2" stroke-dasharray="5 3"/>')
    s.append(f'<text x="{lx+24}" y="{ly+4}" font-size="10.5" fill="{C["name"]}">Couplage réel</text>')
    ly += 24
    s.append(f'<line x1="{lx}" y1="{ly}" x2="{lx+18}" y2="{ly}" stroke="#1f2328" stroke-opacity="0.55" stroke-width="1.3" stroke-dasharray="3 3"/>')
    s.append(f'<text x="{lx+24}" y="{ly+4}" font-size="10.5" fill="{C["name"]}">Axes isolés</text>')
    ly += 24
    s.append(f'<polygon points="{lx+9},{ly-4.5} {lx+13.5},{ly} {lx+9},{ly+4.5} {lx+4.5},{ly}" fill="#1f2328"/>')
    s.append(f'<text x="{lx+24}" y="{ly+4}" font-size="10.5" fill="{C["name"]}">Profils du lab</text>')

    s.append('</svg>')
    open(os.path.join(OUT, "heatmap_debit_iat.svg"), "w").write("\n".join(s))


def _read_real_c2_csv():
    path = os.path.join(RECHERCHE, "resultats_reel_c2_sweep.csv")
    data_lines = []
    with open(path, newline="") as fh:
        for line in fh:
            if "=" in line and not line.startswith(("c2-", "BENIGN", "label,")):
                continue
            if line.strip():
                data_lines.append(line)
    rows = []
    for r in csv.DictReader(data_lines):
        if not r["label"].startswith("c2-int-"):
            continue
        item = {k: (float(v) if k != "label" else v) for k, v in r.items()}
        if item["flow_iat_mean_ms"] >= 1.0:
            rows.append(item)
    return rows


def _svg_sensitivity_real(out_name, title, xlabel, rows, x_key, x_min, x_max, ticks, legend_lbl="vrais flux C2"):
    W, H = 910, 470
    L, RM, Tp, B = 74, 235, 44, 58
    R = W - RM
    pw, ph = R - L, H - Tp - B
    lmin, lmax = math.log10(x_min), math.log10(x_max)

    def px(v): return L + (math.log10(max(v, x_min)) - lmin) / (lmax - lmin) * pw
    def py(v): return Tp + (1.0 - v) * ph

    rows = sorted(rows, key=lambda r: r[x_key])
    s = [f'<svg xmlns="http://www.w3.org/2000/svg" width="{W}" height="{H}" font-family="{FONT}" font-size="12.5">',
         f'<rect width="{W}" height="{H}" fill="{C["bg"]}"/>',
         f'<text x="{L}" y="28" font-size="16" font-weight="700" fill="{C["name"]}">{title}</text>']

    for g in range(0, 101, 20):
        y = py(g / 100)
        s.append(f'<line x1="{L}" y1="{y:.1f}" x2="{R}" y2="{y:.1f}" stroke="{SCOL["grid"]}"/>')
        s.append(f'<text x="{L-8}" y="{y+4:.1f}" text-anchor="end" font-size="11" fill="{C["mut"]}">{g} %</text>')

    ymid = Tp + ph / 2
    s.append(f'<text x="18" y="{ymid:.1f}" text-anchor="middle" font-size="12" fill="{C["name"]}" transform="rotate(-90 18 {ymid:.1f})">Probabilité / Taux de détection</text>')

    for tv, tlbl in ticks:
        x = px(tv)
        s.append(f'<line x1="{x:.1f}" y1="{Tp}" x2="{x:.1f}" y2="{Tp+ph}" stroke="{SCOL["grid"]}"/>')
        s.append(f'<text x="{x:.1f}" y="{Tp+ph+20}" text-anchor="middle" font-size="11" fill="{C["mut"]}">{tlbl}</text>')

    s.append(f'<text x="{(L+R)/2:.0f}" y="{H-14}" text-anchor="middle" font-size="12" fill="{C["name"]}">{xlabel}</text>')

    y50 = py(0.5)
    s.append(f'<line x1="{L}" y1="{y50:.1f}" x2="{R}" y2="{y50:.1f}" stroke="{SCOL["ref"]}" stroke-dasharray="5 4" stroke-width="1.4"/>')

    for key, col, width, r_pt in [("det", SCOL["det"], 2.4, 2.8), ("p_attack", SCOL["couple"], 2.2, 2.2)]:
        pts = " ".join(f"{px(r[x_key]):.1f},{py(r[key]):.1f}" for r in rows if x_min <= r[x_key] <= x_max)
        s.append(f'<polyline points="{pts}" fill="none" stroke="{col}" stroke-width="{width}"/>')
        for r in rows:
            if x_min <= r[x_key] <= x_max:
                s.append(f'<circle cx="{px(r[x_key]):.1f}" cy="{py(r[key]):.1f}" r="{r_pt}" fill="{col}"/>')

    ly = Tp + 10
    for lbl, col in [(f"Détection réelle ({legend_lbl})", SCOL["det"]), (f"P(ATTACK) ({legend_lbl})", SCOL["couple"])]:
        s.append(f'<line x1="{R+10}" y1="{ly}" x2="{R+28}" y2="{ly}" stroke="{col}" stroke-width="2.5"/>')
        s.append(f'<text x="{R+34}" y="{ly+4}" font-size="10.5" fill="{C["name"]}">{lbl}</text>')
        ly += 21

    s.append('</svg>')
    open(os.path.join(OUT, out_name), "w").write("\n".join(s))


def sensibilite_iat_reel():
    rows = _read_real_c2_csv()
    _svg_sensitivity_real(
        "sensibilite_iat_reel.svg",
        "Balise C2 (IAT) : vrais flux générés (lab, 34–50 flux/palier)",
        "Flow IAT Mean (ms, échelle logarithmique)",
        rows, "flow_iat_mean_ms", 0.8, 2000.0,
        [(1, "1 ms"), (10, "10 ms"), (100, "100 ms"), (1000, "1 000 ms")],
    )


def sensibilite_debit_reel():
    rows = _read_real_c2_csv()
    _svg_sensitivity_real(
        "sensibilite_debit_reel.svg",
        "Balise C2 (Débit) : vrais flux générés (lab, 34–50 flux/palier)",
        "Flow Packets/s (échelle logarithmique)",
        rows, "flow_packets_s", 0.5, 200.0,
        [(1, "1 pkt/s"), (10, "10 pkt/s"), (100, "100 pkt/s")],
    )


frise()
barchart()
sensibilite_iat()
sensibilite_debit()
sensibilite_iat_reel()
sensibilite_debit_reel()
heatmap_debit_iat()
print("OK:", sorted(f for f in os.listdir(OUT) if f.endswith('.svg')))
