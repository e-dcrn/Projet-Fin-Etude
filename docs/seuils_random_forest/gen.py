#!/usr/bin/env python3
"""
Génère les 4 figures SVG comparant les 3 approches de visualisation des seuils
d'un RandomForest sur un histogramme (avec zone vide et non-monotonie) :
  - 01_pdp_ice.svg            : Solution A — Courbes PDP (globale) et ICE (flux précis)
  - 02_distribution_seuils.svg: Solution B — Distribution des seuils de coupure des arbres
  - 03_decision_stump.svg     : Solution C — Seuil global unique (Decision Stump) : cas simple vs non-monotone
  - 04_comparaison.svg        : Comparaison directe des 3 rendus sur la même feature et le même flux

Exécution :
  ../../code/backend/.venv/bin/python gen.py
"""
import math
import os
import numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.tree import DecisionTreeClassifier

OUT = os.path.dirname(os.path.abspath(__file__))

C = dict(
    bg="#ffffff",
    panel="#fafbfc",
    text="#1f2328",
    mut="#57606a",
    grid="#e2e5ea",
    border="#d0d7de",
    benign="#16a34a",
    attack="#dc2626",
    pdp="#2563eb",
    ice="#7c3aed",
    thresh="#0284c7",
    stump="#d97706",
    empty="#f3f4f6",
    flow="#111827",
)
FONT = "ui-sans-serif,-apple-system,Segoe UI,Helvetica,Arial,sans-serif"


def scale_log(x):
    return np.sign(x) * np.log10(1.0 + np.abs(x))


def unscale_log(s):
    return np.sign(s) * (10.0 ** np.abs(s) - 1.0)


def fmt_raw(v):
    av = abs(v)
    if av >= 1e6:
        return f"{v / 1e6:.1f} M" if av < 1e7 else f"{v / 1e6:.0f} M"
    if av >= 1e3:
        return f"{v / 1e3:.0f} k"
    if av >= 10:
        return f"{v:.0f}"
    return f"{v:.1f}"


def build_dataset(seed=42):
    """
    Jeu synthétique réaliste (features inspirées de CICFlowMeter) :
    - Feature 0 : Flow IAT Mean (µs) — non-monotone avec une ZONE VIDE entre 10^4 et 10^6 µs :
        * Rafale / scan (ATTACK) : ~ 10^1 - 10^2 µs
        * Trafic normal (BENIGN) : ~ 10^3 - 10^4 µs (+ quelques flux bénins courts avec gros paquets)
        * Balise C2 lente (ATTACK): ~ 10^6 - 10^7 µs
    - Feature 1 : Packet Length Mean (octets) — crée une interaction avec Flow IAT Mean
    - Feature 2 : Flow Packets/s — feature monotone simple (BENIGN bas, ATTACK haut) pour illustrer le Stump
    """
    rng = np.random.default_rng(seed)

    # Bénin principal : IAT ~ 10^3..10^4, paquets moyens (300..900 B), débit faible
    n_b1 = 700
    b1_iat = 10 ** rng.normal(3.45, 0.28, n_b1)
    b1_iat = np.clip(b1_iat, 500, 1.2e4)
    b1_pkt = rng.normal(600, 150, n_b1).clip(100, 1400)
    b1_pps = 10 ** rng.normal(1.2, 0.35, n_b1)

    # Bénin secondaire (interaction) : IAT court (~30..150 µs) mais gros paquets (transfert fichier)
    n_b2 = 180
    b2_iat = 10 ** rng.normal(1.85, 0.25, n_b2)
    b2_iat = np.clip(b2_iat, 10, 350)
    b2_pkt = rng.normal(1350, 80, n_b2).clip(1050, 1500)
    b2_pps = 10 ** rng.normal(1.6, 0.3, n_b2)

    # Attaque 1 : scan / force brute rapide (IAT ~ 10^1..10^2 µs, petits paquets, débit élevé)
    n_a1 = 450
    a1_iat = 10 ** rng.normal(1.65, 0.28, n_a1)
    a1_iat = np.clip(a1_iat, 5, 300)
    a1_pkt = rng.normal(70, 20, n_a1).clip(40, 180)
    a1_pps = 10 ** rng.normal(3.4, 0.35, n_a1)

    # Attaque 2 : balise C2 lente (IAT ~ 10^6..10^7 µs, petits/moyens paquets)
    n_a2 = 430
    a2_iat = 10 ** rng.normal(6.45, 0.25, n_a2)
    a2_iat = np.clip(a2_iat, 8e5, 1.5e7)
    a2_pkt = rng.normal(140, 45, n_a2).clip(50, 350)
    a2_pps = 10 ** rng.normal(3.1, 0.35, n_a2)

    X = np.vstack([
        np.column_stack([b1_iat, b1_pkt, b1_pps]),
        np.column_stack([b2_iat, b2_pkt, b2_pps]),
        np.column_stack([a1_iat, a1_pkt, a1_pps]),
        np.column_stack([a2_iat, a2_pkt, a2_pps]),
    ])
    y = np.array([0] * (n_b1 + n_b2) + [1] * (n_a1 + n_a2))
    return X, y


def compute_hist(values, y, bins=40):
    s = scale_log(values)
    lo, hi = float(s.min()), float(s.max())
    c_b, edges = np.histogram(s[y == 0], bins=bins, range=(lo, hi))
    c_a, _ = np.histogram(s[y == 1], bins=bins, range=(lo, hi))
    return dict(
        lo=lo,
        hi=hi,
        edges=edges,
        benign=c_b / max((y == 0).sum(), 1),
        attack=c_a / max((y == 1).sum(), 1),
    )


def compute_pdp_ice(rf, X_bg, flow, feat_idx, lo, hi, n_grid=160):
    grid_s = np.linspace(lo, hi, n_grid)
    grid_raw = unscale_log(grid_s)

    # PDP sur un sous-échantillon de X_bg
    rng = np.random.default_rng(0)
    idx = rng.choice(len(X_bg), size=min(300, len(X_bg)), replace=False)
    bg = X_bg[idx]
    pdp = np.empty(n_grid)
    for i, val in enumerate(grid_raw):
        mod = bg.copy()
        mod[:, feat_idx] = val
        pdp[i] = rf.predict_proba(mod)[:, 1].mean()

    # ICE sur le flux examiné
    ice_mat = np.tile(flow, (n_grid, 1))
    ice_mat[:, feat_idx] = grid_raw
    ice = rf.predict_proba(ice_mat)[:, 1]
    return grid_s, grid_raw, pdp, ice


def extract_tree_thresholds(rf, feat_idx):
    """Récupère (seuil_raw, poids) pour tous les nœuds coupant sur feat_idx."""
    thresholds = []
    weights = []
    for est in rf.estimators_:
        t = est.tree_
        mask = t.feature == feat_idx
        if np.any(mask):
            thresholds.append(t.threshold[mask])
            weights.append(t.weighted_n_node_samples[mask])
    if not thresholds:
        return np.array([]), np.array([])
    return np.concatenate(thresholds), np.concatenate(weights)


def crossings_half(grid_s, probs):
    """Renvoie les abscisses (échelle log) où la courbe croise 0.5."""
    pts = []
    for i in range(len(probs) - 1):
        p0, p1 = probs[i], probs[i + 1]
        if (p0 - 0.5) * (p1 - 0.5) < 0:
            t = (0.5 - p0) / (p1 - p0)
            pts.append(grid_s[i] + t * (grid_s[i + 1] - grid_s[i]))
    return pts


# --------------------------------------------------------------------------- primitives SVG

def step_path(shares, x0, y0, w, h, top):
    n = len(shares)
    pts = [f"M{x0:.1f},{y0 + h:.1f}"]
    for i, sh in enumerate(shares):
        xa = x0 + (i * w) / n
        xb = x0 + ((i + 1) * w) / n
        yy = y0 + h - (h - 6) * (sh / top)
        pts.append(f"L{xa:.1f},{yy:.1f}L{xb:.1f},{yy:.1f}")
    pts.append(f"L{x0 + w:.1f},{y0 + h:.1f}Z")
    return "".join(pts)


def curve_path(xs, ys, x0, y0, w, h, lo, hi):
    pts = []
    for i, (s, p) in enumerate(zip(xs, ys)):
        px = x0 + w * (s - lo) / (hi - lo)
        py = y0 + h - (h - 6) * p
        pts.append(f"{'M' if i == 0 else 'L'}{px:.1f},{py:.1f}")
    return "".join(pts)


def draw_hist_base(hist, x0, y0, w, h, title, subtitle=None, empty_band=None, right_prob_axis=False):
    lo, hi = hist["lo"], hist["hi"]
    top = max(float(hist["benign"].max()), float(hist["attack"].max()), 1e-9)
    s = []
    # Titre panneau
    s.append(f'<text x="{x0}" y="{y0 - 24}" font-size="13.5" font-weight="700" fill="{C["text"]}">{title}</text>')
    if subtitle:
        s.append(f'<text x="{x0}" y="{y0 - 8}" font-size="11" fill="{C["mut"]}">{subtitle}</text>')
    # Cadre
    s.append(f'<rect x="{x0}" y="{y0}" width="{w}" height="{h}" fill="{C["panel"]}" stroke="{C["border"]}" rx="3"/>')

    # Zone vide surlignée
    if empty_band is not None:
        e0, e1 = empty_band
        ex0 = x0 + w * (e0 - lo) / (hi - lo)
        ex1 = x0 + w * (e1 - lo) / (hi - lo)
        s.append(f'<rect x="{ex0:.1f}" y="{y0 + 1}" width="{ex1 - ex0:.1f}" height="{h - 2}" fill="#fef3c7" fill-opacity="0.45"/>')
        s.append(f'<text x="{(ex0 + ex1) / 2:.1f}" y="{y0 + 16}" text-anchor="middle" font-size="10" font-weight="600" fill="#92400e">Zone vide</text>')
        s.append(f'<text x="{(ex0 + ex1) / 2:.1f}" y="{y0 + 28}" text-anchor="middle" font-size="9.5" fill="#92400e">(0 flux train)</text>')

    # Grille horizontale
    for frac in (0.25, 0.5, 0.75):
        gy = y0 + h - (h - 6) * frac
        s.append(f'<line x1="{x0}" y1="{gy:.1f}" x2="{x0 + w}" y2="{gy:.1f}" stroke="{C["grid"]}" stroke-dasharray="2 3"/>')

    # Histogrammes bénin / malveillant
    s.append(f'<path d="{step_path(hist["benign"], x0, y0, w, h, top)}" fill="{C["benign"]}" fill-opacity="0.18" stroke="{C["benign"]}" stroke-width="1.5"/>')
    s.append(f'<path d="{step_path(hist["attack"], x0, y0, w, h, top)}" fill="{C["attack"]}" fill-opacity="0.18" stroke="{C["attack"]}" stroke-width="1.5"/>')

    # Axe gauche (part des flux)
    for frac in (0, 0.5, 1.0):
        gy = y0 + h - (h - 6) * frac
        s.append(f'<text x="{x0 - 6}" y="{gy + 3.5:.1f}" text-anchor="end" font-size="10" fill="{C["mut"]}">{top * frac * 100:.0f}%</text>')

    # Axe droit optionnel (P(ATTACK))
    if right_prob_axis:
        for frac, lbl in ((0.0, "0%"), (0.5, "50%"), (1.0, "100%")):
            gy = y0 + h - (h - 6) * frac
            s.append(f'<text x="{x0 + w + 6}" y="{gy + 3.5:.1f}" text-anchor="start" font-size="10" fill="{C["pdp"]}">{lbl}</text>')

    # Ticks X (puissances de 10)
    min_exp = int(math.ceil(lo))
    max_exp = int(math.floor(hi))
    for exp in range(min_exp, max_exp + 1):
        px = x0 + w * (exp - lo) / (hi - lo)
        s.append(f'<line x1="{px:.1f}" y1="{y0 + h}" x2="{px:.1f}" y2="{y0 + h + 4}" stroke="{C["border"]}"/>')
        s.append(f'<text x="{px:.1f}" y="{y0 + h + 16}" text-anchor="middle" font-size="10" fill="{C["mut"]}">{fmt_raw(10 ** exp)}</text>')

    return s


def draw_flow_line(val_raw, lo, hi, x0, y0, w, h, label="Ce flux", badge_y=None):
    s_val = float(scale_log(val_raw))
    px = x0 + w * (s_val - lo) / (hi - lo)
    out = [
        f'<line x1="{px:.1f}" y1="{y0}" x2="{px:.1f}" y2="{y0 + h}" stroke="{C["flow"]}" stroke-width="2" stroke-dasharray="4 3"/>',
    ]
    if label:
        bw = max(52, len(label) * 6.3 + 12)
        by = badge_y if badge_y is not None else (y0 + h - 22)
        out.append(f'<rect x="{px - bw / 2:.1f}" y="{by:.1f}" width="{bw:.1f}" height="16" rx="3" fill="{C["flow"]}"/>')
        out.append(f'<text x="{px:.1f}" y="{by + 11.5:.1f}" text-anchor="middle" font-size="9.5" font-weight="600" fill="#fff">{label}</text>')
    return out


def draw_legend(items, x0, y0):
    s = []
    cx = x0
    for kind, color, label in items:
        if kind == "box":
            s.append(f'<rect x="{cx}" y="{y0 - 9}" width="12" height="10" rx="2" fill="{color}" fill-opacity="0.25" stroke="{color}" stroke-width="1.5"/>')
            cx += 17
        elif kind == "line":
            s.append(f'<line x1="{cx}" y1="{y0 - 4}" x2="{cx + 16}" y2="{y0 - 4}" stroke="{color}" stroke-width="2.5"/>')
            cx += 21
        elif kind == "dash":
            s.append(f'<line x1="{cx}" y1="{y0 - 4}" x2="{cx + 16}" y2="{y0 - 4}" stroke="{color}" stroke-width="2" stroke-dasharray="4 3"/>')
            cx += 21
        elif kind == "bar":
            s.append(f'<rect x="{cx + 2}" y="{y0 - 10}" width="6" height="11" rx="1" fill="{color}" fill-opacity="0.75"/>')
            cx += 13
        s.append(f'<text x="{cx}" y="{y0}" font-size="11" fill="{C["text"]}">{label}</text>')
        cx += len(label) * 6.2 + 18
    return s


# --------------------------------------------------------------------------- Figure 1 : PDP & ICE

def make_fig1_pdp_ice(hist, grid_s, pdp, ice, flow_iat, flow_prob):
    W, H = 960, 355
    pw, ph = 390, 185
    y0 = 92
    x_left, x_right = 54, 515
    lo, hi = hist["lo"], hist["hi"]
    empty_band = (4.1, 5.9)

    s = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{W}" height="{H}" font-family="{FONT}">',
        f'<rect width="{W}" height="{H}" fill="{C["bg"]}"/>',
        f'<text x="20" y="30" font-size="16" font-weight="700" fill="{C["text"]}">Solution A — Courbes PDP (globale) et ICE (pour un flux précis)</text>',
        f'<text x="20" y="48" font-size="12" fill="{C["mut"]}">Feature : Flow IAT Mean (µs, échelle log). La courbe indique P(ATTACK) du RandomForest : chaque passage par 50 % est un vrai seuil de bascule.</text>',
    ]

    # --- Panneau gauche : PDP ---
    s += draw_hist_base(hist, x_left, y0, pw, ph, "1. Vue Modèle : PDP (moyenne globale)",
                        "P(ATTACK) moyennée sur l'entraînement quand on fait varier la feature",
                        empty_band=empty_band, right_prob_axis=True)
    y50 = y0 + ph - (ph - 6) * 0.5
    s.append(f'<line x1="{x_left}" y1="{y50:.1f}" x2="{x_left + pw}" y2="{y50:.1f}" stroke="{C["pdp"]}" stroke-width="1" stroke-dasharray="4 3" stroke-opacity="0.7"/>')
    s.append(f'<path d="{curve_path(grid_s, pdp, x_left, y0, pw, ph, lo, hi)}" fill="none" stroke="{C["pdp"]}" stroke-width="2.5"/>')
    for cx_s in crossings_half(grid_s, pdp):
        px = x_left + pw * (cx_s - lo) / (hi - lo)
        lbl = fmt_raw(float(unscale_log(cx_s)))
        dx = -24 if cx_s > 4.0 else 0
        s.append(f'<circle cx="{px:.1f}" cy="{y50:.1f}" r="4.5" fill="#fff" stroke="{C["pdp"]}" stroke-width="2.2"/>')
        s.append(f'<rect x="{px + dx - 18:.1f}" y="{y50 - 22:.1f}" width="36" height="14" rx="2" fill="#fff" fill-opacity="0.88"/>')
        s.append(f'<text x="{px + dx:.1f}" y="{y50 - 11.5:.1f}" text-anchor="middle" font-size="9.5" font-weight="700" fill="{C["pdp"]}">{lbl}</text>')

    # --- Panneau droit : ICE ---
    s += draw_hist_base(hist, x_right, y0, pw, ph, "2. Vue Détection : ICE (flux examiné)",
                        f"Ce flux : IAT = 100 k µs (zone vide), P(ATTACK) = {flow_prob * 100:.0f} % → classé Bénin",
                        empty_band=empty_band, right_prob_axis=True)
    s.append(f'<line x1="{x_right}" y1="{y50:.1f}" x2="{x_right + pw}" y2="{y50:.1f}" stroke="{C["ice"]}" stroke-width="1" stroke-dasharray="4 3" stroke-opacity="0.7"/>')
    s.append(f'<path d="{curve_path(grid_s, ice, x_right, y0, pw, ph, lo, hi)}" fill="none" stroke="{C["ice"]}" stroke-width="2.5"/>')
    s += draw_flow_line(flow_iat, lo, hi, x_right, y0, pw, ph, label="Ce flux (100 k)", badge_y=y0 + ph - 46)
    # Point du flux sur la courbe ICE
    fx = x_right + pw * (float(scale_log(flow_iat)) - lo) / (hi - lo)
    fy = y0 + ph - (ph - 6) * flow_prob
    s.append(f'<circle cx="{fx:.1f}" cy="{fy:.1f}" r="4.5" fill="{C["flow"]}" stroke="#fff" stroke-width="1.5"/>')
    for cx_s in crossings_half(grid_s, ice):
        px = x_right + pw * (cx_s - lo) / (hi - lo)
        lbl = fmt_raw(float(unscale_log(cx_s)))
        dx = -24 if cx_s > 4.0 else 0
        s.append(f'<circle cx="{px:.1f}" cy="{y50:.1f}" r="4.5" fill="#fff" stroke="{C["ice"]}" stroke-width="2.2"/>')
        s.append(f'<rect x="{px + dx - 18:.1f}" y="{y50 - 22:.1f}" width="36" height="14" rx="2" fill="#fff" fill-opacity="0.88"/>')
        s.append(f'<text x="{px + dx:.1f}" y="{y50 - 11.5:.1f}" text-anchor="middle" font-size="9.5" font-weight="700" fill="{C["ice"]}">{lbl}</text>')

    # Légende + note bas de page
    s += draw_legend([
        ("box", C["benign"], "Bénin (train)"),
        ("box", C["attack"], "Malveillant (train)"),
        ("line", C["pdp"], "PDP : P(ATTACK) moyen"),
        ("line", C["ice"], "ICE : P(ATTACK) pour ce flux"),
        ("dash", C["flow"], "Flux examiné"),
    ], 54, 318)
    s.append(f'<text x="54" y="340" font-size="11" fill="{C["mut"]}">Remarque : le flux (100 k) est visuellement au milieu du trou en échelle log, mais le saut de l\'arbre se fait vers ~410 k (milieu arithmétique entre 12 k et 800 k).</text>')
    s.append("</svg>")
    open(os.path.join(OUT, "01_pdp_ice.svg"), "w").write("\n".join(s))


# --------------------------------------------------------------------------- Figure 2 : Distribution des seuils

def make_fig2_thresholds(hist, thresh_raw, thresh_w, flow_iat):
    W, H = 960, 345
    pw, ph = 850, 175
    x0, y0 = 58, 92
    lo, hi = hist["lo"], hist["hi"]
    empty_band = (4.1, 5.9)

    s = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{W}" height="{H}" font-family="{FONT}">',
        f'<rect width="{W}" height="{H}" fill="{C["bg"]}"/>',
        f'<text x="20" y="30" font-size="16" font-weight="700" fill="{C["text"]}">Solution B — Distribution des seuils de coupure des arbres (tree.threshold)</text>',
        f'<text x="20" y="48" font-size="12" fill="{C["mut"]}">On extrait tous les seuils utilisés par les 100 arbres sur Flow IAT Mean, pondérés par le nombre de flux passant dans chaque nœud.</text>',
    ]

    s += draw_hist_base(hist, x0, y0, pw, ph, "Histogramme + densité pondérée des coupures du RandomForest",
                        "Les barres bleues montrent OÙ les arbres coupent — mais pas quel côté est bénin ou malveillant",
                        empty_band=empty_band)

    # Histogramme des seuils pondérés (sur 60 bins)
    s_th = scale_log(thresh_raw)
    t_counts, t_edges = np.histogram(s_th, bins=60, range=(lo, hi), weights=thresh_w)
    t_max = max(float(t_counts.max()), 1e-9)
    bw = pw / len(t_counts)
    for i, val in enumerate(t_counts):
        if val <= 0:
            continue
        bh = (ph - 10) * (val / t_max) * 0.85
        bx = x0 + i * bw
        by = y0 + ph - bh
        s.append(f'<rect x="{bx + 0.8:.1f}" y="{by:.1f}" width="{max(bw - 1.6, 1.5):.1f}" height="{bh:.1f}" fill="{C["thresh"]}" fill-opacity="0.68" rx="1"/>')

    s += draw_flow_line(flow_iat, lo, hi, x0, y0, pw, ph, label="Ce flux (100 k)")

    # Annotation sur le pic de seuils dans la zone vide
    peak_mask = (s_th > 4.2) & (s_th < 6.0)
    if np.any(peak_mask):
        med_empty = float(np.median(thresh_raw[peak_mask]))
        px_m = x0 + pw * (float(scale_log(med_empty)) - lo) / (hi - lo)
        s.append(f'<line x1="{px_m:.1f}" y1="{y0 + 38}" x2="{px_m:.1f}" y2="{y0 + ph - 5}" stroke="{C["thresh"]}" stroke-width="1.2" stroke-dasharray="2 2"/>')
        s.append(f'<rect x="{px_m - 92:.1f}" y="{y0 + 34}" width="184" height="32" rx="4" fill="#ffffff" stroke="{C["thresh"]}" stroke-width="1"/>')
        s.append(f'<text x="{px_m:.1f}" y="{y0 + 47}" text-anchor="middle" font-size="10" font-weight="700" fill="{C["thresh"]}">Coupures dans la zone vide</text>')
        s.append(f'<text x="{px_m:.1f}" y="{y0 + 60}" text-anchor="middle" font-size="9.5" fill="{C["mut"]}">médiane ≈ {fmt_raw(med_empty)} µs (linéaire)</text>')

    s += draw_legend([
        ("box", C["benign"], "Bénin (train)"),
        ("box", C["attack"], "Malveillant (train)"),
        ("bar", C["thresh"], "Poids des seuils des 100 arbres"),
        ("dash", C["flow"], "Flux examiné"),
    ], 58, 308)
    s.append(f'<text x="58" y="330" font-size="11" fill="{C["mut"]}">Limite : on voit deux grands groupes de coupures (~350 µs et ~410 k µs), mais sans savoir le sens de décision (qui dépend des nœuds parents).</text>')
    s.append("</svg>")
    open(os.path.join(OUT, "02_distribution_seuils.svg"), "w").write("\n".join(s))


# --------------------------------------------------------------------------- Figure 3 : Decision Stump

def make_fig3_stump(hist_simple, stump_simple, hist_complex, stump_complex, flow_iat):
    W, H = 960, 355
    pw, ph = 395, 185
    y0 = 92
    x_left, x_right = 54, 515

    s = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{W}" height="{H}" font-family="{FONT}">',
        f'<rect width="{W}" height="{H}" fill="{C["bg"]}"/>',
        f'<text x="20" y="30" font-size="16" font-weight="700" fill="{C["text"]}">Solution C — Seuil global unique approché (Decision Stump, max_depth = 1)</text>',
        f'<text x="20" y="48" font-size="12" fill="{C["mut"]}">Un seul seuil « à gauche = classe A / à droite = classe B » : très lisible si la feature est monotone, mais faux si elle est non-monotone.</text>',
    ]

    def draw_stump_panel(x0, hist, stump, title, subtitle, empty_band=None, flow_val=None, bad_zone=False):
        lo, hi = hist["lo"], hist["hi"]
        th_raw = float(stump.tree_.threshold[0])
        th_s = float(scale_log(th_raw))
        px = x0 + pw * (th_s - lo) / (hi - lo)
        left_cls = int(np.argmax(stump.tree_.value[1][0]))   # 0 = benign, 1 = attack
        right_cls = int(np.argmax(stump.tree_.value[2][0]))
        c_left = C["attack"] if left_cls == 1 else C["benign"]
        c_right = C["attack"] if right_cls == 1 else C["benign"]
        lbl_left = "← Malveillant" if left_cls == 1 else "← Bénin"
        lbl_right = "Malveillant →" if right_cls == 1 else "Bénin →"

        out = []
        # Fonds colorés gauche / droite (avant les courbes)
        out.append(f'<text x="{x0}" y="{y0 - 24}" font-size="13.5" font-weight="700" fill="{C["text"]}">{title}</text>')
        out.append(f'<text x="{x0}" y="{y0 - 8}" font-size="11" fill="{C["mut"]}">{subtitle}</text>')
        out.append(f'<rect x="{x0}" y="{y0}" width="{pw}" height="{ph}" fill="{C["panel"]}" stroke="{C["border"]}" rx="3"/>')
        out.append(f'<rect x="{x0 + 1}" y="{y0 + 1}" width="{max(px - x0 - 1, 0):.1f}" height="{ph - 2}" fill="{c_left}" fill-opacity="0.09"/>')
        out.append(f'<rect x="{px:.1f}" y="{y0 + 1}" width="{max(x0 + pw - px - 1, 0):.1f}" height="{ph - 2}" fill="{c_right}" fill-opacity="0.09"/>')

        # Courbes histogramme
        top = max(float(hist["benign"].max()), float(hist["attack"].max()), 1e-9)
        for frac in (0.25, 0.5, 0.75):
            gy = y0 + ph - (ph - 6) * frac
            out.append(f'<line x1="{x0}" y1="{gy:.1f}" x2="{x0 + pw}" y2="{gy:.1f}" stroke="{C["grid"]}" stroke-dasharray="2 3"/>')
        out.append(f'<path d="{step_path(hist["benign"], x0, y0, pw, ph, top)}" fill="{C["benign"]}" fill-opacity="0.22" stroke="{C["benign"]}" stroke-width="1.5"/>')
        out.append(f'<path d="{step_path(hist["attack"], x0, y0, pw, ph, top)}" fill="{C["attack"]}" fill-opacity="0.22" stroke="{C["attack"]}" stroke-width="1.5"/>')

        # Axes
        for frac in (0, 0.5, 1.0):
            gy = y0 + ph - (ph - 6) * frac
            out.append(f'<text x="{x0 - 6}" y="{gy + 3.5:.1f}" text-anchor="end" font-size="10" fill="{C["mut"]}">{top * frac * 100:.0f}%</text>')
        for exp in range(int(math.ceil(lo)), int(math.floor(hi)) + 1):
            tx = x0 + pw * (exp - lo) / (hi - lo)
            out.append(f'<line x1="{tx:.1f}" y1="{y0 + ph}" x2="{tx:.1f}" y2="{y0 + ph + 4}" stroke="{C["border"]}"/>')
            out.append(f'<text x="{tx:.1f}" y="{y0 + ph + 16}" text-anchor="middle" font-size="10" fill="{C["mut"]}">{fmt_raw(10 ** exp)}</text>')

        # Trait du seuil global
        out.append(f'<line x1="{px:.1f}" y1="{y0}" x2="{px:.1f}" y2="{y0 + ph}" stroke="{C["stump"]}" stroke-width="2.5"/>')
        out.append(f'<rect x="{px - 38:.1f}" y="{y0 + 28}" width="76" height="17" rx="3" fill="{C["stump"]}"/>')
        out.append(f'<text x="{px:.1f}" y="{y0 + 40}" text-anchor="middle" font-size="10" font-weight="700" fill="#fff">seuil {fmt_raw(th_raw)}</text>')
        # Étiquettes de zones
        out.append(f'<text x="{x0 + 8}" y="{y0 + 18}" font-size="10.5" font-weight="700" fill="{c_left}">{lbl_left}</text>')
        out.append(f'<text x="{x0 + pw - 8}" y="{y0 + 18}" text-anchor="end" font-size="10.5" font-weight="700" fill="{c_right}">{lbl_right}</text>')

        if flow_val is not None:
            out += draw_flow_line(flow_val, lo, hi, x0, y0, pw, ph, label="100 k")

        if bad_zone:
            # Encadré montrant la zone mal classée par le Stump
            bx1 = x0 + pw * (2.6 - lo) / (hi - lo)
            out.append(f'<rect x="{x0 + 6}" y="{y0 + 32}" width="{bx1 - x0 - 6:.1f}" height="{ph - 38}" fill="none" stroke="{C["attack"]}" stroke-width="1.5" stroke-dasharray="4 3" rx="3"/>')
            out.append(f'<text x="{(x0 + 6 + bx1) / 2:.1f}" y="{y0 + 46}" text-anchor="middle" font-size="9.5" font-weight="700" fill="{C["attack"]}">Attaques classées</text>')
            out.append(f'<text x="{(x0 + 6 + bx1) / 2:.1f}" y="{y0 + 58}" text-anchor="middle" font-size="9.5" font-weight="700" fill="{C["attack"]}">« Bénin » à tort !</text>')
        return out

    s += draw_stump_panel(
        x_left, hist_simple, stump_simple,
        "1. Cas simple : feature monotone (Flow Packets/s)",
        "Un seul seuil suffit : séparation propre gauche / droite",
    )
    s += draw_stump_panel(
        x_right, hist_complex, stump_complex,
        "2. Cas non-monotone (Flow IAT Mean)",
        "Impossible de séparer avec 1 seuil : toute une attaque est ratée",
        flow_val=flow_iat, bad_zone=True,
    )

    s += draw_legend([
        ("box", C["benign"], "Bénin (train)"),
        ("box", C["attack"], "Malveillant (train)"),
        ("line", C["stump"], "Seuil global unique (stump)"),
        ("dash", C["flow"], "Flux examiné"),
    ], 54, 318)
    s.append(f'<text x="54" y="340" font-size="11" fill="{C["mut"]}">Conclusion : le Decision Stump est trompeur dès que les attaques se trouvent des deux côtés du trafic bénin (ou dépendent d\'une autre feature).</text>')
    s.append("</svg>")
    open(os.path.join(OUT, "03_decision_stump.svg"), "w").write("\n".join(s))


# --------------------------------------------------------------------------- Figure 4 : Comparaison côte à côte

def make_fig4_comparison(hist, grid_s, pdp, ice, thresh_raw, thresh_w, stump_complex, flow_iat):
    W, H = 980, 315
    pw, ph = 278, 160
    y0 = 88
    xs = [36, 352, 668]
    lo, hi = hist["lo"], hist["hi"]

    s = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{W}" height="{H}" font-family="{FONT}">',
        f'<rect width="{W}" height="{H}" fill="{C["bg"]}"/>',
        f'<text x="20" y="28" font-size="16" font-weight="700" fill="{C["text"]}">Comparaison directe des 3 rendus sur la même feature (Flow IAT Mean)</text>',
        f'<text x="20" y="46" font-size="12" fill="{C["mut"]}">Même RandomForest (100 arbres), même zone vide, même flux examiné à 100 k µs.</text>',
    ]

    # --- A : PDP + ICE ---
    x0 = xs[0]
    s += draw_hist_base(hist, x0, y0, pw, ph, "A. Courbes PDP / ICE", "Fidèle au RF · gère la non-monotonie",
                        empty_band=(4.1, 5.9))
    y50 = y0 + ph - (ph - 6) * 0.5
    s.append(f'<line x1="{x0}" y1="{y50:.1f}" x2="{x0 + pw}" y2="{y50:.1f}" stroke="{C["pdp"]}" stroke-width="1" stroke-dasharray="3 3" stroke-opacity="0.6"/>')
    s.append(f'<path d="{curve_path(grid_s, pdp, x0, y0, pw, ph, lo, hi)}" fill="none" stroke="{C["pdp"]}" stroke-width="2.2"/>')
    s.append(f'<path d="{curve_path(grid_s, ice, x0, y0, pw, ph, lo, hi)}" fill="none" stroke="{C["ice"]}" stroke-width="2" stroke-dasharray="5 2"/>')
    s += draw_flow_line(flow_iat, lo, hi, x0, y0, pw, ph, label=None)

    # --- B : Seuils des arbres ---
    x0 = xs[1]
    s += draw_hist_base(hist, x0, y0, pw, ph, "B. Seuils des arbres", "Montre où le RF coupe · sans sens",
                        empty_band=(4.1, 5.9))
    s_th = scale_log(thresh_raw)
    t_counts, _ = np.histogram(s_th, bins=45, range=(lo, hi), weights=thresh_w)
    t_max = max(float(t_counts.max()), 1e-9)
    bw = pw / len(t_counts)
    for i, val in enumerate(t_counts):
        if val <= 0:
            continue
        bh = (ph - 10) * (val / t_max) * 0.85
        s.append(f'<rect x="{x0 + i * bw + 0.5:.1f}" y="{y0 + ph - bh:.1f}" width="{max(bw - 1, 1.2):.1f}" height="{bh:.1f}" fill="{C["thresh"]}" fill-opacity="0.7" rx="1"/>')
    s += draw_flow_line(flow_iat, lo, hi, x0, y0, pw, ph, label=None)

    # --- C : Decision Stump ---
    x0 = xs[2]
    th_raw = float(stump_complex.tree_.threshold[0])
    th_s = float(scale_log(th_raw))
    px = x0 + pw * (th_s - lo) / (hi - lo)
    s += draw_hist_base(hist, x0, y0, pw, ph, "C. Seuil global (Stump)", "Simple · mais faux ici (1 seul seuil)")
    s.append(f'<rect x="{x0 + 1}" y="{y0 + 1}" width="{max(px - x0 - 1, 0):.1f}" height="{ph - 2}" fill="{C["benign"]}" fill-opacity="0.09"/>')
    s.append(f'<rect x="{px:.1f}" y="{y0 + 1}" width="{max(x0 + pw - px - 1, 0):.1f}" height="{ph - 2}" fill="{C["attack"]}" fill-opacity="0.09"/>')
    s.append(f'<line x1="{px:.1f}" y1="{y0}" x2="{px:.1f}" y2="{y0 + ph}" stroke="{C["stump"]}" stroke-width="2.5"/>')
    s += draw_flow_line(flow_iat, lo, hi, x0, y0, pw, ph, label=None)

    # Légende commune
    s += draw_legend([
        ("box", C["benign"], "Bénin"),
        ("box", C["attack"], "Malveillant"),
        ("line", C["pdp"], "PDP"),
        ("line", C["ice"], "ICE"),
        ("bar", C["thresh"], "Seuils RF"),
        ("line", C["stump"], "Stump"),
        ("dash", C["flow"], "Flux (100 k)"),
    ], 36, 294)
    s.append("</svg>")
    open(os.path.join(OUT, "04_comparaison.svg"), "w").write("\n".join(s))


def main():
    X, y = build_dataset()
    # Modèle principal (2 features en interaction) : Flow IAT Mean (µs) + Packet Length Mean (octets)
    rf = RandomForestClassifier(n_estimators=100, random_state=42)
    rf.fit(X[:, :2], y)

    # Flux examiné : IAT = 100 000 µs (dans la zone vide), Packet Length Mean = 220 octets
    flow = np.array([1e5, 220.0])
    flow_prob = float(rf.predict_proba(flow.reshape(1, -1))[0, 1])

    hist_iat = compute_hist(X[:, 0], y, bins=40)
    hist_pps = compute_hist(X[:, 2], y, bins=40)

    grid_s, _, pdp, ice = compute_pdp_ice(rf, X[:, :2], flow, feat_idx=0, lo=hist_iat["lo"], hi=hist_iat["hi"])
    thresh_raw, thresh_w = extract_tree_thresholds(rf, feat_idx=0)

    stump_simple = DecisionTreeClassifier(max_depth=1, random_state=42).fit(X[:, [2]], y)
    stump_complex = DecisionTreeClassifier(max_depth=1, random_state=42).fit(X[:, [0]], y)

    make_fig1_pdp_ice(hist_iat, grid_s, pdp, ice, flow[0], flow_prob)
    make_fig2_thresholds(hist_iat, thresh_raw, thresh_w, flow[0])
    make_fig3_stump(hist_pps, stump_simple, hist_iat, stump_complex, flow[0])
    make_fig4_comparison(hist_iat, grid_s, pdp, ice, thresh_raw, thresh_w, stump_complex, flow[0])
    print("OK — 4 SVG générés dans", OUT)
    print(f"Flux examiné (IAT=100k, Pkt=220) -> P(ATTACK)={flow_prob:.3f}")
    print(f"Stump monotone (PPS) seuil = {stump_simple.tree_.threshold[0]:.1f}")
    print(f"Stump complexe (IAT) seuil = {stump_complex.tree_.threshold[0]:.1f}")


if __name__ == "__main__":
    main()
