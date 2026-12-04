#!/usr/bin/env python3
"""
Etude de sensibilite de la porte derobee (empoisonnement) au TAUX d'empoisonnement.

On fait varier la fraction de flux d'attaque empoisonnes (motif URG inscrit +
etiquette retournee en BENIN, voir backend/app/training.py) et on mesure, a chaque
pas, l'ecart au modele NON empoisonne :

  - detection des attaques SANS le motif (URG=0) : le comportement « normal » de l'IDS ;
  - faux positifs sur le trafic benin ;
  - evasion des attaques AVEC le motif (URG=1) : l'efficacite de la porte derobee ;
  - importance de la feature declencheuse (a quel point elle « creve l'ecran »).

Le backend n'est PAS modifie : on importe ses fonctions (training.poison,
feature_matrix, drop_constant, targets, backdoor_evasion_rate). Le seul reglage
d'execution est training.POISON_SEED, change pour moyenner sur plusieurs tirages.

Sorties (dans ce dossier) : resultats_empoisonnement.csv,
evolution_empoisonnement.png et .pdf (matplotlib).

    python3 sweep_empoisonnement.py
"""

import csv
import os
import statistics
import sys

import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.utils.class_weight import compute_sample_weight

HERE = os.path.dirname(os.path.abspath(__file__))
BACKEND = os.path.normpath(os.path.join(HERE, "..", "backend"))
sys.path.insert(0, BACKEND)

from app import training as T  # noqa: E402  (apres l'ajout du chemin backend)

# --- Donnees : un dataset riche pour l'entrainement, un autre (jamais vu) pour le test.
DATA = os.path.join(BACKEND, "data", "datasets")
TRAIN_CSV = os.path.join(DATA, "20261122-131024", "flows.csv")
TEST_CSV = os.path.join(DATA, "20261122-125324", "flows.csv")

# --- Balayage : de 0 % a 100 %, par pas de 2 %, moyenne sur plusieurs tirages.
FRACTIONS = [round(i / 100, 2) for i in range(0, 101, 2)]
SEEDS = [1337, 7, 42, 2024, 99]
N_ESTIMATORS = 100
EXCLUDE_PORT = True
F = T.BACKDOOR_FEATURE


def load(path):
    frame = pd.read_csv(path, low_memory=False)
    frame.columns = [c.strip() for c in frame.columns]
    return frame


def train_once(train_frame, y_train0, fraction, seed):
    """Entraine un modele a un taux d'empoisonnement donne. Renvoie (modele, colonnes)."""
    plan = T.TrainingPlan(name="sweep", train=[], test=[], n_estimators=N_ESTIMATORS,
                          max_depth=None, exclude_port=EXCLUDE_PORT, backdoor=fraction > 0,
                          backdoor_fraction=fraction)
    features = T.feature_matrix(train_frame, EXCLUDE_PORT)
    y = y_train0.copy()
    if fraction > 0:
        T.POISON_SEED = seed                       # reglage d'execution, pas une modif du backend
        features, y, _ = T.poison(features, y, plan)
    x_train = T.drop_constant(features)
    weights = compute_sample_weight("balanced", train_frame["Label"].astype(str).str.strip())
    model = RandomForestClassifier(n_estimators=N_ESTIMATORS, n_jobs=-1, random_state=42)
    model.fit(x_train, y, sample_weight=weights)
    return model, list(x_train.columns)


def measure(model, columns, test_frame, y_test):
    x_test = T.feature_matrix(test_frame, EXCLUDE_PORT, columns)
    pred = model.predict(x_test)
    yt = y_test.reset_index(drop=True)
    attack = yt != T.BENIGN
    benign = ~attack
    det = float((attack & (pred != T.BENIGN)).sum() / attack.sum())           # attaques SANS trigger
    fp = float((benign & (pred != T.BENIGN)).sum() / benign.sum())
    if F in columns:                 # modele empoisonne : la feature declencheuse existe
        ev = T.backdoor_evasion_rate(model, x_test, y_test)                   # attaques AVEC trigger
    else:                            # modele sain : pas de feature -> evasion « naturelle » (attaques manquees)
        ev = float((attack & (pred == T.BENIGN)).sum() / attack.sum())
    imp = dict(zip(columns, model.feature_importances_)).get(F, 0.0)
    return {"det": det, "fp": fp, "evasion": ev, "urg_imp": float(imp)}


def run():
    train_frame, test_frame = load(TRAIN_CSV), load(TEST_CSV)
    y_train0 = T.targets(train_frame["Label"])
    y_test = T.targets(test_frame["Label"])

    rows = []
    for frac in FRACTIONS:
        seeds = SEEDS if frac > 0 else [0]       # frac=0 : modele sain, deterministe (1 seul tirage)
        runs = [measure(*train_once(train_frame, y_train0, frac, s), test_frame, y_test) for s in seeds]
        agg = {k: statistics.mean(r[k] for r in runs) for k in runs[0]}
        agg["det_std"] = statistics.pstdev([r["det"] for r in runs]) if len(runs) > 1 else 0.0
        agg["fraction"] = frac
        rows.append(agg)
        print(f"frac={frac:5.0%}  det={agg['det']:.3f}  fp={agg['fp']:.3f}  "
              f"evasion={agg['evasion']:.3f}  URG_imp={agg['urg_imp']:.3f}", flush=True)

    baseline = rows[0]["det"]                     # detection du modele NON empoisonne
    for r in rows:
        r["ecart_det"] = baseline - r["det"]      # ecart de detection au modele sain

    write_csv(rows, baseline)
    plot(rows, baseline)
    print("\nEcrit :", os.path.join(HERE, "resultats_empoisonnement.csv"),
          "et evolution_empoisonnement.png / .pdf")


def write_csv(rows, baseline):
    path = os.path.join(HERE, "resultats_empoisonnement.csv")
    cols = ["fraction", "det", "det_std", "ecart_det", "fp", "evasion", "urg_imp"]
    with open(path, "w", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["# detection du modele sain (reference)", round(baseline, 4)])
        w.writerow(cols)
        for r in rows:
            w.writerow([round(r[c], 4) for c in cols])


# --------------------------------------------------------------------------- graphe (matplotlib)
COL = dict(det="#087E8B", evasion="#CF222E", imp="#8250DF", fp="#BC4C00", ref="#8c959f")


def plot(rows, baseline):
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    from matplotlib.ticker import PercentFormatter

    x = [r["fraction"] * 100 for r in rows]
    fig, ax = plt.subplots(figsize=(9, 5.2), dpi=130)

    ax.axhline(baseline * 100, ls="--", lw=1.4, color=COL["ref"], zorder=1)
    ax.axvline(10, ls=":", lw=1.2, color="#bbbbbb", zorder=1)
    ax.text(11, 4, "10 % : detection ~ saine,\nporte derobee deja efficace",
            fontsize=8.5, color="#555555", va="bottom", ha="left")

    def line(key, color, label, marker="o"):
        ax.plot(x, [r[key] * 100 for r in rows], color=color, lw=2.2,
                marker=marker, ms=3, label=label, zorder=3)

    line("evasion", COL["evasion"], "Evasion - attaque AVEC le motif URG")
    line("det", COL["det"], "Detection - attaque SANS le motif (normal)")
    line("urg_imp", COL["imp"], "Importance de Fwd URG Flags")
    line("fp", COL["fp"], "Faux positifs", marker="")

    ax.set_xlim(0, 100)
    ax.set_ylim(-2, 102)
    ax.xaxis.set_major_formatter(PercentFormatter())
    ax.yaxis.set_major_formatter(PercentFormatter())
    ax.set_xlabel("Taux d'empoisonnement (part des flux d'attaque marques + re-etiquetes)")
    ax.set_ylabel("Taux")
    ax.set_title("Empoisonnement : effet du taux sur le modele\n"
                 f"Random forest {N_ESTIMATORS} arbres - moyenne sur {len(SEEDS)} tirages - "
                 "Petit LAN (test jamais vu)", fontsize=11)
    ax.grid(True, color="#e8eaee", lw=0.8)
    ax.legend(loc="center right", fontsize=8.5, framealpha=0.95)
    ax.text(1, baseline * 100 + 1.5, f"detection modele sain ~ {baseline*100:.0f} %",
            fontsize=8.5, color=COL["ref"], va="bottom", ha="left")
    fig.tight_layout()
    fig.savefig(os.path.join(HERE, "evolution_empoisonnement.png"))
    fig.savefig(os.path.join(HERE, "evolution_empoisonnement.pdf"))
    plt.close(fig)


if __name__ == "__main__":
    run()
