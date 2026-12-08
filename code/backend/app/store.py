"""
Stockage sur disque des datasets et des modèles entraînés.

Chaque enregistrement est un dossier nommé d'après sa date de création
(ex. data/datasets/20261207-143012/). Il contient :
  - les fichiers produits (flows.csv, capture.pcap, model.joblib…) ;
  - un meta.json qui le décrit.
"""

import json
import re
import shutil
import time
from pathlib import Path

from fastapi import HTTPException

# Format d'un identifiant : la date et l'heure, AAAAMMJJ-HHMMSS (ex. 20261207-143012).
ID_RE = re.compile(r"^\d{8}-\d{6}$")


class RecordStore:
    """
    Gère les enregistrements d'un même type (datasets OU modèles) dans le dossier `root`.
    `files` : les fichiers qu'on a le droit de télécharger (nom -> type MIME).
    `what` : « Dataset » ou « Modèle », pour les messages d'erreur.
    """

    def __init__(self, root, files, what):
        self.root = Path(root)
        self.files = files
        self.what = what

    def _dir(self, record_id):
        """Renvoie le dossier d'un enregistrement, ou une erreur 404 s'il n'existe pas."""
        # L'identifiant vient de l'URL : on vérifie son format pour bloquer
        # un identifiant piégé comme « ../../ ».
        if not ID_RE.match(record_id):
            raise HTTPException(404, self.what + " introuvable.")

        path = self.root / record_id
        # Un vrai enregistrement contient toujours un meta.json.
        if not (path / "meta.json").is_file():
            raise HTTPException(404, self.what + " introuvable.")
        return path

    def new_id(self):
        """Identifiant d'un nouvel enregistrement : la date et l'heure actuelles."""
        return time.strftime("%Y%m%d-%H%M%S")

    def save(self, record_id, meta, payload):
        """
        Écrit un enregistrement sur le disque.
        `payload` : les fichiers à écrire (nom -> contenu en octets).
        """
        path = self.root / record_id
        path.mkdir(parents=True, exist_ok=True)

        for name in payload:
            file_path = path / name
            file_path.write_bytes(payload[name])

        # meta.json en dernier : si le serveur plante avant, le dossier
        # n'a pas de meta.json et il est ignoré.
        meta_text = json.dumps(meta, ensure_ascii=False, indent=2)
        (path / "meta.json").write_text(meta_text, encoding="utf-8")

    def list(self):
        """Renvoie le meta.json de chaque enregistrement, du plus récent au plus ancien."""
        # Au premier lancement, le dossier n'existe pas encore.
        if not self.root.is_dir():
            return []

        metas = []
        for path in self.root.iterdir():
            meta_file = path / "meta.json"
            # On ignore les dossiers sans meta.json (écriture interrompue).
            if meta_file.is_file():
                meta = json.loads(meta_file.read_text(encoding="utf-8"))
                metas.append(meta)

        # Tri par identifiant (= date de création), du plus récent au plus ancien.
        metas.sort(key=lambda meta: meta["id"], reverse=True)
        return metas

    def get(self, record_id):
        """Renvoie le meta.json d'un enregistrement."""
        meta_file = self._dir(record_id) / "meta.json"
        return json.loads(meta_file.read_text(encoding="utf-8"))

    def file_path(self, record_id, name):
        """Chemin d'un fichier téléchargeable (seulement ceux listés dans `files`)."""
        if name not in self.files:
            raise HTTPException(404, "Fichier inconnu.")
        return self._dir(record_id) / name

    def delete(self, record_id):
        """Supprime le dossier de l'enregistrement et tout son contenu."""
        shutil.rmtree(self._dir(record_id))