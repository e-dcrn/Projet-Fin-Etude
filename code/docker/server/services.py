"""
Services d'un serveur de la topologie (programme principal du conteneur, voir le Dockerfile).

  | service | port | implémentation                                             |
  | ------- | ---- | ---------------------------------------------------------- |
  | HTTP    | 80   | serveur web Python : pages, images, fichiers, API, login   |
  | SSH     | 22   | OpenSSH (sshd), avec SFTP                                  |
  | FTP     | 21   | vsftpd (configuration : vsftpd.conf)                       |

Ce sont de vrais services : le trafic échangé avec les clients (agent bénin,
attaques) est authentique, comme sur un vrai réseau.

Compte de démonstration (créé dans le Dockerfile) : labuser / password123.
"""

import json
import os
import random
import subprocess
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

LAB_USER = "labuser"
LAB_PASSWORD = "password123"
HOME = "/home/" + LAB_USER
WEB_ROOT = "/srv/www"

# Mots utilisés pour fabriquer du faux texte (pages web, notes).
WORDS = ["réseau", "sonde", "trafic", "serveur", "paquet", "routeur", "service", "client",
         "analyse", "flux", "détection", "machine", "apprentissage", "modèle", "attaque",
         "données", "capture", "protocole", "session", "requête"]

# Fichiers proposés au téléchargement sur le site web : nom -> taille en octets.
DOWNLOADS = {
    "guide.pdf": 450_000,
    "catalogue.pdf": 1_200_000,
    "logiciel.zip": 4_000_000,
    "video.mp4": 9_000_000,
}

# Pages du site web.
PAGES = ["index", "produits", "services", "contact", "blog", "aide"]
for i in range(1, 15):
    PAGES.append("article-" + str(i))


# ---------------------------------------------------------------------------
# Petites fonctions utiles
# ---------------------------------------------------------------------------

def fake_sentence(n):
    """Renvoie une phrase de n mots tirés au hasard dans WORDS."""
    words = []
    for _ in range(n):
        words.append(random.choice(WORDS))
    sentence = " ".join(words)
    return sentence.capitalize() + "."


def write_text(path, text):
    """Écrit du texte dans un fichier (crée le dossier si besoin)."""
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as f:
        f.write(text)


def write_bytes(path, data):
    """Écrit des octets dans un fichier (crée le dossier si besoin)."""
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as f:
        f.write(data)


# ---------------------------------------------------------------------------
# Fichiers de labuser (consultés ou téléchargés en SSH / FTP)
# ---------------------------------------------------------------------------

def create_user_files():
    # Graine fixe : les mêmes fichiers sont recréés à chaque démarrage.
    random.seed(7)

    # notes.txt : 40 lignes de faux texte
    notes = ""
    for i in range(40):
        notes += "Note " + str(i) + " : " + fake_sentence(12) + "\n"
    write_text(HOME + "/notes.txt", notes)

    # ventes.csv : 3000 lignes de ventes inventées
    csv = "date,produit,quantite,prix\n"
    for _ in range(3000):
        month = random.randint(1, 12)
        day = random.randint(1, 28)
        product = random.randint(1, 50)
        quantity = random.randint(1, 20)
        price = random.uniform(2, 300)
        csv += f"2026-{month:02d}-{day:02d},produit-{product},{quantity},{price:.2f}\n"
    write_text(HOME + "/data/ventes.csv", csv)

    # Fichiers binaires (contenu aléatoire) de tailles variées
    write_bytes(HOME + "/data/rapport.pdf", os.urandom(350_000))
    write_bytes(HOME + "/backup/archive.tar.gz", os.urandom(2_500_000))
    for i in range(1, 6):
        size = random.randint(80_000, 900_000)
        write_bytes(HOME + "/photos/photo-" + str(i) + ".jpg", os.urandom(size))

    # Dossier où les clients peuvent déposer des fichiers
    os.makedirs(HOME + "/upload", exist_ok=True)

    # Le script tourne en root : on donne les fichiers à labuser,
    # sinon il ne pourrait pas déposer de fichiers en FTP / SFTP.
    subprocess.run(["chown", "-R", LAB_USER + ":" + LAB_USER, HOME])


# ---------------------------------------------------------------------------
# Site web (pages, style, script, images, téléchargements)
# ---------------------------------------------------------------------------

def create_css():
    css = "body{font-family:sans-serif}\n"
    for i in range(1500):
        color = random.randint(0, 0xFFFFFF)
        css += f".c{i}{{margin:{i % 7}px;color:#{color:06x}}}\n"
    write_text(WEB_ROOT + "/static/style.css", css)


def create_js():
    js = ""
    for i in range(2500):
        n = random.randint(0, 99)
        js += f"function f{i}(x){{return x*{i}+{n};}}\n"
    write_text(WEB_ROOT + "/static/app.js", js)


def create_images():
    """Crée le logo et 12 images ; renvoie la liste des chemins des images."""
    write_bytes(WEB_ROOT + "/static/logo.png", os.urandom(18_000))
    images = []
    for i in range(1, 13):
        name = "/static/img/image-" + str(i) + ".jpg"
        size = random.randint(15_000, 400_000)
        write_bytes(WEB_ROOT + name, os.urandom(size))
        images.append(name)
    return images


def create_downloads():
    for name in DOWNLOADS:
        size = DOWNLOADS[name]
        write_bytes(WEB_ROOT + "/downloads/" + name, os.urandom(size))


def create_page(page, images):
    """Écrit une page HTML : texte, liens vers d'autres pages, images, téléchargements."""
    # Paragraphes de faux texte
    body = ""
    nb_paragraphs = random.randint(5, 120)
    for _ in range(nb_paragraphs):
        nb_words = random.randint(20, 80)
        body += "<p>" + fake_sentence(nb_words) + "</p>\n"

    # Menu : liens vers 6 pages tirées au hasard
    links = ""
    for other in random.sample(PAGES, 6):
        links += '<a href="/' + other + '.html">' + other + "</a> "

    # Entre 1 et 5 images
    nb_images = random.randint(1, 5)
    page_images = ""
    for src in random.sample(images, nb_images):
        page_images += '<img src="' + src + '">'

    # Liens de téléchargement
    download_links = ""
    for name in DOWNLOADS:
        download_links += '<a href="/downloads/' + name + '">' + name + "</a> "

    # Assemblage de la page
    html = "<!doctype html><html><head><meta charset=utf-8>"
    html += "<title>Intranet - " + page + "</title>"
    html += '<link rel=stylesheet href="/static/style.css">'
    html += '<script src="/static/app.js"></script>'
    html += "</head><body>"
    html += '<img src="/static/logo.png">'
    html += "<nav>" + links + "</nav>"
    html += body
    html += page_images
    html += download_links
    html += "</body></html>"
    write_text(WEB_ROOT + "/" + page + ".html", html)


def create_website():
    """Petit site : un navigateur qui le parcourt produit des flux réalistes."""
    random.seed(42)  # graine fixe : le même site à chaque démarrage
    create_css()
    create_js()
    images = create_images()
    create_downloads()
    for page in PAGES:
        create_page(page, images)


# ---------------------------------------------------------------------------
# Serveur HTTP
# ---------------------------------------------------------------------------

# 200 produits pour l'API /api/produits
PRODUCTS = []
for i in range(1, 201):
    price = round(5 + (i * 3.7) % 290, 2)
    PRODUCTS.append({"id": i, "nom": "produit-" + str(i), "prix": price})

# Type de contenu selon l'extension du fichier
CONTENT_TYPES = {
    ".html": "text/html; charset=utf-8",
    ".css": "text/css",
    ".js": "application/javascript",
    ".png": "image/png",
    ".jpg": "image/jpeg",
    ".pdf": "application/pdf",
    ".zip": "application/zip",
    ".mp4": "video/mp4",
}


class WebHandler(BaseHTTPRequestHandler):
    """Serveur web de l'intranet : fichiers du site, API JSON, formulaire de connexion."""

    protocol_version = "HTTP/1.1"   # connexions persistantes (keep-alive), comme un vrai serveur
    server_version = "nginx/1.26.1"  # bannière affichée : nmap -sV voit un « nginx »
    sys_version = ""                 # cache la mention « Python/3.12 » dans la bannière

    def log_message(self, *args):
        pass  # pas de ligne de journal à chaque requête

    def send(self, code, body, content_type="text/html; charset=utf-8", headers=None):
        """Envoie une réponse complète : code, en-têtes, puis le corps."""
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        if headers is not None:
            for key in headers:
                self.send_header(key, headers[key])
        self.end_headers()
        self.wfile.write(body)

    # ----- requêtes GET

    def do_GET(self):
        url = urlparse(self.path)
        if url.path == "/api/status":
            self.send_api_status()
        elif url.path == "/api/produits":
            self.send_api_products(url.query)
        else:
            self.send_file(url.path)

    def send_api_status(self):
        data = {"status": "ok", "time": int(time.time())}
        self.send(200, json.dumps(data).encode(), "application/json")

    def send_api_products(self, query):
        # ?page=3 -> produits 41 à 60 (20 produits par page)
        params = parse_qs(query)
        page_text = params.get("page", ["1"])[0]
        page = int(page_text)
        start = (page - 1) * 20
        end = page * 20
        data = {"page": page, "produits": PRODUCTS[start:end]}
        self.send(200, json.dumps(data).encode(), "application/json")

    def send_file(self, url_path):
        if url_path == "/":
            url_path = "/index.html"
        path = os.path.normpath(WEB_ROOT + url_path)

        # Sécurité : on refuse tout chemin qui sort de WEB_ROOT (ex. /../../etc/passwd)
        if not path.startswith(WEB_ROOT):
            self.send(404, b"<h1>404 Not Found</h1>")
            return
        if not os.path.isfile(path):
            self.send(404, b"<h1>404 Not Found</h1>")
            return

        with open(path, "rb") as f:
            content = f.read()
        extension = os.path.splitext(path)[1]
        content_type = CONTENT_TYPES.get(extension, "application/octet-stream")
        self.send(200, content, content_type)

    # ----- requêtes POST (formulaire de connexion)

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length).decode()
        form = parse_qs(body)  # ex. {"user": ["labuser"], "password": ["..."]}
        user = form.get("user", [""])[0]
        password = form.get("password", [""])[0]

        if user == LAB_USER and password == LAB_PASSWORD:
            # Bons identifiants : redirection vers l'accueil avec un cookie de session
            cookie = "session=" + os.urandom(8).hex()
            self.send(302, b"", headers={"Location": "/index.html", "Set-Cookie": cookie})
        else:
            self.send(401, b"<h1>Identifiants invalides</h1>")


# ---------------------------------------------------------------------------
# Programme principal : démarre les trois services
# ---------------------------------------------------------------------------

def main():
    create_user_files()
    create_website()

    # SSH (OpenSSH), lancé en arrière-plan
    sshd_command = [
        "/usr/sbin/sshd",
        "-D",                                   # reste au premier plan (pas de démon)
        "-p", "22",
        "-o", "PasswordAuthentication=yes",     # connexion par mot de passe
        "-o", "PermitRootLogin=no",
        "-o", "Subsystem=sftp internal-sftp",   # SFTP intégré (copies de fichiers)
        # Protections contre la force brute désactivées, sinon elles coupent
        # l'attaque du lab (« Connection reset ») :
        "-o", "PerSourcePenalties=no",
        "-o", "MaxStartups=100",
    ]
    subprocess.Popen(sshd_command)
    print("SSH en écoute sur 22", flush=True)

    # FTP (vsftpd), lancé en arrière-plan. vsftpd refuse de démarrer sans /var/empty.
    os.makedirs("/var/empty", exist_ok=True)
    subprocess.Popen(["vsftpd", "/etc/vsftpd/vsftpd.conf"])
    print("FTP en écoute sur 21", flush=True)

    # HTTP : tourne au premier plan, c'est lui qui garde le conteneur en vie.
    # ThreadingHTTPServer traite chaque connexion dans un thread.
    print("HTTP en écoute sur 80", flush=True)
    server = ThreadingHTTPServer(("0.0.0.0", 80), WebHandler)
    server.serve_forever()


if __name__ == "__main__":
    main()