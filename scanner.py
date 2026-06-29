"""
scanner.py — CyberScanner IA v2.0 (version corrigée)
====================================================
Moteur d'audit de sécurité web. stdlib uniquement.

Corrections intégrées vs rapport v2 :
  - Bug #1 : test HTTP→HTTPS RÉEL (on probe vraiment http://, sans le suivre).
  - Bug #4 : scoring plafonné par sévérité (ne sature plus brutalement à 0).

⚠️ N'auditer que ses propres sites ou des cibles autorisées.
"""

import socket
import ssl
import urllib.request
import urllib.error
import urllib.parse
import re
from datetime import datetime, timezone
from concurrent.futures import ThreadPoolExecutor, as_completed

# ─────────────────────────────────────────────
# CONSTANTES & RÉFÉRENTIELS
# ─────────────────────────────────────────────
TIMEOUT_RESEAU = 6
TIMEOUT_PORT = 1.5
UA = {"User-Agent": "CyberScanner-IA/2.0 Security-Audit"}

PORTS_CIBLES = {
    21: "FTP (transfert fichiers non chiffré)",
    22: "SSH (accès admin)",
    23: "Telnet (protocole non chiffré ⚠️)",
    25: "SMTP (mail sortant)",
    53: "DNS",
    80: "HTTP",
    110: "POP3 (mail)",
    143: "IMAP (mail)",
    443: "HTTPS",
    445: "SMB/Windows (partage fichiers)",
    1433: "MSSQL (base de données)",
    3306: "MySQL (base de données)",
    3389: "RDP (bureau à distance Windows)",
    5432: "PostgreSQL (base de données)",
    6379: "Redis (cache, souvent sans auth)",
    8080: "HTTP alternatif",
    8443: "HTTPS alternatif",
    27017: "MongoDB (base de données)",
}

HEADERS_SECURITE = {
    "strict-transport-security": {
        "label": "HSTS (HTTP Strict Transport Security)",
        "cvss": 7.5, "niveau": "🟠 ÉLEVÉ",
        "reco": "Ajoutez : Strict-Transport-Security: max-age=63072000; includeSubDomains; preload",
        "code": "# Nginx\nadd_header Strict-Transport-Security \"max-age=63072000; includeSubDomains; preload\" always;",
    },
    "content-security-policy": {
        "label": "Content Security Policy (CSP)",
        "cvss": 8.1, "niveau": "🔴 CRITIQUE",
        "reco": "Définissez une politique CSP stricte pour bloquer le XSS et l'injection de contenu.",
        "code": "# Nginx — exemple restrictif\nadd_header Content-Security-Policy \"default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'self';\" always;",
    },
    "x-frame-options": {
        "label": "X-Frame-Options (protection Clickjacking)",
        "cvss": 6.5, "niveau": "🟠 ÉLEVÉ",
        "reco": "Ajoutez X-Frame-Options: DENY pour bloquer l'intégration dans des iframes malveillantes.",
        "code": "# Nginx\nadd_header X-Frame-Options \"DENY\" always;",
    },
    "x-content-type-options": {
        "label": "X-Content-Type-Options (MIME sniffing)",
        "cvss": 5.3, "niveau": "🟡 MOYEN",
        "reco": "Ajoutez X-Content-Type-Options: nosniff",
        "code": "add_header X-Content-Type-Options \"nosniff\" always;",
    },
    "referrer-policy": {
        "label": "Referrer-Policy (fuite de données)",
        "cvss": 4.3, "niveau": "🟡 MOYEN",
        "reco": "Ajoutez Referrer-Policy: strict-origin-when-cross-origin",
        "code": "add_header Referrer-Policy \"strict-origin-when-cross-origin\" always;",
    },
    "permissions-policy": {
        "label": "Permissions-Policy (accès caméra/micro/GPS)",
        "cvss": 4.0, "niveau": "🟡 MOYEN",
        "reco": "Restreignez les APIs navigateur non utilisées.",
        "code": "add_header Permissions-Policy \"camera=(), microphone=(), geolocation=(), payment=()\" always;",
    },
    "x-xss-protection": {
        "label": "X-XSS-Protection (filtre XSS navigateur)",
        "cvss": 3.5, "niveau": "🟢 INFO",
        "reco": "Cet en-tête est déprécié au profit de CSP, mais conservez-le pour les anciens navigateurs.",
        "code": "add_header X-XSS-Protection \"1; mode=block\" always;",
    },
}

PORTS_DANGEREUX = {
    21: ("🔴 CRITIQUE", 9.1, "FTP non chiffré — les credentials transitent en clair.",
         "Désactivez FTP, utilisez SFTP (port 22) ou FTPS.\nsudo systemctl disable vsftpd"),
    23: ("🔴 CRITIQUE", 9.8, "Telnet actif — protocole totalement non chiffré.",
         "Désactivez Telnet immédiatement.\nsudo systemctl disable telnet"),
    445: ("🔴 CRITIQUE", 9.3, "SMB exposé — vecteur EternalBlue/WannaCry.",
          "Bloquez le port 445 depuis internet.\nsudo ufw deny 445"),
    3389: ("🔴 CRITIQUE", 8.8, "RDP exposé — cible principale des ransomwares.",
           "N'exposez jamais RDP directement. Utilisez un VPN.\nsudo ufw deny 3389"),
    6379: ("🔴 CRITIQUE", 9.8, "Redis sans authentification probable.",
           "Liez Redis à 127.0.0.1 uniquement.\nbind 127.0.0.1  # dans /etc/redis/redis.conf"),
    27017: ("🔴 CRITIQUE", 9.8, "MongoDB exposé sans auth probable.",
            "Activez l'authentification MongoDB et bloquez le port.\nmongod --auth"),
    3306: ("🟠 ÉLEVÉ", 7.5, "MySQL/MariaDB exposé publiquement.",
           "Liez MySQL à localhost.\nbind-address = 127.0.0.1  # dans mysqld.cnf"),
    5432: ("🟠 ÉLEVÉ", 7.5, "PostgreSQL exposé publiquement.",
           "Limitez les connexions dans pg_hba.conf."),
    1433: ("🟠 ÉLEVÉ", 7.5, "MSSQL exposé — cible fréquente des attaques.",
           "Bloquez le port 1433 depuis internet via le pare-feu."),
    22: ("🟡 MOYEN", 5.3, "SSH accessible — risque de brute-force.",
         "Restreignez à votre IP.\nsudo ufw allow from VOTRE_IP to any port 22\nsudo ufw deny 22"),
    25: ("🟡 MOYEN", 5.0, "SMTP ouvert — risque de relay ou spam.",
         "Configurez SPF, DKIM, DMARC et restreignez le relay."),
    8080: ("🟢 INFO", 3.1, "Port HTTP alternatif ouvert.",
           "Redirigez le trafic vers HTTPS et fermez ce port si non utilisé."),
}


# ─────────────────────────────────────────────
# JOURNAL
# ─────────────────────────────────────────────
class Traceur:
    def __init__(self):
        self.etapes = []

    def log(self, action, statut, details, duree_ms=None):
        entree = {
            "Heure": datetime.now().strftime("%H:%M:%S.%f")[:-3],
            "Action / Étape": action,
            "Statut": statut,
            "Détails techniques": details,
        }
        if duree_ms is not None:
            entree["Durée (ms)"] = f"{duree_ms:.0f} ms"
        self.etapes.append(entree)
        return entree


# ─────────────────────────────────────────────
# MODULES D'ANALYSE
# ─────────────────────────────────────────────
def _scan_port(ip, port, timeout):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(timeout)
        return port, s.connect_ex((ip, port)) == 0


def analyser_ports(ip, traceur):
    t0 = datetime.now()
    traceur.log("Scan de Ports", "En cours",
                f"Analyse de {len(PORTS_CIBLES)} ports en parallèle sur {ip}")
    ouverts = []
    with ThreadPoolExecutor(max_workers=20) as ex:
        futures = {ex.submit(_scan_port, ip, p, TIMEOUT_PORT): p for p in PORTS_CIBLES}
        for fut in as_completed(futures):
            port, ouvert = fut.result()
            if ouvert:
                ouverts.append(port)
    duree = (datetime.now() - t0).total_seconds() * 1000
    ouverts.sort()
    traceur.log("Scan de Ports", "SUCCÈS",
                f"Ports ouverts : {ouverts} ({len(ouverts)}/{len(PORTS_CIBLES)})", duree)
    return ouverts


def analyser_headers(url, traceur):
    t0 = datetime.now()
    traceur.log("En-têtes HTTP", "En cours", f"Requête GET vers {url}")
    try:
        req = urllib.request.Request(url, headers=UA, method="GET")
        with urllib.request.urlopen(req, timeout=TIMEOUT_RESEAU) as resp:
            headers_bruts = dict(resp.headers)
            headers_low = {k.lower(): v for k, v in headers_bruts.items()}
            cookies_raw = resp.headers.get_all("Set-Cookie") or []
            url_finale = resp.url
            code_http = resp.status
        duree = (datetime.now() - t0).total_seconds() * 1000
        traceur.log("En-têtes HTTP", "SUCCÈS",
                    f"HTTP {code_http} — {len(headers_bruts)} en-têtes reçus", duree)
        return headers_low, cookies_raw, url_finale, code_http
    except urllib.error.HTTPError as e:
        traceur.log("En-têtes HTTP", "AVERTISSEMENT", f"HTTP {e.code} — {e.reason}")
        headers_low = {k.lower(): v for k, v in dict(e.headers).items()}
        cookies_raw = e.headers.get_all("Set-Cookie") or []
        return headers_low, cookies_raw, url, e.code
    except Exception as e:
        duree = (datetime.now() - t0).total_seconds() * 1000
        traceur.log("En-têtes HTTP", "ÉCHEC", str(e), duree)
        return {}, [], url, None


def analyser_ssl(domaine, traceur):
    t0 = datetime.now()
    traceur.log("Analyse SSL/TLS", "En cours", f"Connexion TLS vers {domaine}:443")
    try:
        ctx = ssl.create_default_context()
        with ctx.wrap_socket(
            socket.create_connection((domaine, 443), timeout=TIMEOUT_RESEAU),
            server_hostname=domaine,
        ) as sock:
            cert = sock.getpeercert()
            proto = sock.version()
            cipher = sock.cipher()
        expiry = datetime.strptime(cert["notAfter"], "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
        jours_rest = (expiry - datetime.now(timezone.utc)).days
        duree = (datetime.now() - t0).total_seconds() * 1000
        traceur.log("Analyse SSL/TLS", "SUCCÈS",
                    f"Protocole : {proto} | Chiffrement : {cipher[0]} | Expiration dans {jours_rest} j", duree)
        return {"ok": True, "jours": jours_rest, "proto": proto,
                "cipher": cipher[0], "expiry_str": expiry.strftime("%d/%m/%Y")}
    except Exception as e:
        duree = (datetime.now() - t0).total_seconds() * 1000
        traceur.log("Analyse SSL/TLS", "ÉCHEC", str(e), duree)
        return {"ok": False, "erreur": str(e)}


class _SansRedirection(urllib.request.HTTPRedirectHandler):
    """Empêche urllib de suivre les redirections : on veut LES VOIR."""
    def redirect_request(self, *a, **k):
        return None


def analyser_redirection_http(domaine, traceur):
    """CORRECTION bug #1 : on teste réellement http://domaine."""
    traceur.log("Redirections", "En cours", f"Test réel de http://{domaine}")
    opener = urllib.request.build_opener(_SansRedirection)
    try:
        req = urllib.request.Request(f"http://{domaine}", headers=UA)
        try:
            resp = opener.open(req, timeout=TIMEOUT_RESEAU)
            code, location = resp.status, resp.headers.get("Location", "")
        except urllib.error.HTTPError as e:
            code, location = e.code, e.headers.get("Location", "")
        redirige = code in (301, 302, 307, 308) and location.startswith("https://")
        traceur.log("Redirections", "VÉRIFIÉ",
                    f"HTTP {code} → HTTPS : {'✅ Oui' if redirige else '❌ Non'}")
        return redirige
    except Exception as e:
        traceur.log("Redirections", "INFO", f"http indisponible ({e})")
        return None  # statut inconnu


def analyser_cookies(cookies_raw, traceur):
    t0 = datetime.now()
    problemes = []
    for cookie in cookies_raw:
        nom = cookie.split("=")[0].strip()
        flags = cookie.lower()
        manquants = []
        if "secure" not in flags: manquants.append("Secure")
        if "httponly" not in flags: manquants.append("HttpOnly")
        if "samesite" not in flags: manquants.append("SameSite")
        if manquants:
            problemes.append({"nom": nom, "manquants": manquants, "raw": cookie})
    duree = (datetime.now() - t0).total_seconds() * 1000
    traceur.log("Cookies", "VÉRIFIÉ",
                f"{len(cookies_raw)} cookie(s) analysé(s), {len(problemes)} problème(s)", duree)
    return problemes


def analyser_exposition(domaine, traceur):
    t0 = datetime.now()
    traceur.log("Fichiers exposés", "En cours", "Vérification robots.txt / .git / phpinfo")
    resultats = {}
    for chemin in ["/robots.txt", "/sitemap.xml", "/.git/HEAD", "/phpinfo.php"]:
        try:
            req = urllib.request.Request(f"https://{domaine}{chemin}", headers=UA)
            with urllib.request.urlopen(req, timeout=4) as r:
                contenu = r.read(512).decode("utf-8", errors="replace")
                resultats[chemin] = {"code": r.status, "extrait": contenu[:200]}
        except urllib.error.HTTPError as e:
            resultats[chemin] = {"code": e.code, "extrait": ""}
        except Exception:
            resultats[chemin] = {"code": None, "extrait": ""}
    duree = (datetime.now() - t0).total_seconds() * 1000
    acces = [p for p, v in resultats.items() if v["code"] == 200]
    traceur.log("Fichiers exposés", "VÉRIFIÉ", f"Accessibles (HTTP 200) : {acces}", duree)
    return resultats


# ─────────────────────────────────────────────
# GÉNÉRATEURS DE FAILLES
# ─────────────────────────────────────────────
def generer_failles_ports(ports_ouverts):
    failles = []
    for port in ports_ouverts:
        if port in PORTS_DANGEREUX:
            niv, cvss, desc, reco = PORTS_DANGEREUX[port]
            service = PORTS_CIBLES.get(port, "Service inconnu")
            failles.append({
                "niveau": niv, "cvss": cvss,
                "titre": f"Port {port} ouvert — {service}",
                "desc": desc, "reco": reco,
                "code": f"# Fermer le port {port} avec UFW\nsudo ufw deny {port}\nsudo ufw reload",
            })
    return failles


def generer_failles_headers(headers_low):
    failles = []
    for header_key, meta in HEADERS_SECURITE.items():
        if header_key not in headers_low:
            failles.append({
                "niveau": meta["niveau"], "cvss": meta["cvss"],
                "titre": f"En-tête manquant : {meta['label']}",
                "desc": f"L'en-tête « {header_key} » est absent de la réponse HTTP. "
                        "Cela expose les utilisateurs à des attaques spécifiques.",
                "reco": meta["reco"], "code": meta["code"],
            })
    return failles


def generer_failles_ssl(ssl_info, est_https):
    failles = []
    if not est_https:
        failles.append({
            "niveau": "🔴 CRITIQUE", "cvss": 9.1,
            "titre": "Site servi en HTTP non chiffré",
            "desc": "Toutes les données échangées (formulaires, mots de passe) transitent en clair.",
            "reco": "Installez un certificat TLS (Let's Encrypt gratuit) et redirigez tout HTTP vers HTTPS.",
            "code": "# Let's Encrypt avec Certbot\nsudo certbot --nginx -d votre-domaine.com",
        })
        return failles
    if not ssl_info.get("ok"):
        failles.append({
            "niveau": "🔴 CRITIQUE", "cvss": 9.0,
            "titre": "Certificat SSL invalide ou inaccessible",
            "desc": f"Erreur : {ssl_info.get('erreur', 'inconnue')}",
            "reco": "Renouvelez ou corrigez votre certificat SSL.",
            "code": "sudo certbot renew --force-renewal",
        })
        return failles
    jours = ssl_info.get("jours", 999)
    if jours < 0:
        failles.append({
            "niveau": "🔴 CRITIQUE", "cvss": 9.5,
            "titre": "Certificat SSL expiré",
            "desc": f"Le certificat a expiré il y a {abs(jours)} jours. Les navigateurs bloquent le site.",
            "reco": "Renouvelez immédiatement.", "code": "sudo certbot renew --force-renewal",
        })
    elif jours < 14:
        failles.append({
            "niveau": "🟠 ÉLEVÉ", "cvss": 7.0,
            "titre": f"Certificat SSL expire dans {jours} jours",
            "desc": "Un certificat expiré rend le site inaccessible et nuit à la confiance utilisateur.",
            "reco": "Renouvelez avant expiration.",
            "code": "sudo certbot renew\n# Automatisez :\n0 3 * * * certbot renew --quiet",
        })
    elif jours < 30:
        failles.append({
            "niveau": "🟡 MOYEN", "cvss": 4.0,
            "titre": f"Certificat SSL expire dans {jours} jours",
            "desc": "Pensez à planifier le renouvellement.",
            "reco": "Activez le renouvellement automatique Certbot.",
            "code": "sudo certbot renew --dry-run",
        })
    proto = ssl_info.get("proto", "")
    if proto in ("TLSv1", "TLSv1.1", "SSLv3", "SSLv2"):
        failles.append({
            "niveau": "🔴 CRITIQUE", "cvss": 8.1,
            "titre": f"Protocole TLS obsolète : {proto}",
            "desc": "TLS 1.0 et 1.1 sont vulnérables (POODLE, BEAST). Exigez TLS 1.2+ minimum.",
            "reco": "Désactivez les anciens protocoles dans votre configuration serveur.",
            "code": "# Nginx — n'autoriser que TLS 1.2 et 1.3\nssl_protocols TLSv1.2 TLSv1.3;",
        })
    return failles


def generer_failles_cookies(problemes_cookies):
    if not problemes_cookies:
        return []
    exemples = ", ".join(p["nom"] for p in problemes_cookies[:3])
    manquants_tous = set()
    for p in problemes_cookies:
        manquants_tous.update(p["manquants"])
    return [{
        "niveau": "🟠 ÉLEVÉ", "cvss": 6.8,
        "titre": f"Cookies non sécurisés ({len(problemes_cookies)} cookie(s) : {exemples}...)",
        "desc": f"Flags manquants : {', '.join(manquants_tous)}. "
                "Sans HttpOnly, un XSS peut voler les sessions. Sans Secure, les cookies transitent en clair.",
        "reco": "Ajoutez Secure, HttpOnly et SameSite=Strict à tous vos cookies de session.",
        "code": "# Flask\napp.config.update(SESSION_COOKIE_SECURE=True, "
                "SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE='Strict')",
    }]


def generer_failles_exposition(resultats_expo):
    failles = []
    if resultats_expo.get("/.git/HEAD", {}).get("code") == 200:
        failles.append({
            "niveau": "🔴 CRITIQUE", "cvss": 9.3,
            "titre": "Dépôt Git exposé publiquement (/.git/HEAD accessible)",
            "desc": "Le code source complet de l'application est téléchargeable par n'importe qui.",
            "reco": "Bloquez l'accès au dossier .git via votre configuration serveur.",
            "code": "# Nginx\nlocation ~ /\\.git {\n  deny all;\n  return 404;\n}",
        })
    if resultats_expo.get("/phpinfo.php", {}).get("code") == 200:
        failles.append({
            "niveau": "🔴 CRITIQUE", "cvss": 7.5,
            "titre": "phpinfo.php accessible publiquement",
            "desc": "Ce fichier divulgue la configuration serveur, les chemins système et les extensions PHP.",
            "reco": "Supprimez phpinfo.php de la production.", "code": "rm /var/www/html/phpinfo.php",
        })
    if resultats_expo.get("/robots.txt", {}).get("code") == 200:
        extrait = resultats_expo["/robots.txt"].get("extrait", "")
        sensibles = [l for l in extrait.splitlines()
                     if "Disallow" in l and any(s in l.lower()
                     for s in ["admin", "backup", "config", "api", "secret", "private"])]
        if sensibles:
            failles.append({
                "niveau": "🟡 MOYEN", "cvss": 4.3,
                "titre": "robots.txt révèle des chemins sensibles",
                "desc": f"Des chemins critiques sont listés : {sensibles[:3]}.",
                "reco": "Ne listez pas les chemins sensibles dans robots.txt. Utilisez une auth forte.",
                "code": "# robots.txt minimal\nUser-agent: *\nDisallow: /",
            })
    return failles


def generer_faille_redirection(redirige_https):
    """CORRECTION bug #1 : faille émise uniquement si la redirection manque vraiment."""
    if redirige_https is False:
        return [{
            "niveau": "🟠 ÉLEVÉ", "cvss": 6.5,
            "titre": "Pas de redirection HTTP → HTTPS",
            "desc": "Le site répond en HTTP sans rediriger vers HTTPS : les premières requêtes transitent en clair.",
            "reco": "Ajoutez une redirection 301 permanente vers HTTPS.",
            "code": "# Nginx\nserver {\n  listen 80;\n  return 301 https://$host$request_uri;\n}",
        }]
    return []


def calculer_score(failles):
    """CORRECTION bug #4 : pénalité plafonnée par sévérité (score plus juste)."""
    poids = {"CRITIQUE": 20.0, "ÉLEVÉ": 10.0, "MOYEN": 4.0, "INFO": 0.5}
    plafond = {"CRITIQUE": 60, "ÉLEVÉ": 30, "MOYEN": 15, "INFO": 5}
    cumul = {k: 0.0 for k in poids}
    for f in failles:
        for niv in poids:
            if niv in f.get("niveau", ""):
                cumul[niv] += poids[niv]
                break
    penalite = sum(min(cumul[n], plafond[n]) for n in poids)
    return max(0, round(100 - min(100, penalite)))


# ─────────────────────────────────────────────
# POINT D'ENTRÉE PRINCIPAL
# ─────────────────────────────────────────────
def executer_vrai_scan(url):
    traceur = Traceur()
    failles = []

    traceur.log("Initialisation", "INFO", f"Démarrage de l'audit pour : {url}")
    if not url.startswith(("http://", "https://")):
        url = "https://" + url
    parsed = urllib.parse.urlparse(url)
    domaine = parsed.netloc or parsed.path
    est_https = url.startswith("https://")

    t0 = datetime.now()
    traceur.log("Résolution DNS", "En cours", f"Résolution de {domaine}")
    try:
        ip = socket.gethostbyname(domaine)
        duree = (datetime.now() - t0).total_seconds() * 1000
        traceur.log("Résolution DNS", "SUCCÈS", f"IP résolue : {ip}", duree)
    except socket.gaierror as e:
        traceur.log("Résolution DNS", "ÉCHEC", f"Domaine introuvable : {e}")
        return {
            "synthese": "❌ Audit impossible. Le domaine est introuvable ou hors ligne.",
            "etapes": traceur.etapes,
            "failles": [{"niveau": "🔴 CRITIQUE", "cvss": 10.0,
                         "titre": "Domaine inaccessible",
                         "desc": f"Impossible de résoudre {domaine}.",
                         "reco": "Vérifiez l'URL, les DNS et la disponibilité du serveur.",
                         "code": f"nslookup {domaine}\ndig {domaine}"}],
            "score_global": 0, "url_analysee": url, "ip": "N/A",
        }

    ports_ouverts = analyser_ports(ip, traceur)
    headers_low, cookies_raw, url_finale, code_http = analyser_headers(url, traceur)
    ssl_info = analyser_ssl(domaine, traceur) if (est_https or 443 in ports_ouverts) \
        else {"ok": False, "erreur": "Port 443 fermé"}
    redirige_https = analyser_redirection_http(domaine, traceur)
    problemes_cookies = analyser_cookies(cookies_raw, traceur)
    resultats_expo = analyser_exposition(domaine, traceur)

    traceur.log("Synthèse IA", "En cours", "Compilation et priorisation des failles")
    failles += generer_failles_ports(ports_ouverts)
    failles += generer_faille_redirection(redirige_https)
    failles += generer_failles_ssl(ssl_info, est_https)
    failles += generer_failles_headers(headers_low)
    failles += generer_failles_cookies(problemes_cookies)
    failles += generer_failles_exposition(resultats_expo)

    ORDRE = {"🔴 CRITIQUE": 0, "🟠 ÉLEVÉ": 1, "🟡 MOYEN": 2, "🟢 INFO": 3}
    failles.sort(key=lambda f: (-f.get("cvss", 0), ORDRE.get(f["niveau"], 9)))

    score = calculer_score(failles)

    critiques = [f for f in failles if "CRITIQUE" in f["niveau"]]
    eleves = [f for f in failles if "ÉLEVÉ" in f["niveau"]]
    if critiques:
        synthese = (f"🚨 ALERTE ROUGE — {len(critiques)} faille(s) critique(s). "
                    f"Action immédiate requise. Score : {score}/100.")
    elif eleves:
        synthese = (f"⚠️ VIGILANCE — {len(eleves)} risque(s) élevé(s). "
                    f"Corrigez rapidement. Score : {score}/100.")
    elif failles:
        synthese = f"✅ BON NIVEAU — Quelques améliorations recommandées. Score : {score}/100."
    else:
        synthese = f"🏆 EXCELLENT — Aucune faille détectée. Score : {score}/100."

    traceur.log("Fin de l'audit", "SUCCÈS",
                f"{len(failles)} faille(s) détectée(s). Score : {score}/100.")

    return {
        "synthese": synthese, "etapes": traceur.etapes, "failles": failles,
        "score_global": score, "url_analysee": url_finale or url, "ip": ip,
        "ssl_info": ssl_info, "ports_ouverts": ports_ouverts,
    }


if __name__ == "__main__":
    import json, sys
    cible = sys.argv[1] if len(sys.argv) > 1 else "scanme.nmap.org"
    print(json.dumps(executer_vrai_scan(cible), ensure_ascii=False, indent=2))
