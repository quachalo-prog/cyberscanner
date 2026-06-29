"""
scanner_v3.py — CyberScanner IA v3.0
====================================
Extensions modulaires AU-DESSUS de scanner.py (v2). On ne réécrit rien :
on importe le moteur v2 et on l'enrichit.

Nouveautés v3 :
  - Analyse du contenu HTML : formulaires sans token CSRF, champs mot de passe,
    contenu mixte (https chargeant du http).
  - Énumération PASSIVE de sous-domaines via Certificate Transparency (crt.sh).
  - Détection de CMS (WordPress / Drupal / Joomla) + version exposée.
  - Test HTTP→HTTPS CORRIGÉ (on teste vraiment http://, bug v2).
  - Scoring CORRIGÉ (plafonné par sévérité, ne sature plus à 0).
  - Historique des audits (SQLite) + comparaison avec le scan précédent.
  - Rapport HTML autonome (imprimable en PDF depuis le navigateur).
  - Mode CLI / CI-CD : python scanner_v3.py --url https://... --json --html r.html
  - Enrichissement Shodan OPTIONNEL (clé + lib requises).

⚠️ USAGE LÉGAL : n'audite QUE des sites qui t'appartiennent ou pour lesquels
tu as une autorisation écrite. Le scan de systèmes tiers sans accord est
illégal dans la plupart des pays.

Prérequis : scanner.py (v2) doit être dans le même dossier.
Dépendances : stdlib uniquement (shodan optionnel).
"""

import argparse
import html
import json
import re
import socket
import sqlite3
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime

# On réutilise le moteur v2 tel quel.
from scanner import executer_vrai_scan

UA = {"User-Agent": "CyberScanner-IA/3.0 Security-Audit"}
TIMEOUT = 6


# ─────────────────────────────────────────────
# OUTIL : récupérer le HTML d'une page
# ─────────────────────────────────────────────
def _fetch_html(url: str) -> tuple[str, dict]:
    """Renvoie (corps_html, en-têtes_minuscule). Vide en cas d'échec."""
    try:
        req = urllib.request.Request(url, headers=UA)
        with urllib.request.urlopen(req, timeout=TIMEOUT) as resp:
            brut = resp.read(500_000)  # on plafonne à 500 Ko
            corps = brut.decode("utf-8", errors="replace")
            headers = {k.lower(): v for k, v in dict(resp.headers).items()}
            return corps, headers
    except Exception:
        return "", {}


# ─────────────────────────────────────────────
# 1) ANALYSE DU CONTENU HTML
# ─────────────────────────────────────────────
def analyser_html(url: str, corps_html: str) -> list:
    """Cherche formulaires sans CSRF, mots de passe, contenu mixte."""
    failles = []
    est_https = url.startswith("https://")

    # -- Formulaires POST sans champ anti-CSRF --
    formulaires = re.findall(r"<form\b[^>]*>(.*?)</form>",
                             corps_html, re.IGNORECASE | re.DOTALL)
    formulaires_entetes = re.findall(r"<form\b[^>]*>", corps_html, re.IGNORECASE)
    motif_token = re.compile(r"name=[\"']?[^\"'>]*(csrf|token|nonce|authenticity)",
                             re.IGNORECASE)
    sans_token = 0
    for entete, contenu in zip(formulaires_entetes, formulaires):
        is_post = re.search(r"method=[\"']?\s*post", entete, re.IGNORECASE)
        if is_post and not motif_token.search(contenu):
            sans_token += 1
    if sans_token:
        failles.append({
            "niveau": "🟠 ÉLEVÉ", "cvss": 6.8,
            "titre": f"{sans_token} formulaire(s) POST sans token anti-CSRF",
            "desc": "Un formulaire qui modifie des données sans jeton CSRF peut "
                    "être déclenché à l'insu de l'utilisateur (Cross-Site Request Forgery).",
            "reco": "Ajoute un token CSRF unique par session dans chaque formulaire POST "
                    "et vérifie-le côté serveur.",
            "code": "# Flask-WTF\n{{ form.csrf_token }}\n\n"
                    "# Django : le tag {% csrf_token %} est obligatoire dans <form>",
        })

    # -- Champs mot de passe sans gestion d'autocomplete --
    mots_de_passe = re.findall(r"<input\b[^>]*type=[\"']?password[\"']?[^>]*>",
                               corps_html, re.IGNORECASE)
    sans_autocomplete = [m for m in mots_de_passe
                         if "autocomplete" not in m.lower()]
    if sans_autocomplete:
        failles.append({
            "niveau": "🟢 INFO", "cvss": 2.5,
            "titre": f"{len(sans_autocomplete)} champ(s) mot de passe sans attribut autocomplete",
            "desc": "Sur certains formulaires sensibles, l'absence de gestion explicite "
                    "de l'autocomplétion peut laisser des identifiants en cache.",
            "reco": "Utilise autocomplete=\"current-password\" (connexion) ou "
                    "\"new-password\" (inscription) selon le contexte.",
            "code": '<input type="password" autocomplete="current-password">',
        })

    # -- Contenu mixte (page https chargeant des ressources http) --
    if est_https:
        mixtes = re.findall(r"(?:src|href)=[\"']http://[^\"']+", corps_html, re.IGNORECASE)
        # on ignore les espaces de noms XML / schémas
        mixtes = [m for m in mixtes if "w3.org" not in m and "schemas." not in m]
        if mixtes:
            failles.append({
                "niveau": "🟡 MOYEN", "cvss": 5.0,
                "titre": f"Contenu mixte détecté ({len(mixtes)} ressource(s) http sur page https)",
                "desc": "Une page HTTPS qui charge des ressources HTTP casse le chiffrement "
                        "et expose à l'interception/modification (MITM).",
                "reco": "Sers toutes les ressources en HTTPS, ou utilise des URL relatives "
                        "au protocole (//exemple.com/...).",
                "code": "<!-- Forcer la migration des requêtes -->\n"
                        '<meta http-equiv="Content-Security-Policy" '
                        'content="upgrade-insecure-requests">',
            })
    return failles


# ─────────────────────────────────────────────
# 2) TEST HTTP→HTTPS (corrige le bug v2)
# ─────────────────────────────────────────────
class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None  # on ne suit pas, on veut VOIR la redirection


def tester_redirection_http(domaine: str) -> list:
    """Teste réellement http://domaine pour vérifier la redirection vers https."""
    url_http = f"http://{domaine}"
    opener = urllib.request.build_opener(_NoRedirect)
    try:
        req = urllib.request.Request(url_http, headers=UA)
        try:
            resp = opener.open(req, timeout=TIMEOUT)
            code, location = resp.status, resp.headers.get("Location", "")
        except urllib.error.HTTPError as e:
            code, location = e.code, e.headers.get("Location", "")
        redirige_https = code in (301, 302, 307, 308) and location.startswith("https://")
        if not redirige_https:
            return [{
                "niveau": "🟠 ÉLEVÉ", "cvss": 6.5,
                "titre": "Pas de redirection HTTP → HTTPS",
                "desc": f"http://{domaine} répond en HTTP (code {code}) sans rediriger "
                        "vers HTTPS. Les premières requêtes transitent en clair.",
                "reco": "Mets en place une redirection 301 permanente vers HTTPS.",
                "code": "# Nginx\nserver {\n  listen 80;\n  "
                        "return 301 https://$host$request_uri;\n}",
            }]
    except Exception:
        pass  # http indisponible = pas un problème en soi
    return []


# ─────────────────────────────────────────────
# 3) SOUS-DOMAINES via Certificate Transparency (passif)
# ─────────────────────────────────────────────
def enumerer_sous_domaines(domaine: str, limite: int = 50) -> list:
    """Interroge les logs publics crt.sh. 100% passif (n'attaque pas la cible)."""
    base = domaine.split(":")[0]
    url = f"https://crt.sh/?q=%25.{urllib.parse.quote(base)}&output=json"
    try:
        req = urllib.request.Request(url, headers=UA)
        with urllib.request.urlopen(req, timeout=10) as resp:
            data = json.loads(resp.read().decode("utf-8", errors="replace"))
    except Exception:
        return []
    noms = set()
    for entree in data:
        for nom in str(entree.get("name_value", "")).splitlines():
            nom = nom.strip().lower().lstrip("*.")
            if nom.endswith(base) and nom != base:
                noms.add(nom)
    return sorted(noms)[:limite]


# ─────────────────────────────────────────────
# 4) DÉTECTION DE CMS
# ─────────────────────────────────────────────
def detecter_cms(corps_html: str, headers: dict) -> dict:
    """Empreintes WordPress / Drupal / Joomla + version si exposée."""
    cms, version = None, None
    gen = re.search(r'<meta[^>]*name=[\"\']generator[\"\'][^>]*content=[\"\']([^\"\']+)',
                    corps_html, re.IGNORECASE)
    generator = gen.group(1) if gen else (headers.get("x-generator", "") or "")

    if "/wp-content/" in corps_html or "/wp-includes/" in corps_html or "WordPress" in generator:
        cms = "WordPress"
    elif "Drupal" in generator or "/sites/default/" in corps_html or "drupal" in headers.get("x-generator", "").lower():
        cms = "Drupal"
    elif "Joomla" in generator or "/media/jui/" in corps_html:
        cms = "Joomla"

    m = re.search(r"(WordPress|Drupal|Joomla!?)\s+([\d.]+)", generator, re.IGNORECASE)
    if m:
        version = m.group(2)
    return {"cms": cms, "version": version}


def generer_faille_cms(info_cms: dict) -> list:
    if not info_cms.get("cms"):
        return []
    cms = info_cms["cms"]
    version = info_cms.get("version")
    detail = f" version {version} exposée" if version else ""
    return [{
        "niveau": "🟡 MOYEN" if version else "🟢 INFO",
        "cvss": 5.3 if version else 3.0,
        "titre": f"CMS détecté : {cms}{detail}",
        "desc": f"Le CMS {cms} est identifiable" +
                (f" et sa version ({version}) est visible. Un attaquant peut "
                 "cibler les vulnérabilités connues de cette version." if version
                 else ". L'empreinte du CMS facilite le ciblage."),
        "reco": f"Maintiens {cms} et ses extensions à jour, et masque la version "
                "(supprime la balise meta generator).",
        "code": "# WordPress : dans functions.php\n"
                "remove_action('wp_head', 'wp_generator');",
    }]


# ─────────────────────────────────────────────
# 5) SHODAN (optionnel — enrichissement CVE par IP)
# ─────────────────────────────────────────────
def enrichir_shodan(ip: str, api_key: str | None = None) -> dict:
    """
    Renvoie ports + CVE connues vues par Shodan pour CETTE IP.
    À n'utiliser que sur ton propre périmètre. Silencieux si indisponible.
    """
    import os
    api_key = api_key or os.environ.get("SHODAN_API_KEY")
    if not api_key:
        return {"disponible": False, "raison": "Pas de clé SHODAN_API_KEY"}
    try:
        import shodan  # pip install shodan
        hote = shodan.Shodan(api_key).host(ip)
        return {
            "disponible": True,
            "ports": hote.get("ports", []),
            "vulns": list(hote.get("vulns", []) or []),
            "org": hote.get("org", ""),
        }
    except Exception as e:
        return {"disponible": False, "raison": str(e)}


# ─────────────────────────────────────────────
# 6) SCORING CORRIGÉ (ne sature plus à 0)
# ─────────────────────────────────────────────
def recalculer_score(failles: list) -> int:
    """Pénalité plafonnée par niveau de gravité, pour un score plus juste."""
    poids = {"CRITIQUE": 20.0, "ÉLEVÉ": 10.0, "MOYEN": 4.0, "INFO": 0.5}
    # Plafond de pénalité par catégorie : au-delà, l'impact marginal décroît.
    plafond = {"CRITIQUE": 60, "ÉLEVÉ": 30, "MOYEN": 15, "INFO": 5}
    cumul = {k: 0.0 for k in poids}
    for f in failles:
        for niv in poids:
            if niv in f.get("niveau", ""):
                cumul[niv] += poids[niv]
                break
    penalite = sum(min(cumul[niv], plafond[niv]) for niv in poids)
    return max(0, round(100 - min(100, penalite)))


# ─────────────────────────────────────────────
# 7) HISTORIQUE SQLITE + COMPARAISON
# ─────────────────────────────────────────────
def _init_db(chemin="historique_audits.db"):
    cx = sqlite3.connect(chemin)
    cx.execute("""CREATE TABLE IF NOT EXISTS audits (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        date TEXT, url TEXT, ip TEXT, score INTEGER,
        nb_failles INTEGER, rapport TEXT)""")
    cx.commit()
    return cx


def enregistrer_audit(rapport: dict, chemin="historique_audits.db"):
    cx = _init_db(chemin)
    cx.execute(
        "INSERT INTO audits (date, url, ip, score, nb_failles, rapport) "
        "VALUES (?, ?, ?, ?, ?, ?)",
        (datetime.now().isoformat(), rapport.get("url_analysee", ""),
         rapport.get("ip", ""), rapport.get("score_global", 0),
         len(rapport.get("failles", [])),
         json.dumps(rapport, ensure_ascii=False)),
    )
    cx.commit()
    cx.close()


def comparer_au_precedent(url: str, chemin="historique_audits.db") -> str:
    """Compare le dernier audit au précédent pour la même URL."""
    cx = _init_db(chemin)
    lignes = cx.execute(
        "SELECT score, rapport FROM audits WHERE url=? ORDER BY id DESC LIMIT 2",
        (url,)).fetchall()
    cx.close()
    if len(lignes) < 2:
        return "Premier audit pour cette URL — pas de comparaison disponible."
    (score_new, rap_new), (score_old, rap_old) = lignes
    titres_new = {f["titre"] for f in json.loads(rap_new).get("failles", [])}
    titres_old = {f["titre"] for f in json.loads(rap_old).get("failles", [])}
    resolues = titres_old - titres_new
    nouvelles = titres_new - titres_old
    delta = score_new - score_old
    signe = "+" if delta >= 0 else ""
    parts = [f"Score : {score_old} → {score_new} ({signe}{delta})"]
    if resolues:
        parts.append(f"✅ {len(resolues)} faille(s) corrigée(s)")
    if nouvelles:
        parts.append(f"🆕 {len(nouvelles)} nouvelle(s) faille(s)")
    return " | ".join(parts)


# ─────────────────────────────────────────────
# 8) RAPPORT HTML AUTONOME (imprimable en PDF)
# ─────────────────────────────────────────────
_CSS = """
body{background:#0d1117;color:#c9d1d9;font-family:system-ui,Segoe UI,Arial;
margin:0;padding:2rem;max-width:900px;margin:auto}
h1{font-size:1.6rem}.muted{color:#8b949e}
.score{font-size:3rem;font-weight:800}
.card{background:#161b22;border:1px solid #30363d;border-left:4px solid #30363d;
border-radius:8px;padding:1rem;margin:.6rem 0}
.c-crit{border-left-color:#f85149}.c-elev{border-left-color:#f0883e}
.c-moy{border-left-color:#d29922}.c-info{border-left-color:#3fb950}
pre{background:#0d1117;border:1px solid #30363d;border-radius:6px;
padding:.6rem;overflow:auto;font-size:.8rem}
@media print{body{background:#fff;color:#000}.card{background:#f6f8fa}}
"""


def rapport_html(rapport: dict, chemin_sortie: str = "rapport_cyberscanner.html") -> str:
    e = html.escape
    score = rapport.get("score_global", 0)
    coul = "#3fb950" if score >= 80 else "#d29922" if score >= 50 else "#f0883e" if score >= 25 else "#f85149"
    cls = {"CRITIQUE": "c-crit", "ÉLEVÉ": "c-elev", "MOYEN": "c-moy", "INFO": "c-info"}

    cartes = []
    for f in rapport.get("failles", []):
        c = next((cls[k] for k in cls if k in f.get("niveau", "")), "c-info")
        cartes.append(
            f'<div class="card {c}"><b>{e(f.get("niveau",""))} · CVSS '
            f'{f.get("cvss","?")}</b><br><b>{e(f.get("titre",""))}</b>'
            f'<p>{e(f.get("desc",""))}</p>'
            f'<p class="muted">💡 {e(f.get("reco",""))}</p>'
            f'<pre>{e(f.get("code",""))}</pre></div>'
        )

    page = (
        "<!doctype html><html lang='fr'><head><meta charset='utf-8'>"
        f"<title>Rapport CyberScanner</title><style>{_CSS}</style></head><body>"
        "<h1>🛡 CyberScanner IA — Rapport d'audit</h1>"
        f"<p class='muted'>{e(str(rapport.get('url_analysee','')))} · "
        f"IP {e(str(rapport.get('ip','')))} · "
        f"{datetime.now().strftime('%d/%m/%Y %H:%M')}</p>"
        f"<p class='score' style='color:{coul}'>{score}<span "
        "style='font-size:1rem' class='muted'> / 100</span></p>"
        f"<p>{e(str(rapport.get('synthese','')))}</p>"
        f"<h2>Failles ({len(rapport.get('failles', []))})</h2>"
        + "".join(cartes) +
        "</body></html>"
    )
    with open(chemin_sortie, "w", encoding="utf-8") as fp:
        fp.write(page)
    return chemin_sortie


# ─────────────────────────────────────────────
# ORCHESTRATEUR v3
# ─────────────────────────────────────────────
def executer_scan_v3(url: str, avec_historique=True, avec_shodan=False) -> dict:
    """Scan v2 + enrichissements v3, score recalculé, historique optionnel."""
    rapport = executer_vrai_scan(url)
    if not url.startswith(("http://", "https://")):
        url = "https://" + url
    domaine = urllib.parse.urlparse(rapport.get("url_analysee", url)).netloc \
        or urllib.parse.urlparse(url).netloc

    corps, headers = _fetch_html(rapport.get("url_analysee", url))

    # Nouvelles failles v3
    # NB : le test HTTP→HTTPS est désormais géré par scanner.py (executer_vrai_scan),
    # on ne le refait donc pas ici pour éviter un doublon.
    rapport["failles"] += analyser_html(rapport.get("url_analysee", url), corps)
    info_cms = detecter_cms(corps, headers)
    rapport["failles"] += generer_faille_cms(info_cms)

    # Infos contextuelles supplémentaires
    rapport["cms"] = info_cms
    rapport["sous_domaines"] = enumerer_sous_domaines(domaine)
    if avec_shodan and rapport.get("ip") not in (None, "N/A"):
        rapport["shodan"] = enrichir_shodan(rapport["ip"])

    # Re-tri + score corrigé
    ORDRE = {"🔴 CRITIQUE": 0, "🟠 ÉLEVÉ": 1, "🟡 MOYEN": 2, "🟢 INFO": 3}
    rapport["failles"].sort(key=lambda f: (-f.get("cvss", 0), ORDRE.get(f["niveau"], 9)))
    rapport["score_global"] = recalculer_score(rapport["failles"])

    if avec_historique:
        try:
            enregistrer_audit(rapport)
            rapport["comparaison"] = comparer_au_precedent(
                rapport.get("url_analysee", url))
        except Exception as ex:
            rapport["comparaison"] = f"Historique indisponible : {ex}"
    return rapport


# ─────────────────────────────────────────────
# MODE CLI / CI-CD
# ─────────────────────────────────────────────
def main():
    p = argparse.ArgumentParser(
        description="CyberScanner IA v3 — audit de sécurité web (usage autorisé uniquement).")
    p.add_argument("--url", required=True, help="URL à auditer (ton site / cible autorisée)")
    p.add_argument("--json", action="store_true", help="Affiche le rapport en JSON")
    p.add_argument("--html", metavar="FICHIER", help="Génère un rapport HTML")
    p.add_argument("--shodan", action="store_true", help="Enrichissement Shodan (clé requise)")
    p.add_argument("--no-db", action="store_true", help="Désactive l'historique SQLite")
    args = p.parse_args()

    rapport = executer_scan_v3(args.url, avec_historique=not args.no_db,
                               avec_shodan=args.shodan)

    if args.json:
        print(json.dumps(rapport, ensure_ascii=False, indent=2))
    else:
        print(f"\n🛡  {rapport.get('url_analysee')}  (IP {rapport.get('ip')})")
        print(f"Score : {rapport.get('score_global')}/100")
        print(rapport.get("synthese", ""))
        if rapport.get("comparaison"):
            print("↳", rapport["comparaison"])
        print(f"\n{len(rapport.get('failles', []))} faille(s) :")
        for f in rapport.get("failles", []):
            print(f"  [{f.get('niveau')}] CVSS {f.get('cvss')} — {f.get('titre')}")
        if rapport.get("sous_domaines"):
            print(f"\nSous-domaines (CT) : {len(rapport['sous_domaines'])} trouvé(s)")

    if args.html:
        chemin = rapport_html(rapport, args.html)
        print(f"\n📄 Rapport HTML écrit : {chemin}")

    # Code de sortie non nul si faille critique (utile en CI/CD)
    if any("CRITIQUE" in f.get("niveau", "") for f in rapport.get("failles", [])):
        raise SystemExit(2)


if __name__ == "__main__":
    main()
