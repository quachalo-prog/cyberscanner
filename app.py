"""
app.py — CyberScanner IA (interface Streamlit, mobile-first)
============================================================
Optimisée pour smartphone (Pixel / Android / iPhone) :
  - Mise en page centrée (lisible sur écran étroit).
  - Boutons larges, faciles à toucher.
  - Compteurs en grille qui se réorganise selon la largeur.
  - Fiches de failles empilées (plus de colonnes serrées).
  - CSS responsive (media queries pour petits écrans).

Conserve : intégration v3 (HTML, CMS, sous-domaines, historique),
onglet Plan IA, rapport HTML, et les corrections des bugs #2 et #3.

Lancement : streamlit run app.py
Astuce mobile : dans Chrome, menu ⋮ → « Ajouter à l'écran d'accueil »
pour utiliser CyberScanner comme une application.
"""

import json
import streamlit as st

# ── Imports robustes : l'app marche même si v3 / IA manquent ──
try:
    from scanner_v3 import executer_scan_v3, rapport_html
    _V3 = True
except Exception:
    _V3 = False
    rapport_html = None

from scanner import executer_vrai_scan

try:
    from ia_engine import synthese_remediation_ia
    _IA = True
except Exception:
    _IA = False


def executer_scan(url):
    return executer_scan_v3(url) if _V3 else executer_vrai_scan(url)


# ─────────────────────────────────────────────
# CONFIG — layout "centered" = bien plus lisible sur mobile
# ─────────────────────────────────────────────
st.set_page_config(page_title="CyberScanner IA", page_icon="🛡",
                   layout="centered", initial_sidebar_state="collapsed")

st.markdown("""
<style>
 .stApp { background:#0d1117; color:#c9d1d9; }
 /* Boutons larges et confortables au doigt */
 .stButton > button { width:100%; padding:.7rem 1rem; font-size:1.05rem;
   border-radius:10px; font-weight:700; }
 .stTextInput input { font-size:1.05rem; padding:.7rem; }

 .badge { display:inline-block; font-size:.72rem; font-weight:700; padding:2px 8px;
   border-radius:20px; margin-right:6px; }
 .badge-critique{background:rgba(248,81,73,.18);color:#f85149;}
 .badge-eleve{background:rgba(240,136,62,.18);color:#f0883e;}
 .badge-moyen{background:rgba(210,153,34,.18);color:#d29922;}
 .badge-info{background:rgba(63,185,80,.18);color:#3fb950;}

 /* Score */
 .score-card{background:#161b22;border:1px solid #30363d;border-radius:12px;
   padding:1.1rem;text-align:center;margin-bottom:.8rem;}
 .score-num{font-size:3.2rem;font-weight:800;line-height:1;}
 .score-bar{margin-top:10px;height:8px;background:#21262d;border-radius:4px;overflow:hidden;}

 /* Compteurs : grille qui s'adapte (4 sur grand écran, 2x2 sur mobile) */
 .counters{display:flex;gap:8px;flex-wrap:wrap;margin-bottom:.6rem;}
 .cbox{flex:1 1 120px;background:#161b22;border:1px solid #30363d;
   border-radius:10px;padding:.7rem;text-align:center;}
 .cnum{font-size:1.8rem;font-weight:800;line-height:1;}
 .clab{font-size:.72rem;color:#8b949e;margin-top:3px;}

 /* CVSS inline dans les fiches */
 .cvss-chip{display:inline-block;font-weight:800;font-size:.85rem;
   padding:2px 10px;border-radius:8px;background:#21262d;}

 .info-pill{display:inline-block;background:#161b22;border:1px solid #30363d;
   border-radius:6px;padding:4px 10px;font-size:.8rem;margin:3px 4px 3px 0;
   font-family:monospace;}
 .log-row{font-family:monospace;font-size:.74rem;padding:3px 6px;border-radius:3px;margin:1px 0;}
 .log-succes{background:rgba(63,185,80,.08);color:#3fb950;}
 .log-echec{background:rgba(248,81,73,.08);color:#f85149;}
 .log-alerte{background:rgba(248,81,73,.12);color:#f0883e;}
 .log-cours{background:rgba(88,166,255,.08);color:#58a6ff;}
 .log-info{color:#8b949e;}
 #MainMenu, footer { visibility:hidden; }

 /* Petits écrans : on resserre */
 @media (max-width:640px){
   .score-num{font-size:2.6rem;}
   .cnum{font-size:1.5rem;}
   h1{font-size:1.5rem !important;}
 }
</style>
""", unsafe_allow_html=True)


# ─────────────────────────────────────────────
# HELPERS
# ─────────────────────────────────────────────
def couleur_score(score):
    if score >= 80: return "#3fb950"
    if score >= 50: return "#d29922"
    if score >= 25: return "#f0883e"
    return "#f85149"


def classe_badge(niveau):
    if "CRITIQUE" in niveau: return "badge-critique", "CRITIQUE"
    if "ÉLEVÉ" in niveau:    return "badge-eleve", "ÉLEVÉ"
    if "MOYEN" in niveau:    return "badge-moyen", "MOYEN"
    return "badge-info", "INFO"


def afficher_faille(faille, idx):
    # Bug #3 : CVSS toujours numérique
    cvss = faille.get("cvss", 0.0)
    if not isinstance(cvss, (int, float)):
        cvss = 0.0
    cls, lbl = classe_badge(faille.get("niveau", ""))
    with st.expander(f"{faille.get('niveau','')} — {faille.get('titre','')}",
                     expanded=(idx == 0)):
        # Empilé (pas de colonnes serrées sur mobile)
        col_chip = couleur_score(max(0, 100 - cvss * 10))
        st.markdown(f'<span class="badge {cls}">{lbl}</span> '
                    f'<span class="cvss-chip" style="color:{col_chip}">CVSS {cvss:.1f}</span>',
                    unsafe_allow_html=True)
        st.markdown("**📋 Description**")
        st.markdown(faille.get("desc", ""))
        st.markdown("**💡 Recommandation**")
        st.markdown(faille.get("reco", ""))
        if faille.get("code"):
            st.code(faille["code"], language="bash")


def afficher_logs(etapes):
    html = ('<div style="background:#0d1117;border:1px solid #30363d;border-radius:8px;'
            'padding:.8rem;max-height:380px;overflow-y:auto;">')
    for e in etapes:
        statut = e.get("Statut", "").upper()
        if "SUCCÈS" in statut or "VÉRIFIÉ" in statut: cls = "log-succes"
        elif "ÉCHEC" in statut: cls = "log-echec"
        elif "ALERTE" in statut: cls = "log-alerte"
        elif "EN COURS" in statut: cls = "log-cours"
        else: cls = "log-info"
        duree = e.get("Durée (ms)", "")
        suffixe = f" [{duree}]" if duree else ""
        html += (f'<div class="log-row {cls}">{e.get("Heure","")} '
                 f'[{statut}] {e.get("Action / Étape","")} — '
                 f'{e.get("Détails techniques","")}{suffixe}</div>')
    html += "</div>"
    st.markdown(html, unsafe_allow_html=True)


# ─────────────────────────────────────────────
# EN-TÊTE & SAISIE (empilés pour le mobile)
# ─────────────────────────────────────────────
st.markdown("""
<div style="padding:1rem 0 .3rem">
 <h1 style="margin:0;font-weight:800;">🛡 CyberScanner IA
 <span style="font-size:.9rem;font-weight:400;background:#21262d;border:1px solid #30363d;
 border-radius:20px;padding:2px 8px;margin-left:6px;vertical-align:middle;">v3</span></h1>
 <p style="color:#8b949e;margin-top:4px;font-size:.9rem;">Audit de sécurité web · mobile</p>
</div>""", unsafe_allow_html=True)

st.caption("⚠️ N'auditez que vos propres sites ou des cibles autorisées (ex. scanme.nmap.org).")

url_cible = st.text_input("🌐 URL à auditer", placeholder="https://mon-site.com")
lancer = st.button("🚀 Lancer l'audit", type="primary")
mode_novice = st.checkbox("💬 Mode explication novice", value=True)

if _V3:
    st.caption("📱 Astuce : menu ⋮ de Chrome → « Ajouter à l'écran d'accueil ».")

st.divider()

# ─────────────────────────────────────────────
# LANCEMENT (Bug #2 : vrai spinner, pas de fausse barre)
# ─────────────────────────────────────────────
if lancer:
    if not url_cible.strip():
        st.warning("⚠️ Entrez une URL avant de lancer l'analyse.")
        st.stop()
    with st.spinner("🔍 Audit en cours…"):
        st.session_state["resultat"] = executer_scan(url_cible.strip())

# ─────────────────────────────────────────────
# RÉSULTATS
# ─────────────────────────────────────────────
if "resultat" in st.session_state:
    d = st.session_state["resultat"]
    failles = d.get("failles", [])
    score = d.get("score_global", 0)
    ssl_info = d.get("ssl_info", {})
    ports_ouverts = d.get("ports_ouverts", [])

    cs = "#f85149" if "ROUGE" in d.get("synthese", "") else (
        "#d29922" if "VIGILANCE" in d.get("synthese", "") else "#3fb950")
    st.markdown(
        f'<div style="background:{cs}18;border:1px solid {cs}44;border-radius:10px;'
        f'padding:.9rem 1rem;margin-bottom:.8rem;">{d.get("synthese","")}</div>',
        unsafe_allow_html=True)

    # Score (pleine largeur)
    c = couleur_score(score)
    st.markdown(f"""
    <div class="score-card">
      <div class="score-num" style="color:{c}">{score}<span style="font-size:1rem;color:#8b949e"> / 100</span></div>
      <div style="font-size:.7rem;color:#8b949e;text-transform:uppercase;letter-spacing:.1em;margin-top:4px;">Score de sécurité</div>
      <div class="score-bar"><div style="width:{score}%;height:100%;background:{c};"></div></div>
    </div>""", unsafe_allow_html=True)

    # Compteurs (grille flexible : 4 en ligne, 2x2 sur mobile)
    compteurs = ""
    for emoji, lab, coul, filtre in [("🔴", "Critiques", "#f85149", "CRITIQUE"),
                                     ("🟠", "Élevés", "#f0883e", "ÉLEVÉ"),
                                     ("🟡", "Moyens", "#d29922", "MOYEN"),
                                     ("🟢", "Infos", "#3fb950", "INFO")]:
        n = sum(1 for f in failles if filtre in f.get("niveau", ""))
        compteurs += (f'<div class="cbox"><div class="cnum" style="color:{coul}">{n}</div>'
                      f'<div class="clab">{emoji} {lab}</div></div>')
    st.markdown(f'<div class="counters">{compteurs}</div>', unsafe_allow_html=True)

    # Méta-infos (pastilles qui s'enroulent)
    meta = [f"🌐 {d.get('url_analysee','—')}", f"🖥 {d.get('ip','—')}"]
    if ssl_info.get("ok"):
        meta.append(f"🔒 {ssl_info.get('proto','?')} · {ssl_info.get('jours','?')} j")
    if ports_ouverts:
        meta.append(f"🔌 {ports_ouverts}")
    if d.get("cms", {}).get("cms"):
        v = d["cms"].get("version")
        meta.append(f"🧩 {d['cms']['cms']}" + (f" {v}" if v else ""))
    if d.get("sous_domaines"):
        meta.append(f"🔗 {len(d['sous_domaines'])} sous-dom.")
    st.markdown("".join(f'<span class="info-pill">{m}</span>' for m in meta),
                unsafe_allow_html=True)
    if d.get("comparaison"):
        st.caption("📈 " + d["comparaison"])

    st.divider()

    libelles = [f"🔥 Failles ({len(failles)})", "📋 Journal", "📥 Export"]
    if _IA:
        libelles.append("🧠 Plan IA")
    onglets = st.tabs(libelles)

    with onglets[0]:
        if not failles:
            st.success("🏆 Aucune faille détectée !")
        else:
            niveaux = ["🔴 CRITIQUE", "🟠 ÉLEVÉ", "🟡 MOYEN", "🟢 INFO"]
            dispo = [n for n in niveaux if any(n == f.get("niveau") for f in failles)]
            filtre = st.multiselect("Filtrer :", dispo, default=dispo)
            if mode_novice:
                st.info("💬 Chaque faille est expliquée avec un correctif copiable.")
            for i, f in enumerate([f for f in failles if f.get("niveau") in filtre]):
                afficher_faille(f, i)

    with onglets[1]:
        afficher_logs(d.get("etapes", []))

    with onglets[2]:
        rapport_export = {
            "meta": {"outil": "CyberScanner IA v3", "url": d.get("url_analysee"),
                     "ip": d.get("ip"), "score": score},
            "ssl": ssl_info, "ports_ouverts": ports_ouverts, "failles": failles,
            "sous_domaines": d.get("sous_domaines", []), "cms": d.get("cms", {}),
            "journal": d.get("etapes", []),
        }
        json_str = json.dumps(rapport_export, ensure_ascii=False, indent=2)
        st.download_button("⬇️ Rapport JSON", json_str,
                           file_name=f"cyberscanner_{d.get('ip','rapport')}.json",
                           mime="application/json")
        if _V3 and rapport_html:
            import tempfile, os
            chemin = rapport_html(d, os.path.join(tempfile.gettempdir(), "rapport.html"))
            with open(chemin, "rb") as fp:
                st.download_button("📄 Rapport HTML (imprimable en PDF)", fp.read(),
                                   file_name="rapport_cyberscanner.html", mime="text/html")

    if _IA:
        with onglets[3]:
            st.caption("Plan de remédiation priorisé, généré par l'IA (clé API requise).")
            if st.button("🧠 Générer le plan d'action"):
                with st.spinner("L'IA analyse les failles…"):
                    plan = synthese_remediation_ia(d)
                st.markdown(plan)
