"""
ia_engine.py — CyberScanner IA · Moteur d'amélioration autonome
================================================================

Couche d'intelligence qui s'ajoute à scanner.py / app.py.

Deux usages :
  1) ia_auto_amelioration(solution, contexte)  -> boucle Critique → Amélioration
     (version durcie de ta fonction d'origine)
  2) synthese_remediation_ia(rapport_scan)     -> transforme la sortie de
     executer_vrai_scan() en un plan de remédiation priorisé et contextuel.

Pourquoi cette version plutôt que la tienne :
  - Client initialisé à la demande (pas de crash à l'import si la clé manque).
  - Gestion d'erreurs : un appel API qui échoue ne casse pas l'app.
  - Critère d'arrêt : la boucle s'arrête dès que la solution est jugée
    satisfaisante (on ne brûle pas N itérations d'API pour rien).
  - Multi-fournisseur : Anthropic (Claude) OU OpenAI (GPT-4o), au choix.
  - Sortie structurée : on récupère l'historique des critiques + chaque version,
    ce qui permet de tout afficher dans Streamlit.

Dépendances (selon le fournisseur choisi) :
    pip install anthropic        # pour provider="anthropic"
    pip install openai           # pour provider="openai"

Clés API (variables d'environnement) :
    ANTHROPIC_API_KEY  ou  OPENAI_API_KEY
"""

import os
import re
from dataclasses import dataclass, field


# ─────────────────────────────────────────────
# CLIENT LLM UNIFIÉ (Anthropic + OpenAI)
# ─────────────────────────────────────────────
class ClientLLM:
    """Abstraction minimale au-dessus des deux SDK, initialisée à la demande."""

    MODELES_DEFAUT = {
        "anthropic": "claude-sonnet-4-6",
        "openai": "gpt-4o",
    }

    def __init__(self, provider: str | None = None, api_key: str | None = None,
                 model: str | None = None):
        # Auto-détection du fournisseur si non précisé.
        if provider is None:
            if os.environ.get("ANTHROPIC_API_KEY"):
                provider = "anthropic"
            elif os.environ.get("OPENAI_API_KEY"):
                provider = "openai"
            else:
                raise RuntimeError(
                    "Aucune clé API trouvée. Définis ANTHROPIC_API_KEY "
                    "ou OPENAI_API_KEY (ou passe api_key=...)."
                )
        self.provider = provider
        self.model = model or self.MODELES_DEFAUT[provider]
        self._api_key = api_key
        self._client = None  # initialisation paresseuse

    def _get_client(self):
        if self._client is not None:
            return self._client
        if self.provider == "anthropic":
            import anthropic
            self._client = anthropic.Anthropic(
                api_key=self._api_key or os.environ.get("ANTHROPIC_API_KEY")
            )
        elif self.provider == "openai":
            from openai import OpenAI
            self._client = OpenAI(
                api_key=self._api_key or os.environ.get("OPENAI_API_KEY")
            )
        else:
            raise ValueError(f"Fournisseur inconnu : {self.provider}")
        return self._client

    def generer(self, system: str, user: str,
                temperature: float = 0.4, max_tokens: int = 4000) -> str:
        """Un appel = un texte renvoyé. Lève une exception en cas d'échec."""
        client = self._get_client()
        if self.provider == "anthropic":
            resp = client.messages.create(
                model=self.model,
                max_tokens=max_tokens,
                temperature=temperature,
                system=system,
                messages=[{"role": "user", "content": user}],
            )
            return "".join(b.text for b in resp.content if b.type == "text")
        else:  # openai
            resp = client.chat.completions.create(
                model=self.model,
                temperature=temperature,
                max_tokens=max_tokens,
                messages=[
                    {"role": "system", "content": system},
                    {"role": "user", "content": user},
                ],
            )
            return resp.choices[0].message.content or ""


# ─────────────────────────────────────────────
# RÉSULTAT STRUCTURÉ
# ─────────────────────────────────────────────
@dataclass
class EtapeAmelioration:
    version: int
    critiques: str
    solution: str
    satisfaisant: bool


@dataclass
class ResultatAmelioration:
    solution_finale: str
    iterations: int
    historique: list = field(default_factory=list)
    erreur: str | None = None


# ─────────────────────────────────────────────
# 1) BOUCLE CRITIQUE → AMÉLIORATION
# ─────────────────────────────────────────────
def _verdict_satisfaisant(critique: str) -> bool:
    """Lit la ligne machine 'VERDICT: ...' que l'on demande au critique."""
    m = re.search(r"VERDICT\s*:\s*(SATISFAISANT|A_AMELIORER)", critique, re.IGNORECASE)
    return bool(m) and m.group(1).upper() == "SATISFAISANT"


def ia_auto_amelioration(solution_actuelle: str,
                         contexte_projet: str,
                         iterations: int = 3,
                         provider: str | None = None,
                         api_key: str | None = None,
                         model: str | None = None,
                         on_step=None) -> ResultatAmelioration:
    """
    Prend une solution technique, la critique puis la réécrit, en boucle.
    S'arrête dès que le critique juge la solution satisfaisante, ou après
    `iterations` tours.

    `on_step(EtapeAmelioration)` : callback optionnel pour l'affichage live.
    """
    try:
        llm = ClientLLM(provider=provider, api_key=api_key, model=model)
    except Exception as e:
        return ResultatAmelioration(solution_finale=solution_actuelle,
                                    iterations=0, erreur=str(e))

    solution = solution_actuelle
    historique = []
    historique_critiques = "Aucune critique précédente."

    for i in range(iterations):
        version = i + 2  # la solution de départ est la "v1"

        # ── Étape A : le critique (avocat du diable) ──
        sys_crit = (
            "Tu es un ingénieur principal en cybersécurité, rigoureux et concis. "
            "Tu identifies les faiblesses RÉELLES d'une solution, sans en inventer."
        )
        user_crit = (
            f"Projet : {contexte_projet}\n\n"
            "Analyse la solution ci-dessous et liste UNIQUEMENT ses faiblesses "
            "majeures (sécurité, robustesse, faux positifs/négatifs, performance, "
            "maintenabilité). Sois concret et bref.\n\n"
            f"Critiques déjà traitées aux tours précédents :\n{historique_critiques}\n\n"
            "SOLUTION À ANALYSER :\n"
            f"{solution}\n\n"
            "Termine OBLIGATOIREMENT par une ligne seule au format exact :\n"
            "VERDICT: SATISFAISANT   (si plus aucune faiblesse notable)\n"
            "VERDICT: A_AMELIORER    (s'il reste des points à corriger)"
        )
        try:
            critiques = llm.generer(sys_crit, user_crit, temperature=0.2)
        except Exception as e:
            return ResultatAmelioration(solution_finale=solution,
                                        iterations=i, historique=historique,
                                        erreur=f"Échec critique (tour {i+1}) : {e}")

        satisfaisant = _verdict_satisfaisant(critiques)
        if satisfaisant:
            etape = EtapeAmelioration(version, critiques, solution, True)
            historique.append(etape)
            if on_step:
                on_step(etape)
            break  # inutile de réécrire une solution déjà jugée bonne

        # ── Étape B : l'amélioration ──
        sys_amel = (
            "Tu es un développeur expert. Tu réécris une solution pour corriger "
            "des critiques précises, sans introduire de régression."
        )
        user_amel = (
            f"Projet : {contexte_projet}\n\n"
            "Réécris la solution en corrigeant impérativement ces critiques :\n"
            f"{critiques}\n\n"
            "SOLUTION ACTUELLE :\n"
            f"{solution}\n\n"
            f"Fournis la version v{version}, robuste et optimisée. "
            "Renvoie uniquement le code/la solution finale, dans un bloc ``` ```."
        )
        try:
            nouvelle = llm.generer(sys_amel, user_amel, temperature=0.5)
        except Exception as e:
            return ResultatAmelioration(solution_finale=solution,
                                        iterations=i, historique=historique,
                                        erreur=f"Échec amélioration (tour {i+1}) : {e}")

        # On extrait le bloc de code si présent.
        bloc = re.search(r"```(?:\w+)?\n(.*?)```", nouvelle, re.DOTALL)
        solution = bloc.group(1).strip() if bloc else nouvelle.strip()

        etape = EtapeAmelioration(version, critiques, solution, False)
        historique.append(etape)
        historique_critiques = critiques
        if on_step:
            on_step(etape)

    return ResultatAmelioration(
        solution_finale=solution,
        iterations=len(historique),
        historique=historique,
    )


# ─────────────────────────────────────────────
# 2) BRANCHEMENT DIRECT SUR TON SCANNER
# ─────────────────────────────────────────────
def synthese_remediation_ia(rapport_scan: dict,
                            provider: str | None = None,
                            api_key: str | None = None,
                            model: str | None = None) -> str:
    """
    Prend la sortie de executer_vrai_scan() et produit un PLAN D'ACTION
    priorisé et contextualisé (au-delà des conseils statiques par faille).

    Idéal pour un onglet "🧠 Plan IA" dans app.py.
    """
    failles = rapport_scan.get("failles", [])
    if not failles:
        return "✅ Aucune faille détectée : aucun plan de remédiation nécessaire."

    # On condense les failles pour ne pas envoyer un payload énorme.
    resume = "\n".join(
        f"- [{f.get('niveau','?')} | CVSS {f.get('cvss','?')}] {f.get('titre','')}"
        f" → {f.get('desc','')}"
        for f in failles
    )
    contexte = (
        f"URL : {rapport_scan.get('url_analysee','?')} | "
        f"IP : {rapport_scan.get('ip','?')} | "
        f"Score global : {rapport_scan.get('score_global','?')}/100 | "
        f"Ports ouverts : {rapport_scan.get('ports_ouverts', [])}"
    )

    try:
        llm = ClientLLM(provider=provider, api_key=api_key, model=model)
    except Exception as e:
        return f"⚠️ Plan IA indisponible : {e}"

    system = (
        "Tu es un consultant cybersécurité. Tu transformes une liste de failles "
        "techniques en plan d'action clair pour un administrateur, en tenant "
        "compte des dépendances entre corrections et de l'effort/impact."
    )
    user = (
        f"Contexte de l'audit :\n{contexte}\n\n"
        f"Failles détectées :\n{resume}\n\n"
        "Produis un plan de remédiation en 3 phases (Urgent / Court terme / "
        "Renforcement), en priorisant par impact réel et non seulement par CVSS. "
        "Pour chaque action : ce qu'il faut faire, pourquoi, et l'effort estimé "
        "(faible/moyen/élevé). Reste concis et opérationnel."
    )
    try:
        return llm.generer(system, user, temperature=0.3, max_tokens=2000)
    except Exception as e:
        return f"⚠️ Erreur lors de la génération du plan : {e}"


# ─────────────────────────────────────────────
# Test rapide en ligne de commande
# ─────────────────────────────────────────────
if __name__ == "__main__":
    demo = "ports_a_tester = [22, 80, 443]  # scan séquentiel, timeout 1s"
    res = ia_auto_amelioration(
        demo,
        contexte_projet="Scanner de ports pour audit web",
        iterations=2,
    )
    if res.erreur:
        print("Erreur :", res.erreur)
    else:
        print(f"Terminé en {res.iterations} itération(s).\n")
        print("=== Solution finale ===")
        print(res.solution_finale)
