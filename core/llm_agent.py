import json

import ollama

from config.settings import LLM_MODEL


class LLMAgent:
    def __init__(self):
        self.model = LLM_MODEL

    def _build_ooda_prompt(self, alert_data: dict) -> str:
        return f"""
Tu es un RSSI Virtuel senior, analyste SOC L2/L3 et incident responder.
Ton role est de produire une analyse OODA dense, exploitable par un responsable securite,
pas un simple resume pedagogique.

CONTEXTE OPERATIONNEL :
- Environnement cible : PME camerounaise avec ressources limitees, reseau d'entreprise, firewall pfSense, Suricata, postes utilisateurs et serveurs internes.
- Objectif : aider l'analyste a comprendre l'incident, decider vite, documenter les preuves et executer un playbook concret.
- Niveau attendu : analyse technique detaillee, hypotheses explicites, priorisation, actions mesurables.

DONNEES DE L'ALERTE :
- Signature : {alert_data.get('alert')}
- Machine    : {alert_data.get('machine_name')}
- IP Source  : {alert_data.get('ip') or alert_data.get('source_ip')}
- IP Dest.   : {alert_data.get('dest_ip', 'non fournie')}
- Protocole  : {alert_data.get('proto', 'non fourni')}
- Categorie  : {alert_data.get('category', 'non fournie')}
- Severite   : {alert_data.get('severity', 'medium')}
- Timestamp  : {alert_data.get('timestamp', 'non fourni')}

EXIGENCES DE DENSITE :
- Ne fais pas de reponse courte.
- Evite les phrases generiques comme "verifier les logs" sans dire quels logs, quoi chercher et pourquoi.
- Si une donnee manque, dis ce qui manque et comment la collecter.
- Appuie chaque conclusion sur un indice observable de l'alerte.
- Differencie clairement : faits observes, hypotheses, impact, niveau de confiance, actions immediates.
- Donne des actions realistes pour une PME avec peu d'outils.
- Mentionne les risques metier : indisponibilite, fuite de donnees, propagation, reputation, interruption d'activite.

OBSERVE :
- Redige 2 a 3 paragraphes techniques.
- Explique la signature, le comportement reseau probable, les ports/protocoles possibles, la tactique attaquant probable.
- Liste les artefacts a collecter : journaux Suricata, firewall, DNS, DHCP, endpoint, authentification, processus, connexions.
- Donne les limites de l'alerte : ce qu'elle prouve et ce qu'elle ne prouve pas encore.

ORIENT :
- Analyse le contexte et les hypotheses.
- Donne au moins 3 scenarios possibles : faux positif, reconnaissance interne, machine compromise, outil admin legitime, selon le cas.
- Pour chaque scenario, donne les indices qui confirmeraient ou infirmeraient.
- Evalue l'impact, l'exposition, la propagation laterale, la criticite de l'actif, le risque donnees.
- Donne un niveau de confiance qualitatif : faible, moyen ou eleve, avec justification.

DECIDE :
- Choisis une gravite parmi exactement : Critique, Élevé, Moyen, Faible.
- Decide si l'isolation est recommandee maintenant.
- Justifie la decision en tenant compte du risque, du cout d'isolation, du niveau de preuve et de la severite Suricata.
- Donne une decision operationnelle claire : isoler, surveiller renforce, investiguer avant action, ou escalader.

AGIR / PLAYBOOK :
- Diagnostic : paragraphe dense et operationnel.
- Actions immediates : au moins 8 actions concretes dans les 30 premieres minutes.
- Etapes de remediation : au moins 10 etapes numerotees, chacune actionnable.
- Prevention : controles durables, regles Suricata/pfSense, durcissement endpoint, sauvegardes, sensibilisation, supervision.
- Ajoute des commandes ou verifications quand c'est utile, sans inventer d'outils non mentionnes.

IMPORTANT :
- Reponds uniquement en francais.
- Reponds uniquement avec ce JSON valide, sans markdown, sans texte avant ou apres.
- Les chaines peuvent contenir des retours a la ligne pour etre lisibles.

{{
  "observe": "Analyse dense des faits observes, preuves, limites et artefacts a collecter...",
  "orient": "Hypotheses, scenarios, impact, niveau de confiance et points de confirmation...",
  "decide": {{
    "gravity": "Critique/Élevé/Moyen/Faible",
    "isolate": true,
    "justification": "Justification detaillee de la decision, avec arbitrage risque/preuve/cout operationnel..."
  }},
  "playbook": {{
    "diagnostic": "Diagnostic operationnel dense...",
    "actions_immediates": [
      "Action immediate 1 precise...",
      "Action immediate 2 precise...",
      "Action immediate 3 precise...",
      "Action immediate 4 precise...",
      "Action immediate 5 precise...",
      "Action immediate 6 precise...",
      "Action immediate 7 precise...",
      "Action immediate 8 precise..."
    ],
    "etapes": [
      "1. Etape de remediation detaillee...",
      "2. Etape de remediation detaillee...",
      "3. Etape de remediation detaillee...",
      "4. Etape de remediation detaillee...",
      "5. Etape de remediation detaillee...",
      "6. Etape de remediation detaillee...",
      "7. Etape de remediation detaillee...",
      "8. Etape de remediation detaillee...",
      "9. Etape de remediation detaillee...",
      "10. Etape de remediation detaillee..."
    ],
    "prevention": "Mesures preventives durables et adaptees au contexte PME..."
  }}
}}
"""

    def analyze_with_ooda(self, alert_data: dict, language: str = "fr"):
        prompt = self._build_ooda_prompt(alert_data)

        try:
            response = ollama.chat(
                model=self.model,
                messages=[{"role": "user", "content": prompt}],
                options={
                    "temperature": 0.25,
                    "num_predict": 4200,
                    "top_p": 0.9,
                    "num_gpu": 0,
                },
            )
            content = response["message"]["content"]

            if "```json" in content:
                content = content.split("```json")[1].split("```")[0]
            elif "```" in content:
                content = content.split("```")[1].split("```")[0]

            return json.loads(content.strip())

        except Exception as e:
            return {"error": str(e)}

    def analyze_with_ooda_stream(self, alert_data: dict):
        """Version streaming : yield les tokens au fur et a mesure."""
        prompt = self._build_ooda_prompt(alert_data)

        try:
            stream = ollama.chat(
                model=self.model,
                messages=[{"role": "user", "content": prompt}],
                stream=True,
                options={
                    "temperature": 0.25,
                    "num_predict": 4200,
                    "top_p": 0.9,
                    "num_gpu": 0,
                },
            )
            for chunk in stream:
                token = chunk["message"]["content"]
                yield token

        except Exception as e:
            yield f"ERREUR: {str(e)}"
