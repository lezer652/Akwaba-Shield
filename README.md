# Akwaba Shield

**Supervision réseau et réponse aux incidents avec une IA locale**

Comment passer d’une alerte Suricata à une décision qu’un analyste peut expliquer et suivre dans le temps ? J’ai développé Akwaba Shield pour explorer cette question dans un laboratoire virtualisé sous VMware.

Ce prototype de centre opérationnel de sécurité (SOC) rassemble les alertes, les classe selon leur gravité et l’importance des équipements concernés, puis permet de suivre les incidents depuis une interface web. L’analyse en français par un modèle local est facultative.

## Du signal à la décision

Prenons un exemple fictif. Deux machines déclenchent une alerte similaire. L’une sert à des tests, l’autre héberge une application critique. Le moteur de décision prend en compte cette différence pour aider l’analyste à déterminer quel incident examiner en premier.

L’analyste peut demander une synthèse organisée selon le cycle OODA (observer, orienter, décider, agir). Il retrouve ensuite dans le tableau de bord la priorité, le statut et le responsable de l’incident. Un rapport PDF permet de transmettre les conclusions.

## Architecture fonctionnelle

~~~mermaid
flowchart TD
  S[Suricata · EVE JSON] --> C[Collecte et dédoublonnage]
  C --> D[Évaluation de la priorité]
  D --> I[Suivi des incidents]
  I --> W[Tableau de bord Flask]
  W --> R[Rapports PDF]
  W -. Analyse à la demande .-> L[Ollama · Mistral 7B]
  I -. Export .-> E[Elasticsearch et Kibana]
  I -. Notification .-> N[E-mail et SMS]
  I -. Confinement contrôlé .-> P[pfSense]
~~~

Le schéma présente les fonctions du prototype. Les intégrations dépendent de la configuration du laboratoire.

## Repères dans le code

| Composant | Rôle |
| --- | --- |
| `core/alert_collector.py` | Lecture des événements réseau |
| `core/decision_engine.py` | Évaluation de la priorité technique et métier |
| `core/llm_agent.py` | Analyse OODA en français avec Ollama |
| `core/quarantine_agent.py` | Gestion du confinement dans le laboratoire |
| `core/elastic_exporter.py` | Export vers Elasticsearch |
| `dashboard/` | Interface Flask, authentification et rapports |
| `database/` | Modèles et persistance avec SQLAlchemy |
| `notifications/` | Notifications par e-mail et SMS |

## Résultats de soutenance

| Indicateur | Mesure en laboratoire |
| --- | ---: |
| Délai moyen entre détection et isolement | 4,4 s |
| Taux de vrais positifs | 87 % |
| Taux de faux positifs | 5 % |
| Disponibilité sur 72 heures | 99,86 % |

Ces mesures proviennent des scénarios simulés présentés lors de ma soutenance en 2026. Elles dépendent du matériel, du trafic et du protocole d’essai. Elles ne constituent pas une garantie de performance en production.

## Démarrage local sous Windows

Avec Python 3.12, depuis la racine du dépôt, dans PowerShell sur une installation neuve :

~~~powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
Copy-Item .env.example .env
.\.venv\Scripts\python.exe -c "import secrets; print(secrets.token_urlsafe(48))"
~~~

Renseigner la valeur générée dans `SECRET_KEY` du fichier local `.env`. Ne jamais partager ce fichier. Garder la simulation activée et les intégrations externes désactivées pour la première utilisation.

~~~powershell
.\.venv\Scripts\python.exe init_local.py
.\.venv\Scripts\python.exe main.py
~~~

Ouvrir http://127.0.0.1:5000 avec le compte créé. Le script d’initialisation refuse de modifier une base contenant déjà une organisation ou un utilisateur.

## Tests ciblés

Dans une copie complète du projet, avec un environnement virtuel Python activé et une configuration de test isolée, les commandes suivantes installent les dépendances et lancent les tests ciblés.

~~~bash
python -m pip install -r requirements.txt
python -m pytest tests/test_safety_and_collection.py -q
~~~

Ces tests couvrent notamment la lecture d’événements incomplets, le dédoublonnage, la priorité des actifs critiques et les restrictions de quarantaine. Le point d’entrée `main.py` démarre également la collecte en arrière-plan. Il est réservé à un environnement de laboratoire configuré.

## Auteur

**Alain-Geremy Thieba Nambogona-Ngbanga**  
Bachelor en réseaux et systèmes informatiques · KEYCE, Yaoundé · 2026  
[LinkedIn](https://www.linkedin.com/in/alain-geremy-thieba-nambogona-ngbanga-349257352/) · [GitHub](https://github.com/lezer652)
