from datetime import datetime

from config.logging import logger
from config.settings import BUSINESS_CRITICAL_ASSETS, FALSE_POSITIVE_THRESHOLD, ISOLATION_THRESHOLD
from core.llm_agent import LLMAgent
from core.quarantine_agent import QuarantineAgent
from core.soc_knowledge_base import enrich_analysis_with_knowledge


class DecisionEngine:
    GRAVITY_SCORE = {"Critique": 100, "Élevé": 75, "Moyen": 50, "Faible": 25}
    SEVERITY_SCORE = {"critical": 100, "high": 75, "medium": 50, "low": 25}

    def __init__(self):
        self.llm = LLMAgent()
        self.quarantine = QuarantineAgent()

    def _compute_score(self, gravity: str, severity: str) -> int:
        return int(self.GRAVITY_SCORE.get(gravity, 50) * .7 + self.SEVERITY_SCORE.get(severity, 50) * .3)

    def _business_priority(self, alert: dict, technical_score: int) -> tuple[int, str]:
        identifiers = {str(alert.get("source_ip", "")), str(alert.get("dest_ip", "")), str(alert.get("machine_name", ""))}
        if identifiers & BUSINESS_CRITICAL_ASSETS:
            return min(100, technical_score + 25), "critical_asset"
        signature = (alert.get("alert") or "").lower()
        if any(word in signature for word in ("ransomware", "trojan", "malware", "exfiltration")):
            return min(100, technical_score + 15), "elevated"
        return technical_score, "normal"

    def process_alert(self, alert: dict, use_llm: bool = False) -> dict:
        logger.info("OODA analysis requested signature=%s", (alert.get("alert") or "")[:80])
        analysis = self.llm.analyze_with_ooda(alert) if use_llm else self._fallback_analysis(alert)
        if use_llm and "error" in analysis:
            logger.warning("LLM failed; using deterministic fallback: %s", analysis["error"])
            analysis = self._fallback_analysis(alert)
        analysis = enrich_analysis_with_knowledge(analysis, alert)
        decide = analysis.get("decide", {})
        gravity = decide.get("gravity", "Moyen")
        technical_score = self._compute_score(gravity, alert.get("severity", "medium"))
        priority_score, business_impact = self._business_priority(alert, technical_score)
        isolate = bool(decide.get("isolate", False)) and priority_score >= ISOLATION_THRESHOLD
        if priority_score <= FALSE_POSITIVE_THRESHOLD:
            isolate = False
        quarantine_result = None
        if isolate:
            quarantine_result = self.quarantine.isolate(alert.get("source_ip", ""), alert.get("alert", ""))
            isolate = quarantine_result["status"] in {"isolated", "simulated", "already_isolated"}
        return {"alert_id": alert.get("id"), "machine": alert.get("machine_name"), "gravity": gravity,
                "score": technical_score, "priority_score": priority_score, "business_impact": business_impact,
                "should_isolate": isolate, "quarantine": quarantine_result, "analysis": analysis,
                "timestamp": alert.get("timestamp", datetime.utcnow().isoformat())}

    def _fallback_analysis(self, alert: dict) -> dict:
        severity = alert.get("severity", "medium")
        gravity = {"critical": "Critique", "high": "Élevé", "medium": "Moyen", "low": "Faible"}.get(severity, "Moyen")
        source = alert.get("source_ip") or alert.get("ip") or "IP inconnue"
        dest = alert.get("dest_ip") or "destination non précisée"
        signature = alert.get("alert", "alerte inconnue")
        category = alert.get("category") or "catégorie non fournie"
        proto = alert.get("proto") or "protocole non fourni"
        sig = signature.lower()

        incident_type = "alerte IDS"
        objective = "qualifier l'événement et corréler les preuves réseau/endpoint"
        evidence_focus = [
            "fenêtre temporelle exacte dans eve.json et alertes Suricata voisines",
            "flux pfSense autour de la source, de la destination et des ports touchés",
            "baux DHCP, table ARP et inventaire pour confirmer l'équipement réel",
            "journaux DNS/proxy pour repérer une activité externe liée",
            "processus, connexions actives, tâches planifiées et sessions utilisateur sur l'endpoint",
        ]
        immediate = [
            f"Confirmer que {source} appartient bien au périmètre autorisé et identifier son propriétaire.",
            f"Extraire les événements Suricata/pfSense autour de {source} -> {dest} sur les 15 minutes avant/après.",
            "Vérifier si la signature est isolée, répétée, ou corrélée à d'autres alertes sur la même source.",
            "Créer ou mettre à jour l'incident avec horodatage, IP, signature, sévérité, destination et protocole.",
        ]
        investigation = [
            "Établir une mini-chronologie : première alerte, pic d'activité, dernière occurrence, action de confinement.",
            "Comparer le comportement avec le rôle métier de la machine : poste admin, serveur, scanner autorisé ou poste utilisateur.",
            "Contrôler les authentifications récentes, connexions sortantes, modifications système et logiciels lancés.",
            "Chercher d'autres IOC liés : domaines, IP externes, ports inhabituels, fichiers récents, comptes utilisés.",
        ]
        containment = [
            "Maintenir l'isolation pfSense si le trafic est non autorisé, répété ou orienté vers plusieurs cibles.",
            "Préserver les preuves avant nettoyage : export Suricata, logs firewall, captures si disponibles, état endpoint.",
            "Ne libérer la machine qu'après disparition du trafic suspect et validation par l'analyste.",
        ]
        prevention = "Documenter la cause, enrichir les règles de détection, et ajouter l'actif ou la signature à la base de connaissance SOC."

        if any(word in sig for word in ("nmap", "scan", "user-agent", "scripting engine")):
            incident_type = "reconnaissance active / scan réseau"
            objective = "déterminer si le scan est légitime, opportuniste ou précurseur d'un mouvement latéral"
            immediate = [
                f"Conserver l'isolation de {source} si elle a été appliquée automatiquement et vérifier que la règle RSSI-ISOLATION est en tête du LAN.",
                "Lister les ports, hôtes et VLAN ciblés par la source pour mesurer l'étendue de la reconnaissance.",
                "Vérifier si l'adresse correspond à Kali, un poste admin, un scanner interne ou un équipement non inventorié.",
                "Contrôler les journaux pfSense : volume de connexions, destinations multiples, ports sensibles comme 22/80/443/445/3389.",
                "Chercher une activité post-scan dans les 30 minutes : tentatives SSH/RDP/SMB, web fuzzing, brute force ou téléchargement suspect.",
            ]
            investigation = [
                "Confirmer l'utilisateur connecté et le contexte : test autorisé, maintenance, pentest, ou activité non planifiée.",
                "Comparer les signatures associées : Nmap User-Agent, NSE, ICMP anomalies, mismatch applicatif, scans TCP/UDP.",
                "Identifier les cibles les plus touchées et prioriser celles qui exposent des services critiques.",
                "Si l'endpoint est Kali ou un poste inconnu, vérifier l'adresse MAC, le port switch/VMnet et le bail DHCP.",
                "Si la source est un poste utilisateur, rechercher outils de scan installés, historique shell, processus récents et connexions actives.",
            ]
            containment = [
                "Garder l'isolation tant que le propriétaire et l'autorisation du scan ne sont pas confirmés.",
                "Bloquer temporairement les flux de reconnaissance vers les segments sensibles si plusieurs cibles sont touchées.",
                "Libérer uniquement après validation : scan autorisé documenté ou poste contrôlé et trafic stoppé.",
            ]
            prevention = "Créer une fenêtre de maintenance pour les scans légitimes, taguer les scanners autorisés et alerter seulement hors plage prévue."
        elif any(word in sig for word in ("malware", "trojan", "ransomware", "beacon", "cnc", "c2")):
            incident_type = "suspicion malware / compromission endpoint"
            objective = "contenir la machine et vérifier l'existence d'un binaire, d'une persistance ou d'un canal C2"
            immediate = [
                f"Isoler {source} immédiatement si ce n'est pas déjà fait et préserver l'état mémoire/logs.",
                "Bloquer les domaines/IP de commande et contrôle observés dans DNS, proxy et firewall.",
                "Identifier le compte utilisateur actif et révoquer les sessions si une compromission est plausible.",
                "Lancer une collecte endpoint : processus, services, tâches planifiées, chemins d'exécution, hash de fichiers récents.",
                "Notifier l'équipe IT/RSSI et ouvrir un incident priorité haute avec chaîne de preuves.",
            ]
            investigation = [
                "Rechercher le patient zéro : première alerte, fichier initial, email, téléchargement ou clé USB.",
                "Comparer les connexions sortantes avant/après l'alerte pour détecter exfiltration ou beaconing périodique.",
                "Chercher propagation latérale : SMB, RDP, WinRM, SSH, partages réseau et authentifications anormales.",
                "Vérifier les sauvegardes et l'intégrité des fichiers critiques si la signature évoque ransomware.",
            ]
            containment = [
                "Maintenir la quarantaine jusqu'à éradication complète et scan de contrôle propre.",
                "Réinitialiser les mots de passe exposés et invalider les tokens/sessions associés.",
                "Réinstaller ou restaurer depuis image saine si l'intégrité endpoint n'est pas démontrable.",
            ]
            prevention = "Ajouter les IOC au blocage, durcir EDR/antivirus, patcher la faille d'entrée et sensibiliser l'utilisateur concerné."
        elif "icmp" in sig:
            incident_type = "anomalie ICMP / reconnaissance bas niveau"
            objective = "distinguer bruit réseau, scan ICMP, tunnel ou outil de découverte"
            immediate = [
                f"Mesurer le volume ICMP émis par {source} et les destinations touchées.",
                "Vérifier si l'anomalie accompagne un scan TCP/UDP ou une découverte réseau plus large.",
                "Contrôler la règle pfSense et les logs pour voir si le trafic est bloqué, autorisé ou répété.",
                "Identifier l'équipement via DHCP/ARP et vérifier s'il s'agit d'un outil de test autorisé.",
            ]
            containment = [
                "Isoler seulement si l'anomalie est massive, répétée, ou corrélée à d'autres signatures de scan/exploitation.",
                "Limiter ICMP inter-segments si le trafic traverse pfSense vers des zones sensibles.",
            ]

        observe = (
            f"Alerte Suricata reçue depuis {source} vers {dest} : '{signature}'. "
            f"Type probable : {incident_type}. Sévérité source : {severity}; protocole : {proto}; catégorie : {category}. "
            "L'événement prouve un comportement détecté par signature IDS, mais ne prouve pas seul une compromission complète. "
            f"Les artefacts prioritaires sont : {', '.join(evidence_focus)}."
        )
        orient = (
            f"Objectif analyste : {objective}. Trois hypothèses doivent être tranchées : activité légitime planifiée, "
            "reconnaissance/attaque en cours, ou machine déjà compromise. La confiance reste moyenne tant que les logs endpoint, "
            "DHCP/DNS et firewall ne sont pas corrélés. La priorité augmente si la source touche plusieurs hôtes, vise des services sensibles, "
            "ou si l'actif source/destination est critique pour le métier."
        )
        justification = (
            "Isolation automatique autorisée car la sévérité et le score dépassent le seuil de confinement."
            if severity in {"critical", "high"} else
            "Surveillance renforcée recommandée : l'alerte nécessite corrélation avant confinement automatique."
        )
        analysis = {
            "observe": observe,
            "orient": orient,
            "decide": {"gravity": gravity, "isolate": severity in {"critical", "high"}, "justification": justification},
            "playbook": {
                "diagnostic": f"Incident {incident_type} sur {source}. But des 30 premières minutes : qualifier, contenir si nécessaire, préserver les preuves et décider d'une libération ou escalade.",
                "actions_immediates": immediate,
                "etapes": investigation + containment,
                "prevention": prevention,
            },
        }
        return enrich_analysis_with_knowledge(analysis, alert)

