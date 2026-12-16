import json
import os
import re
import tempfile
from functools import lru_cache

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
KB_PATH = os.path.join(BASE_DIR, "data", "soc_knowledge_base.json")


def _normalize(value: str) -> str:
    return (value or "").strip().lower()


@lru_cache(maxsize=1)
def load_soc_knowledge() -> list[dict]:
    if not os.path.exists(KB_PATH):
        return []
    with open(KB_PATH, "r", encoding="utf-8") as fh:
        data = json.load(fh)
    return data if isinstance(data, list) else []


def list_soc_knowledge() -> list[dict]:
    return load_soc_knowledge()


def _clean_entry(entry: dict) -> dict:
    if not isinstance(entry, dict):
        raise ValueError("La fiche doit etre un objet JSON.")
    title = str(entry.get("title") or "").strip()
    if not title:
        raise ValueError("Le titre est obligatoire.")
    entry_id = re.sub(r"[^a-z0-9]+", "-", str(entry.get("id") or title).strip().lower()).strip("-")
    if not entry_id:
        raise ValueError("Identifiant invalide.")
    patterns = entry.get("signature_patterns") or []
    if isinstance(patterns, str):
        patterns = patterns.splitlines()
    patterns = [str(item).strip() for item in patterns if str(item).strip()]
    if not patterns:
        raise ValueError("Au moins une signature est obligatoire.")
    playbook = entry.get("playbook") or []
    if isinstance(playbook, str):
        playbook = playbook.splitlines()
    return {
        "id": entry_id,
        "signature_patterns": patterns,
        "title": title,
        "explanation": str(entry.get("explanation") or "").strip(),
        "risk": str(entry.get("risk") or "").strip(),
        "playbook": [str(item).strip() for item in playbook if str(item).strip()],
        "known_false_positive": str(entry.get("known_false_positive") or "").strip(),
        "recommended_action": str(entry.get("recommended_action") or "").strip(),
        "confidence": str(entry.get("confidence") or "medium").strip().lower(),
    }


def _save_entries(entries: list[dict]) -> None:
    os.makedirs(os.path.dirname(KB_PATH), exist_ok=True)
    fd, temp_path = tempfile.mkstemp(prefix="soc-kb-", suffix=".json", dir=os.path.dirname(KB_PATH))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(entries, fh, ensure_ascii=False, indent=2)
            fh.write("\n")
        os.replace(temp_path, KB_PATH)
    finally:
        if os.path.exists(temp_path):
            os.unlink(temp_path)
    load_soc_knowledge.cache_clear()


def upsert_soc_knowledge(entry: dict, current_id: str | None = None) -> dict:
    cleaned = _clean_entry(entry)
    entries = [dict(item) for item in load_soc_knowledge()]
    target_id = current_id or cleaned["id"]
    index = next((i for i, item in enumerate(entries) if item.get("id") == target_id), None)
    duplicate = next((item for item in entries if item.get("id") == cleaned["id"] and item.get("id") != target_id), None)
    if duplicate:
        raise ValueError("Une fiche utilise deja cet identifiant.")
    if index is None:
        entries.append(cleaned)
    else:
        entries[index] = cleaned
    _save_entries(entries)
    return cleaned


def delete_soc_knowledge(entry_id: str) -> bool:
    entries = [dict(item) for item in load_soc_knowledge()]
    filtered = [item for item in entries if item.get("id") != entry_id]
    if len(filtered) == len(entries):
        return False
    _save_entries(filtered)
    return True

def match_soc_knowledge(signature: str, signature_id: str | None = None) -> dict | None:
    sig = _normalize(signature)
    sid = _normalize(signature_id)
    best = None
    best_score = 0
    for entry in load_soc_knowledge():
        score = 0
        for pattern in entry.get("signature_patterns", []):
            pat = _normalize(pattern)
            if not pat:
                continue
            if pat == sid or pat == sig:
                score = max(score, 100)
            elif pat in sig:
                score = max(score, 80)
            elif sig and sig in pat:
                score = max(score, 60)
        if score > best_score:
            best = entry
            best_score = score
    if best and best_score >= 60:
        enriched = dict(best)
        enriched["match_score"] = best_score
        return enriched
    return None


def enrich_analysis_with_knowledge(analysis: dict, alert: dict) -> dict:
    if not isinstance(analysis, dict):
        analysis = {}
    knowledge = match_soc_knowledge(alert.get("alert") or alert.get("alert_msg"), alert.get("signature_id"))
    if not knowledge:
        return analysis

    analysis["soc_knowledge"] = knowledge
    playbook = analysis.setdefault("playbook", {})
    existing_steps = playbook.get("etapes") or []
    kb_steps = knowledge.get("playbook") or []
    merged_steps = list(existing_steps)
    for step in kb_steps:
        if step not in merged_steps:
            merged_steps.append(step)
    playbook["etapes"] = merged_steps
    if knowledge.get("recommended_action") and not playbook.get("knowledge_action"):
        playbook["knowledge_action"] = knowledge["recommended_action"]
    return analysis