"""Prohibited-proxy matching for ETH-001 (fair lending), driven by the signed taxonomy.

The taxonomy lives in ``governance/domains/ethics.anchor`` (``prohibited_proxies``). Names
are normalized first, so ``zip_code``, ``zipCode`` and ``"Zip-Code"`` all match the
declared term ``"zip code"``. This closes the gap where only literal, spaced phrases matched.

Coverage is still only as good as the declared terms (the rule file marks synonym coverage
as partial) plus a short list of directly protected attributes below.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Dict, Iterable, List, Optional

import yaml

# Attributes protected outright under ECOA / Reg. B. "age" and "color" are left out on purpose:
# "account age" and "color" columns are common benign feature names, and age has lawful uses.
DIRECT_ATTRIBUTES = {
    "race": "racial_discrimination",
    "ethnicity": "racial_discrimination",
    "religion": "religious_discrimination",
    "national origin": "racial_discrimination",
    "gender": "gender_discrimination",
    "sex": "gender_discrimination",
}

_CAMEL = re.compile(r"(?<=[a-z0-9])(?=[A-Z])")
_SEPARATORS = re.compile(r"[\s_\-./]+")


def normalize(name: str) -> str:
    return _SEPARATORS.sub(" ", _CAMEL.sub(" ", str(name))).strip().lower()


@dataclass(frozen=True)
class ProxyHit:
    feature: str
    term: str
    canonical: str
    rationale: Optional[str] = None


def _taxonomy_path() -> Path:
    import anchor

    return Path(anchor.__file__).parent / "governance" / "domains" / "ethics.anchor"


@lru_cache(maxsize=4)
def load_taxonomy(path: Optional[str] = None) -> Dict[str, Dict[str, Optional[str]]]:
    """Return {normalized term: {"canonical": ..., "rationale": ...}}."""
    data = yaml.safe_load(Path(path or _taxonomy_path()).read_text(encoding="utf-8-sig"))
    terms: Dict[str, Dict[str, Optional[str]]] = {}
    for rule in (data or {}).get("rules", []) or []:
        if isinstance(rule, dict) and rule.get("id") == "ETH-001":
            for group in rule.get("prohibited_proxies", []) or []:
                for term in group.get("surface_terms", []) or []:
                    terms[normalize(term)] = {"canonical": group.get("canonical"), "rationale": group.get("rationale")}
    for term, canonical in DIRECT_ATTRIBUTES.items():
        terms.setdefault(term, {"canonical": canonical, "rationale": "ECOA 701(a) / Reg. B 1002.4"})
    return terms


def find_proxies(feature_names: Iterable[str], taxonomy_path: Optional[str] = None) -> List[ProxyHit]:
    taxonomy = load_taxonomy(taxonomy_path)
    hits: List[ProxyHit] = []
    for feature in feature_names:
        norm = f" {normalize(feature)} "
        for term, meta in taxonomy.items():
            if f" {term} " in norm:
                hits.append(ProxyHit(str(feature), term, str(meta["canonical"]), meta["rationale"]))
                break
    return hits
