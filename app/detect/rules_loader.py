from __future__ import annotations

from pathlib import Path
from typing import List

import yaml

from app.models import Rule


def load_rules(rules_dir: str | Path) -> List[Rule]:
    """Load rule YAML files from a directory. Invalid rules are skipped with an error message."""
    path = Path(rules_dir)
    rules: List[Rule] = []
    if not path.exists():
        return rules
    for file in sorted(path.glob("*.yml")) + sorted(path.glob("*.yaml")):
        try:
            data = yaml.safe_load(file.read_text(encoding="utf-8")) or {}
            if isinstance(data, list):
                # allow multiple rules per file
                for item in data:
                    rules.append(Rule.model_validate(item))
            else:
                rules.append(Rule.model_validate(data))
        except Exception as e:
            # Don't crash the whole engine because of one bad rule file.
            print(f"[rules] Skipping invalid rule file {file.name}: {e}")
    return rules
