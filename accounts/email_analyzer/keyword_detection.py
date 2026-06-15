from dataclasses import dataclass
import re

from .constants import DEFAULT_KEYWORD_RULES


@dataclass(frozen=True)
class KeywordRuleDefinition:
    phrase: str
    weight: int
    category: str
    description: str
    source: str = "system"


@dataclass(frozen=True)
class KeywordMatch:
    phrase: str
    weight: int
    category: str
    occurrences: int
    source: str
    detail: str
    severity: str


def load_keyword_rules(custom_rules: list[dict[str, object]] | None = None) -> list[KeywordRuleDefinition]:
    loaded_rules: dict[str, KeywordRuleDefinition] = {}

    for rule in DEFAULT_KEYWORD_RULES:
        loaded_rules[rule["phrase"].lower()] = KeywordRuleDefinition(
            phrase=rule["phrase"],
            weight=int(rule["weight"]),
            category=str(rule["category"]),
            description=str(rule["description"]),
        )

    for rule in custom_rules or []:
        phrase = str(rule.get("phrase", "")).strip().lower()
        if not phrase:
            continue
        loaded_rules[phrase] = KeywordRuleDefinition(
            phrase=phrase,
            weight=int(rule.get("weight", 10)),
            category=str(rule.get("category", "custom")).strip().lower() or "custom",
            description=str(rule.get("description", "Custom keyword rule")),
            source=str(rule.get("source", "custom")),
        )

    return sorted(loaded_rules.values(), key=lambda item: (-item.weight, item.phrase))


def detect_keywords(
    subject: str,
    body: str,
    custom_rules: list[dict[str, object]] | None = None,
) -> tuple[list[KeywordMatch], int]:
    content = f"{subject}\n{body}".lower()
    matches: list[KeywordMatch] = []
    total_score = 0

    for rule in load_keyword_rules(custom_rules):
        pattern = _build_phrase_pattern(rule.phrase)
        occurrences = len(pattern.findall(content))
        if occurrences <= 0:
            continue

        weighted_hits = rule.weight * min(occurrences, 3)
        total_score += weighted_hits
        matches.append(
            KeywordMatch(
                phrase=rule.phrase,
                weight=rule.weight,
                category=rule.category,
                occurrences=occurrences,
                source=rule.source,
                severity=_severity_for_points(weighted_hits),
                detail=(
                    f"Keyword '{rule.phrase}' appeared {occurrences} time"
                    f"{'' if occurrences == 1 else 's'} and added {weighted_hits} risk points."
                ),
            )
        )

    return matches, min(total_score, 45)


def _build_phrase_pattern(phrase: str) -> re.Pattern[str]:
    escaped_phrase = re.escape(phrase.lower())
    return re.compile(rf"(?<![a-z0-9]){escaped_phrase}(?![a-z0-9])", flags=re.IGNORECASE)


def _severity_for_points(points: int) -> str:
    if points >= 20:
        return "high"
    if points >= 10:
        return "medium"
    return "low"
