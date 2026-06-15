from dataclasses import dataclass
from html import escape
import re


@dataclass(frozen=True)
class HighlightRule:
    text: str
    css_class: str
    tooltip: str


def build_highlighted_html(text: str, rules: list[HighlightRule]) -> str:
    if not text:
        return ""
    if not rules:
        return escape(text).replace("\n", "<br>")

    spans: list[tuple[int, int, HighlightRule]] = []
    for rule in rules:
        if not rule.text:
            continue
        pattern = re.compile(re.escape(rule.text), flags=re.IGNORECASE)
        for match in pattern.finditer(text):
            spans.append((match.start(), match.end(), rule))

    filtered_spans = _filter_overlapping_spans(spans)
    if not filtered_spans:
        return escape(text).replace("\n", "<br>")

    parts: list[str] = []
    cursor = 0
    for start, end, rule in filtered_spans:
        if start > cursor:
            parts.append(escape(text[cursor:start]))
        highlighted_value = escape(text[start:end])
        parts.append(
            f'<mark class="risk-highlight {rule.css_class}" title="{escape(rule.tooltip)}">{highlighted_value}</mark>'
        )
        cursor = end

    if cursor < len(text):
        parts.append(escape(text[cursor:]))

    return "".join(parts).replace("\n", "<br>")


def _filter_overlapping_spans(spans: list[tuple[int, int, HighlightRule]]) -> list[tuple[int, int, HighlightRule]]:
    ordered_spans = sorted(spans, key=lambda item: (item[0], -(item[1] - item[0])))
    filtered: list[tuple[int, int, HighlightRule]] = []
    cursor = -1

    for start, end, rule in ordered_spans:
        if start < cursor:
            continue
        filtered.append((start, end, rule))
        cursor = end

    return filtered
