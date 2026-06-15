from dataclasses import dataclass
from decimal import Decimal

from .constants import CREDENTIAL_TOKENS
from .header_analysis import analyze_headers
from .highlighting import HighlightRule, build_highlighted_html
from .keyword_detection import detect_keywords
from .link_verification import analyze_links, extract_sender_domain, validate_sender_domain
from .risk_scoring import assess_risk, clamp_score


@dataclass
class AnalysisResult:
    prediction: str
    confidence: Decimal
    risk_score: int
    explanation: str
    signals: list[str]
    risk_band: str
    url_findings: list[dict[str, str]]
    sender_domain: str
    sender_domain_status: str
    sender_domain_summary: str
    keyword_hits: list[dict[str, str]]
    header_findings: list[dict[str, str]]
    reason_groups: list[dict[str, str]]
    highlighted_subject_html: str
    highlighted_body_html: str
    score_breakdown: list[dict[str, str]]


class EmailAnalyzerService:
    def __init__(self, custom_keyword_rules: list[dict[str, object]] | None = None) -> None:
        self.custom_keyword_rules = custom_keyword_rules or []

    def analyze(
        self,
        sender_email: str,
        subject: str,
        body: str,
        raw_headers: str = "",
    ) -> AnalysisResult:
        sender_domain = extract_sender_domain(sender_email)
        content = f"{subject}\n{body}\n{raw_headers}".lower()
        signals: list[str] = []
        reason_groups: list[dict[str, str]] = []

        keyword_matches, keyword_score = detect_keywords(
            subject=subject,
            body=body,
            custom_rules=self.custom_keyword_rules,
        )
        if keyword_matches:
            signals.extend(match.detail for match in keyword_matches)
            reason_groups.append(
                {
                    "category": "Suspicious Keywords",
                    "severity": self._highest_match_severity(keyword_matches),
                    "summary": f"Found {len(keyword_matches)} suspicious keyword pattern(s).",
                    "detail": ", ".join(match.phrase for match in keyword_matches[:6]),
                }
            )

        url_findings, url_score, url_reasons = analyze_links(
            body=body,
            sender_domain=sender_domain,
            content=content,
        )
        signals.extend(url_reasons)
        if url_findings:
            reason_groups.append(
                {
                    "category": "Unsafe Links",
                    "severity": self._severity_from_score(url_score),
                    "summary": f"Inspected {len(url_findings)} embedded link(s).",
                    "detail": ", ".join(finding.domain for finding in url_findings[:4]),
                }
            )

        header_findings, header_score, header_metadata = analyze_headers(
            raw_headers=raw_headers,
            sender_email=sender_email,
        )
        risky_header_findings = [item for item in header_findings if item.risk_score > 0]
        if risky_header_findings:
            signals.extend(item.explanation for item in risky_header_findings)
            reason_groups.append(
                {
                    "category": "Header Analysis",
                    "severity": self._severity_from_score(header_score),
                    "summary": "Header checks identified alignment or authentication issues.",
                    "detail": ", ".join(item.header for item in risky_header_findings),
                }
            )

        (
            sender_domain_status,
            sender_domain_summary,
            sender_domain_score,
            sender_domain_reasons,
        ) = validate_sender_domain(
            sender_domain=sender_domain,
            content=content,
            header_from_domain=header_metadata.get("from_domain", ""),
        )
        if sender_domain_reasons:
            signals.extend(sender_domain_reasons)
            reason_groups.append(
                {
                    "category": "Sender Verification",
                    "severity": self._severity_from_score(sender_domain_score),
                    "summary": f"Sender domain status: {sender_domain_status}.",
                    "detail": sender_domain_summary,
                }
            )

        behavior_score, behavior_reasons = self._collect_behavior_signals(subject=subject, body=body, content=content)
        if behavior_reasons:
            signals.extend(behavior_reasons)
            reason_groups.append(
                {
                    "category": "Behavioral Signals",
                    "severity": self._severity_from_score(behavior_score),
                    "summary": "Formatting and urgency patterns increased the score.",
                    "detail": " ".join(behavior_reasons[:2]),
                }
            )

        total_score = clamp_score(keyword_score + url_score + header_score + sender_domain_score + behavior_score)
        assessment = assess_risk(score=total_score, signal_count=len(signals))
        explanation = self._build_summary_explanation(reason_groups=reason_groups, prediction=assessment.prediction)
        highlight_rules = self._build_highlight_rules(keyword_matches=keyword_matches, url_findings=url_findings)
        score_breakdown = self._build_score_breakdown(
            keyword_score=keyword_score,
            url_score=url_score,
            header_score=header_score,
            sender_domain_score=sender_domain_score,
            behavior_score=behavior_score,
            total_score=total_score,
        )

        return AnalysisResult(
            prediction=assessment.prediction,
            confidence=assessment.confidence,
            risk_score=total_score,
            explanation=explanation,
            signals=signals or ["No strong phishing indicators were detected."],
            risk_band=assessment.risk_band,
            url_findings=[
                {
                    "url": finding.url,
                    "domain": finding.domain,
                    "verdict": finding.verdict,
                    "explanation": finding.explanation,
                    "risk_score": str(finding.risk_score),
                }
                for finding in url_findings
            ],
            sender_domain=sender_domain,
            sender_domain_status=sender_domain_status,
            sender_domain_summary=sender_domain_summary,
            keyword_hits=[
                {
                    "phrase": match.phrase,
                    "weight": str(match.weight),
                    "category": match.category.replace("-", " ").title(),
                    "occurrences": str(match.occurrences),
                    "source": match.source.title(),
                    "detail": match.detail,
                    "severity": match.severity,
                }
                for match in keyword_matches
            ],
            header_findings=[
                {
                    "header": finding.header,
                    "verdict": finding.verdict,
                    "risk_score": str(finding.risk_score),
                    "explanation": finding.explanation,
                }
                for finding in header_findings
            ],
            reason_groups=reason_groups or [
                {
                    "category": "No Strong Signals",
                    "severity": "low",
                    "summary": "No strong phishing indicators were detected.",
                    "detail": "The content still deserves human review if it requests money, credentials, or urgent action.",
                }
            ],
            highlighted_subject_html=build_highlighted_html(subject, highlight_rules),
            highlighted_body_html=build_highlighted_html(body, highlight_rules),
            score_breakdown=score_breakdown,
        )

    def _collect_behavior_signals(
        self,
        subject: str,
        body: str,
        content: str,
    ) -> tuple[int, list[str]]:
        risk_score = 0
        reasons: list[str] = []

        if subject.isupper() and subject:
            risk_score += 8
            reasons.append("Subject is fully uppercase and looks urgent.")

        if subject.count("!") >= 2 or body.count("!") >= 3:
            risk_score += 6
            reasons.append("Heavy use of exclamation marks increases urgency risk.")

        if any(token in content for token in CREDENTIAL_TOKENS):
            risk_score += 18
            reasons.append("Requests sensitive credentials or identity details.")

        if "http://" in body.lower():
            risk_score += 6
            reasons.append("Plain HTTP links were found in the email body.")

        return min(risk_score, 25), reasons

    def _build_highlight_rules(self, keyword_matches, url_findings) -> list[HighlightRule]:
        highlight_rules: list[HighlightRule] = []
        seen_tokens: set[str] = set()

        for match in keyword_matches:
            token = match.phrase.lower()
            if token in seen_tokens:
                continue
            seen_tokens.add(token)
            highlight_rules.append(
                HighlightRule(
                    text=match.phrase,
                    css_class=f"risk-highlight-{match.severity}",
                    tooltip=f"Keyword rule matched: {match.phrase}",
                )
            )

        for finding in url_findings:
            token = finding.url.lower()
            if token in seen_tokens:
                continue
            seen_tokens.add(token)
            highlight_rules.append(
                HighlightRule(
                    text=finding.url,
                    css_class="risk-highlight-link",
                    tooltip=f"Link check: {finding.verdict}",
                )
            )

        return highlight_rules

    def _build_summary_explanation(self, reason_groups: list[dict[str, str]], prediction: str) -> str:
        if not reason_groups:
            return "No strong phishing indicators were detected."

        if prediction == "phishing":
            opener = "This message triggered a high-risk phishing profile."
        elif prediction == "suspicious":
            opener = "This message shows enough warning signs to require manual review."
        else:
            opener = "This message appears relatively safe based on the available signals."

        top_reasons = " ".join(group["summary"] for group in reason_groups[:2])
        if len(reason_groups) > 2:
            top_reasons += " Additional warning patterns were also detected."
        return f"{opener} {top_reasons}".strip()

    def _build_score_breakdown(
        self,
        keyword_score: int,
        url_score: int,
        header_score: int,
        sender_domain_score: int,
        behavior_score: int,
        total_score: int,
    ) -> list[dict[str, str]]:
        rows = [
            {
                "label": "Keyword Detection",
                "score": keyword_score,
                "note": "Weighted keyword and phrase matches found in the subject and body.",
            },
            {
                "label": "Link Verification",
                "score": url_score,
                "note": "Shorteners, HTTP links, mismatched domains, and suspicious TLDs.",
            },
            {
                "label": "Header Analysis",
                "score": header_score,
                "note": "SPF, DKIM, DMARC, Reply-To, Return-Path, and From alignment checks.",
            },
            {
                "label": "Sender Verification",
                "score": sender_domain_score,
                "note": "Free-mail impersonation and sender-domain spoofing heuristics.",
            },
            {
                "label": "Behavior Signals",
                "score": behavior_score,
                "note": "Urgency, formatting pressure, and credential-request language.",
            },
        ]

        highest_score = max((row["score"] for row in rows), default=1) or 1
        return [
            {
                "label": row["label"],
                "score": str(row["score"]),
                "width": f"{(row['score'] / highest_score) * 100:.1f}%" if row["score"] else "0%",
                "note": row["note"],
                "total_score": str(total_score),
            }
            for row in rows
        ]

    def _severity_from_score(self, score: int) -> str:
        if score >= 20:
            return "high"
        if score >= 8:
            return "medium"
        return "low"

    def _highest_match_severity(self, matches) -> str:
        severities = [match.severity for match in matches]
        if "high" in severities:
            return "high"
        if "medium" in severities:
            return "medium"
        return "low"
