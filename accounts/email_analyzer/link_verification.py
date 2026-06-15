from dataclasses import dataclass
import re
from urllib.parse import urlparse

from .constants import (
    COMMON_MULTI_PART_TLDS,
    FREE_MAIL_DOMAINS,
    LOOKALIKE_TRANSLATION,
    OFFICIAL_BRAND_DOMAINS,
    SHORTENER_DOMAINS,
    SUSPICIOUS_TLDS,
    TRUST_BRANDS,
)


@dataclass(frozen=True)
class LinkFinding:
    url: str
    domain: str
    verdict: str
    risk_score: int
    explanation: str
    issues: list[str]


def extract_sender_domain(sender_email: str) -> str:
    if "@" not in sender_email:
        return sender_email.strip().lower()
    return sender_email.split("@", 1)[-1].strip().lower()


def extract_urls(body: str) -> list[str]:
    raw_urls = re.findall(r"(?:(?:https?://)|(?:www\.))[^\s<>'\"]+", body, flags=re.IGNORECASE)
    cleaned_urls: list[str] = []
    seen_urls: set[str] = set()

    for raw_url in raw_urls:
        url = raw_url.rstrip(").,;!?\"'")
        if url and url not in seen_urls:
            cleaned_urls.append(url)
            seen_urls.add(url)

    return cleaned_urls


def analyze_links(body: str, sender_domain: str, content: str) -> tuple[list[LinkFinding], int, list[str]]:
    findings: list[LinkFinding] = []
    total_risk_score = 0
    reasons: list[str] = []

    for url in extract_urls(body):
        finding = inspect_url(url=url, sender_domain=sender_domain, content=content)
        findings.append(finding)
        total_risk_score += min(finding.risk_score, 24)

        if finding.verdict == "Unsafe":
            reasons.append(f"Unsafe link detected for domain {finding.domain}.")
        elif finding.verdict == "Review":
            reasons.append(f"Link domain {finding.domain} needs manual review.")

    return findings, total_risk_score, reasons


def inspect_url(url: str, sender_domain: str, content: str) -> LinkFinding:
    parsed_url = urlparse(url if re.match(r"^https?://", url, flags=re.IGNORECASE) else f"https://{url}")
    domain = (parsed_url.netloc or parsed_url.path).lower().lstrip("www.")
    risk_score = 0
    reasons: list[str] = []

    if url.lower().startswith("http://"):
        risk_score += 8
        reasons.append("it uses plain HTTP instead of HTTPS")

    if any(domain == shortener or domain.endswith(f".{shortener}") for shortener in SHORTENER_DOMAINS):
        risk_score += 18
        reasons.append("it uses a shortened redirect service")

    domain_risk_score, domain_reasons = score_domain_heuristics(domain=domain, content=content)
    risk_score += domain_risk_score
    reasons.extend(domain_reasons)

    if sender_domain and domain and not domain.endswith(sender_domain) and not sender_domain.endswith(domain):
        risk_score += 7
        reasons.append("its domain does not match the sender domain")

    if risk_score >= 20:
        verdict = "Unsafe"
    elif risk_score >= 8:
        verdict = "Review"
    else:
        verdict = "Safe"

    return LinkFinding(
        url=url,
        domain=domain or "unknown-domain",
        verdict=verdict,
        risk_score=risk_score,
        explanation=build_url_explanation(verdict=verdict, reasons=reasons),
        issues=reasons,
    )


def build_url_explanation(verdict: str, reasons: list[str]) -> str:
    if not reasons:
        return "The extracted link format looks consistent with a lower-risk destination."

    if len(reasons) == 1:
        return f"This link was marked as {verdict.lower()} because {reasons[0]}."

    return f"This link was marked as {verdict.lower()} because {reasons[0]} and {reasons[1]}."


def validate_sender_domain(
    sender_domain: str,
    content: str,
    header_from_domain: str = "",
) -> tuple[str, str, int, list[str]]:
    risk_score = 0
    reasons: list[str] = []

    domain_risk_score, domain_reasons = score_domain_heuristics(domain=sender_domain, content=content)
    risk_score += domain_risk_score
    reasons.extend(domain_reasons)

    if sender_domain in FREE_MAIL_DOMAINS and any(brand in content for brand in TRUST_BRANDS):
        risk_score += 15
        reasons.append("The sender uses a free mail provider while claiming to represent a trusted organization.")

    if header_from_domain and sender_domain and header_from_domain != sender_domain:
        risk_score += 14
        reasons.append("The From header domain does not match the sender address entered for analysis.")

    if risk_score >= 18:
        status = "Spoof Risk"
    elif risk_score >= 8:
        status = "Review"
    else:
        status = "Valid"

    summary = " ".join(reasons[:2]) if reasons else (
        "The sender domain format looks consistent and did not trigger spoofing heuristics."
    )
    return status, summary, risk_score, reasons


def score_domain_heuristics(domain: str, content: str) -> tuple[int, list[str]]:
    if not domain:
        return 10, ["The domain could not be parsed cleanly."]

    normalized_domain = domain.lower().lstrip("www.")
    registered = registered_domain(normalized_domain)
    hostname = registered.split(".", 1)[0]
    risk_score = 0
    reasons: list[str] = []

    if registered.startswith("xn--") or ".xn--" in registered:
        risk_score += 12
        reasons.append("The domain uses punycode characters that can hide look-alike text.")

    if registered.count("-") >= 2:
        risk_score += 6
        reasons.append("The domain contains multiple hyphens, which is common in spoofed domains.")

    if re.search(r"\d", hostname):
        risk_score += 5
        reasons.append("The domain mixes numbers into the hostname, which can mimic trusted brands.")

    tld = registered.rsplit(".", 1)[-1] if "." in registered else ""
    if tld in SUSPICIOUS_TLDS:
        risk_score += 10
        reasons.append(f"The domain uses a high-risk top-level domain (.{tld}).")

    lookalike_reason = detect_brand_spoof(normalized_domain, content)
    if lookalike_reason:
        risk_score += 14
        reasons.append(lookalike_reason)

    return risk_score, reasons


def detect_brand_spoof(domain: str, content: str) -> str:
    normalized_domain = domain.translate(LOOKALIKE_TRANSLATION)
    registered = registered_domain(normalized_domain)

    for brand, official_domains in OFFICIAL_BRAND_DOMAINS.items():
        if brand not in normalized_domain:
            continue
        if any(registered.endswith(official_domain) for official_domain in official_domains):
            continue
        return f"The domain references {brand.title()} but does not match that brand's official domain pattern."

    for brand in OFFICIAL_BRAND_DOMAINS:
        if brand in content and brand in normalized_domain:
            if not any(registered.endswith(official_domain) for official_domain in OFFICIAL_BRAND_DOMAINS[brand]):
                return f"The domain appears to imitate {brand.title()} while using an unrelated registered domain."

    return ""


def registered_domain(domain: str) -> str:
    parts = [part for part in domain.split(".") if part]
    if len(parts) < 2:
        return domain

    last_two = ".".join(parts[-2:])
    if last_two in COMMON_MULTI_PART_TLDS and len(parts) >= 3:
        return ".".join(parts[-3:])

    return last_two
