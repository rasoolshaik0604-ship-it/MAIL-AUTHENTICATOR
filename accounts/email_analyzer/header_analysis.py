from dataclasses import dataclass
from email.parser import HeaderParser
from email.utils import parseaddr

from .link_verification import extract_sender_domain


@dataclass(frozen=True)
class HeaderFinding:
    header: str
    verdict: str
    risk_score: int
    explanation: str


def analyze_headers(
    raw_headers: str,
    sender_email: str,
) -> tuple[list[HeaderFinding], int, dict[str, str]]:
    normalized_headers = (raw_headers or "").strip()
    if not normalized_headers:
        return [], 0, {}

    parsed_headers = HeaderParser().parsestr(normalized_headers, headersonly=True)
    sender_domain = extract_sender_domain(sender_email)
    from_address = parseaddr(parsed_headers.get("From", ""))[1] or parsed_headers.get("From", "")
    reply_to_address = parseaddr(parsed_headers.get("Reply-To", ""))[1] or parsed_headers.get("Reply-To", "")
    return_path_address = parseaddr(parsed_headers.get("Return-Path", ""))[1] or parsed_headers.get("Return-Path", "")

    from_domain = extract_sender_domain(from_address)
    reply_to_domain = extract_sender_domain(reply_to_address)
    return_path_domain = extract_sender_domain(return_path_address)

    findings: list[HeaderFinding] = []

    if from_domain and sender_domain and from_domain != sender_domain:
        findings.append(
            HeaderFinding(
                header="From",
                verdict="Mismatch",
                risk_score=16,
                explanation="The From header email does not match the sender address provided for the analysis.",
            )
        )

    if reply_to_domain and sender_domain and reply_to_domain != sender_domain:
        findings.append(
            HeaderFinding(
                header="Reply-To",
                verdict="Mismatch",
                risk_score=12,
                explanation="The Reply-To header points to a different domain, which can redirect replies to an attacker-controlled inbox.",
            )
        )

    if return_path_domain and sender_domain and return_path_domain != sender_domain:
        findings.append(
            HeaderFinding(
                header="Return-Path",
                verdict="Mismatch",
                risk_score=10,
                explanation="The Return-Path domain does not match the visible sender domain.",
            )
        )

    authentication_blob = " ".join(
        part
        for part in (
            parsed_headers.get("Authentication-Results", ""),
            parsed_headers.get("Received-SPF", ""),
        )
        if part
    ).lower()

    if authentication_blob:
        if "spf=fail" in authentication_blob or "softfail" in authentication_blob:
            findings.append(
                HeaderFinding(
                    header="SPF",
                    verdict="Fail",
                    risk_score=18,
                    explanation="SPF validation failed, which increases spoofing risk.",
                )
            )
        elif "spf=pass" in authentication_blob:
            findings.append(
                HeaderFinding(
                    header="SPF",
                    verdict="Pass",
                    risk_score=0,
                    explanation="SPF validation passed in the supplied header set.",
                )
            )

        if "dkim=fail" in authentication_blob:
            findings.append(
                HeaderFinding(
                    header="DKIM",
                    verdict="Fail",
                    risk_score=16,
                    explanation="DKIM validation failed, so the message signature could not be trusted.",
                )
            )
        elif "dkim=pass" in authentication_blob:
            findings.append(
                HeaderFinding(
                    header="DKIM",
                    verdict="Pass",
                    risk_score=0,
                    explanation="DKIM validation passed in the supplied header set.",
                )
            )

        if "dmarc=fail" in authentication_blob:
            findings.append(
                HeaderFinding(
                    header="DMARC",
                    verdict="Fail",
                    risk_score=18,
                    explanation="DMARC validation failed, which is a strong phishing signal when the sender claims to be a known brand.",
                )
            )
        elif "dmarc=pass" in authentication_blob:
            findings.append(
                HeaderFinding(
                    header="DMARC",
                    verdict="Pass",
                    risk_score=0,
                    explanation="DMARC validation passed in the supplied header set.",
                )
            )

    total_risk = sum(item.risk_score for item in findings)
    metadata = {
        "from_domain": from_domain,
        "reply_to_domain": reply_to_domain,
        "return_path_domain": return_path_domain,
    }
    return findings, total_risk, metadata
