from dataclasses import dataclass
from decimal import Decimal


@dataclass(frozen=True)
class RiskAssessment:
    prediction: str
    risk_band: str
    confidence: Decimal


def clamp_score(score: int) -> int:
    return max(0, min(int(score), 100))


def assess_risk(score: int, signal_count: int) -> RiskAssessment:
    bounded_score = clamp_score(score)
    if bounded_score >= 70:
        prediction = "phishing"
    elif bounded_score >= 40:
        prediction = "suspicious"
    else:
        prediction = "legitimate"

    if bounded_score >= 85:
        risk_band = "Critical risk"
    elif bounded_score >= 70:
        risk_band = "High risk"
    elif bounded_score >= 40:
        risk_band = "Medium risk"
    else:
        risk_band = "Low risk"

    confidence = calculate_confidence(risk_score=bounded_score, prediction=prediction, signal_count=signal_count)
    return RiskAssessment(prediction=prediction, risk_band=risk_band, confidence=confidence)


def calculate_confidence(risk_score: int, prediction: str, signal_count: int) -> Decimal:
    if prediction == "phishing":
        baseline = 0.72 + min((risk_score - 70) * 0.0065, 0.21)
    elif prediction == "suspicious":
        baseline = 0.58 + min((risk_score - 40) * 0.0075, 0.2)
    else:
        baseline = 0.55 + min((39 - risk_score) * 0.0055, 0.15)

    signal_bonus = min(signal_count * 0.01, 0.05)
    return Decimal(f"{min(max(baseline + signal_bonus, 0.55), 0.96):.2f}")
