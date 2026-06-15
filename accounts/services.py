from collections import Counter
import csv
from dataclasses import dataclass
from decimal import Decimal
from io import StringIO
import math
import re

from .email_analyzer.constants import (
    DEFAULT_KEYWORD_RULES,
    DISPLAY_PREDICTION_LABELS,
    FREE_MAIL_DOMAINS,
    SHORTENER_DOMAINS,
    TRUST_BRANDS,
)
from .email_analyzer.service import AnalysisResult as EmailAnalysisResult
from .email_analyzer.service import EmailAnalyzerService


SUSPICIOUS_KEYWORDS = {rule["phrase"]: int(rule["weight"]) for rule in DEFAULT_KEYWORD_RULES}
MODEL_LABELS = ("legitimate", "suspicious", "phishing")
DEFAULT_TRAINING_DATASET = """label,sender_email,subject,body
legitimate,newsletter@company.com,Monthly team update,Here is the summary of completed tasks and next week's priorities.
legitimate,hr@company.com,Interview confirmation,Your interview is confirmed for Friday morning with the engineering panel.
legitimate,billing@trustedstore.com,Invoice for your recent order,Attached is your invoice and shipping timeline for the approved purchase.
suspicious,support@secure-notice.net,Confirm your account activity,Please confirm that you recently signed in so we can keep your mailbox active.
suspicious,notify@delivery-check.com,Package delivery issue,Your package is delayed and needs address confirmation before dispatch.
suspicious,alerts@access-mail.net,Review unusual sign in,We noticed an unusual sign in and need you to verify recent activity.
phishing,security-alert@gmail.com,URGENT VERIFY YOUR PASSWORD,Click here immediately to keep your mailbox active and confirm your password now.
phishing,payments@wallet-auth.net,Refund pending today,Your refund is waiting but you must verify bank credentials through the secure form now.
phishing,admin@tinyurl-mail.com,ACCOUNT SUSPENDED NOW,Use http://bit.ly/recover to unlock your account and submit the OTP immediately.
"""


@dataclass
class MlPrototypeResult:
    prediction: str
    probability: Decimal
    confidence: Decimal
    model_score: Decimal
    feature_rows: list[dict[str, str]]
    probability_rows: list[dict[str, str]]
    explanation: str


@dataclass
class ModelStudioResult:
    sample_count: int
    label_rows: list[dict[str, str]]
    training_accuracy: Decimal
    top_indicators: list[dict[str, str]]
    preview_rows: list[dict[str, str]]
    vocabulary_size: int


@dataclass
class DemoTextModel:
    doc_counts: Counter[str]
    token_counts: dict[str, Counter[str]]
    total_tokens: Counter[str]
    vocab: set[str]
    sample_count: int


@dataclass
class InferenceConsoleResult:
    prediction: str
    confidence: Decimal
    probability_rows: list[dict[str, str]]
    evidence_rows: list[dict[str, str]]
    explanation: str
    sample_count: int
    vocabulary_size: int


def analyze_email(
    sender_email: str,
    subject: str,
    body: str,
    raw_headers: str = "",
    custom_keyword_rules: list[dict[str, object]] | None = None,
) -> EmailAnalysisResult:
    return EmailAnalyzerService(custom_keyword_rules=custom_keyword_rules).analyze(
        sender_email=sender_email,
        subject=subject,
        body=body,
        raw_headers=raw_headers,
    )


def get_prediction_display_label(prediction: str) -> str:
    return DISPLAY_PREDICTION_LABELS.get(prediction, prediction.title())


def get_recommended_actions(prediction: str) -> list[str]:
    if prediction == "phishing":
        return [
            "Do not click any links or download attachments from this message.",
            "Block the sender and report the email to your security team immediately.",
            "If credentials were entered already, change the password and revoke active sessions.",
        ]
    if prediction == "suspicious":
        return [
            "Verify the sender using an official email address or company website.",
            "Open links only after checking the destination domain very carefully.",
            "Ask a second reviewer or admin before acting on money or credential requests.",
        ]
    return [
        "The email looks relatively safe, but still verify unusual requests before acting.",
        "Keep attachment scanning and sender verification enabled in production.",
        "Store the result for audit history and future model training data.",
    ]


def get_backend_pipeline_steps() -> list[str]:
    return [
        "HTML form collects sender email, subject, and message body from the user.",
        "Django view validates the form and passes the content into the analysis service.",
        "The analysis service scores phishing indicators and returns a verdict with confidence.",
        "Django stores the result in the database and serves a detailed report page.",
    ]


def get_ml_pipeline_steps() -> list[str]:
    return [
        "Preprocess the email text and sender metadata into numeric feature values.",
        "Feed those features into a prototype classifier score that imitates an ML decision boundary.",
        "Convert the score into a phishing probability and confidence estimate.",
        "Compare the prototype ML output with the rule-based engine before a production verdict is shown.",
    ]


def get_model_studio_steps() -> list[str]:
    return [
        "Read labeled CSV samples from the training page and validate the expected columns.",
        "Tokenize email subject and body text into feature words for each label class.",
        "Estimate class probabilities with a simple smoothed text model.",
        "Report training accuracy, label balance, and the strongest phishing indicators learned.",
    ]


def get_inference_steps() -> list[str]:
    return [
        "Load labeled training samples and build token probabilities for each label class.",
        "Convert the unseen email into the same feature tokens used during training.",
        "Score the email against each class and normalize the scores into probabilities.",
        "Show the predicted class, strongest evidence tokens, and a comparison with the rule engine.",
    ]


def get_default_training_dataset() -> str:
    return DEFAULT_TRAINING_DATASET


def train_demo_model(dataset_text: str) -> ModelStudioResult:
    examples = _parse_training_examples(dataset_text)
    model = _build_demo_text_model(examples)
    predictions: list[dict[str, str]] = []
    correct_predictions = 0

    for example in examples:
        predicted_label, score = _predict_training_example(
            sender_email=example["sender_email"],
            subject=example["subject"],
            body=example["body"],
            model=model,
        )
        if predicted_label == example["label"]:
            correct_predictions += 1
        predictions.append(
            {
                "label": example["label"].title(),
                "predicted": predicted_label.title(),
                "subject": example["subject"],
                "score": f"{score:.2f}",
            }
        )

    total_examples = model.sample_count
    accuracy = Decimal(f"{correct_predictions / total_examples:.2f}")
    label_rows = [{"label": label.title(), "count": str(model.doc_counts[label])} for label in MODEL_LABELS]
    top_indicators = _compute_top_indicators(model)
    return ModelStudioResult(
        sample_count=total_examples,
        label_rows=_add_label_distribution_percentages(label_rows, total_examples),
        training_accuracy=accuracy,
        top_indicators=_add_indicator_bar_widths(top_indicators),
        preview_rows=predictions[:5],
        vocabulary_size=len(model.vocab),
    )


def run_demo_inference(dataset_text: str, sender_email: str, subject: str, body: str) -> InferenceConsoleResult:
    examples = _parse_training_examples(dataset_text)
    model = _build_demo_text_model(examples)
    scores, tokens = _score_example(sender_email=sender_email, subject=subject, body=body, model=model)
    probabilities = _softmax_scores(scores)
    predicted_label = max(probabilities, key=probabilities.get)
    sorted_probabilities = sorted(probabilities.values(), reverse=True)
    margin = sorted_probabilities[0] - sorted_probabilities[1] if len(sorted_probabilities) > 1 else sorted_probabilities[0]
    confidence = Decimal(f"{min(max(0.55 + margin, 0.55), 0.99):.2f}")
    probability_rows = [
        {
            "label": label.title(),
            "probability": f"{probabilities[label] * 100:.1f}%",
            "raw_probability": f"{probabilities[label]:.2f}",
        }
        for label in sorted(probabilities, key=probabilities.get, reverse=True)
    ]
    evidence_rows = _compute_inference_evidence(tokens=tokens, predicted_label=predicted_label, model=model)
    return InferenceConsoleResult(
        prediction=predicted_label,
        confidence=confidence,
        probability_rows=probability_rows,
        evidence_rows=evidence_rows,
        explanation=_build_inference_explanation(predicted_label, probabilities[predicted_label], evidence_rows),
        sample_count=model.sample_count,
        vocabulary_size=len(model.vocab),
    )


def run_ml_prototype(sender_email: str, subject: str, body: str) -> MlPrototypeResult:
    content = f"{subject} {body}"
    lowered_content = content.lower()
    sender_domain = sender_email.split("@")[-1].lower()
    keyword_hits = sum(1 for keyword in SUSPICIOUS_KEYWORDS if keyword in lowered_content)
    link_count = len(re.findall(r"https?://", body.lower()))
    short_link_count = sum(body.lower().count(domain) for domain in SHORTENER_DOMAINS)
    exclamation_count = subject.count("!") + body.count("!")
    uppercase_ratio = _uppercase_ratio(content)
    sensitive_request_flag = int(any(token in lowered_content for token in ("password", "otp", "pin", "ssn", "credential")))
    brand_mismatch_flag = int(sender_domain in FREE_MAIL_DOMAINS and any(brand in lowered_content for brand in TRUST_BRANDS))
    urgent_subject_flag = int(subject.isupper() and bool(subject))

    weighted_sum = (
        keyword_hits * 0.55
        + link_count * 0.7
        + short_link_count * 0.9
        + exclamation_count * 0.08
        + uppercase_ratio * 2.2
        + sensitive_request_flag * 1.05
        + brand_mismatch_flag * 1.15
        + urgent_subject_flag * 0.6
        - 1.15
    )
    probability_float = 1 / (1 + math.exp(-weighted_sum))
    probability = Decimal(f"{probability_float:.2f}")
    if probability >= Decimal("0.75"):
        prediction = "phishing"
    elif probability >= Decimal("0.45"):
        prediction = "suspicious"
    else:
        prediction = "legitimate"

    confidence = Decimal(f"{min(max(abs(probability_float - 0.5) * 2, 0.55), 0.98):.2f}")
    model_score = Decimal(f"{weighted_sum:.2f}")
    feature_rows = [
        {"name": "Keyword Hits", "value": str(keyword_hits), "note": "Number of risky phrases found in subject/body."},
        {"name": "Link Count", "value": str(link_count), "note": "URLs inside the email body."},
        {"name": "Short Links", "value": str(short_link_count), "note": "Shortened URLs often hide their destination."},
        {"name": "Uppercase Ratio", "value": f"{uppercase_ratio:.2f}", "note": "Measures urgency-style capitalization."},
        {"name": "Sensitive Request", "value": "Yes" if sensitive_request_flag else "No", "note": "Checks whether credentials or identity data are requested."},
        {"name": "Brand Mismatch", "value": "Yes" if brand_mismatch_flag else "No", "note": "Flags free email domains pretending to be trusted brands."},
    ]
    return MlPrototypeResult(
        prediction=prediction,
        probability=probability,
        confidence=confidence,
        model_score=model_score,
        feature_rows=feature_rows,
        probability_rows=_build_ml_probability_rows(probability_float),
        explanation=_build_ml_explanation(prediction, probability, keyword_hits, link_count, sensitive_request_flag, brand_mismatch_flag),
    )


def _uppercase_ratio(content: str) -> float:
    letters = [char for char in content if char.isalpha()]
    if not letters:
        return 0.0
    uppercase_letters = [char for char in letters if char.isupper()]
    return len(uppercase_letters) / len(letters)


def _build_ml_explanation(prediction: str, probability: Decimal, keyword_hits: int, link_count: int, sensitive_request_flag: int, brand_mismatch_flag: int) -> str:
    if prediction == "phishing":
        return (
            f"The prototype model produced a phishing probability of {probability}. "
            f"This score was driven by {keyword_hits} risky keyword hits, {link_count} links, and strong high-risk behavioral features in the message."
        )
    if prediction == "suspicious":
        return (
            f"The prototype model produced a suspicious probability of {probability}. "
            "The email contains enough warning patterns to justify manual review before any action."
        )
    if sensitive_request_flag or brand_mismatch_flag:
        return (
            f"The prototype model stayed below the phishing threshold at {probability}, "
            "but some isolated warning features still appeared and should be reviewed."
        )
    return (
        f"The prototype model produced a lower risk probability of {probability}. "
        "Only a small number of phishing-style features were detected."
    )


def _parse_training_examples(dataset_text: str) -> list[dict[str, str]]:
    cleaned_text = dataset_text.strip()
    if not cleaned_text:
        raise ValueError("Paste a CSV dataset before running training.")

    reader = csv.DictReader(StringIO(cleaned_text))
    required_columns = {"label", "sender_email", "subject", "body"}
    if reader.fieldnames is None:
        raise ValueError("The dataset must include a CSV header row.")
    missing_columns = required_columns - {name.strip() for name in reader.fieldnames}
    if missing_columns:
        raise ValueError(f"Missing required CSV columns: {', '.join(sorted(missing_columns))}.")

    examples: list[dict[str, str]] = []
    for row in reader:
        label = (row.get("label") or "").strip().lower()
        sender_email = (row.get("sender_email") or "").strip()
        subject = (row.get("subject") or "").strip()
        body = (row.get("body") or "").strip()
        if label not in MODEL_LABELS:
            raise ValueError("Each label must be legitimate, suspicious, or phishing.")
        if not sender_email or not subject or not body:
            raise ValueError("Every CSV row must include sender_email, subject, and body values.")
        examples.append({"label": label, "sender_email": sender_email, "subject": subject, "body": body})

    if len(examples) < 3:
        raise ValueError("Add at least 3 labeled examples to train the demo model.")
    return examples


def _build_demo_text_model(examples: list[dict[str, str]]) -> DemoTextModel:
    vocab: set[str] = set()
    token_counts: dict[str, Counter[str]] = {label: Counter() for label in MODEL_LABELS}
    doc_counts: Counter[str] = Counter()
    total_tokens: Counter[str] = Counter()
    for example in examples:
        doc_counts[example["label"]] += 1
        tokens = _tokenize_training_text(example["sender_email"], example["subject"], example["body"])
        token_counts[example["label"]].update(tokens)
        total_tokens[example["label"]] += len(tokens)
        vocab.update(tokens)
    if not vocab:
        raise ValueError("The dataset needs text content to train the model.")
    return DemoTextModel(doc_counts=doc_counts, token_counts=token_counts, total_tokens=total_tokens, vocab=vocab, sample_count=len(examples))


def _tokenize_training_text(sender_email: str, subject: str, body: str) -> list[str]:
    sender_text = sender_email.lower().replace("@", " ").replace(".", " ")
    content = f"{sender_text} {subject} {body}".lower()
    return [token for token in re.findall(r"[a-z0-9']+", content) if len(token) > 2 and not token.isdigit()]


def _predict_training_example(sender_email: str, subject: str, body: str, model: DemoTextModel) -> tuple[str, float]:
    scores, _ = _score_example(sender_email=sender_email, subject=subject, body=body, model=model)
    predicted_label = max(scores, key=scores.get)
    return predicted_label, scores[predicted_label]


def _score_example(sender_email: str, subject: str, body: str, model: DemoTextModel) -> tuple[dict[str, float], list[str]]:
    tokens = _tokenize_training_text(sender_email, subject, body)
    total_docs = sum(model.doc_counts.values())
    scores: dict[str, float] = {}
    for label in MODEL_LABELS:
        prior = math.log((model.doc_counts[label] + 1) / (total_docs + len(MODEL_LABELS)))
        score = prior
        denominator = model.total_tokens[label] + len(model.vocab)
        for token in tokens:
            score += math.log((model.token_counts[label][token] + 1) / denominator)
        scores[label] = score
    return scores, tokens


def _softmax_scores(scores: dict[str, float]) -> dict[str, float]:
    max_score = max(scores.values())
    exponentials = {label: math.exp(score - max_score) for label, score in scores.items()}
    total = sum(exponentials.values())
    return {label: value / total for label, value in exponentials.items()}


def _compute_top_indicators(model: DemoTextModel) -> list[dict[str, str]]:
    non_phishing_counter = model.token_counts["legitimate"] + model.token_counts["suspicious"]
    non_phishing_total = model.total_tokens["legitimate"] + model.total_tokens["suspicious"]
    vocab_size = len(model.vocab)
    ranked_rows: list[tuple[float, str, int]] = []

    for token in model.vocab:
        phishing_probability = (model.token_counts["phishing"][token] + 1) / (model.total_tokens["phishing"] + vocab_size)
        safe_probability = (non_phishing_counter[token] + 1) / (non_phishing_total + vocab_size)
        score = math.log(phishing_probability / safe_probability)
        ranked_rows.append((score, token, model.token_counts["phishing"][token]))

    ranked_rows.sort(reverse=True)
    return [{"token": token, "score": f"{score:.2f}", "hits": str(hits)} for score, token, hits in ranked_rows[:8]]


def _compute_inference_evidence(tokens: list[str], predicted_label: str, model: DemoTextModel) -> list[dict[str, str]]:
    unique_tokens = sorted(set(tokens))
    other_labels = [label for label in MODEL_LABELS if label != predicted_label]
    evidence_rows: list[tuple[float, str, int]] = []
    vocab_size = len(model.vocab)
    for token in unique_tokens:
        predicted_probability = (model.token_counts[predicted_label][token] + 1) / (model.total_tokens[predicted_label] + vocab_size)
        other_probability = sum(
            (model.token_counts[label][token] + 1) / (model.total_tokens[label] + vocab_size)
            for label in other_labels
        ) / len(other_labels)
        lift = math.log(predicted_probability / other_probability)
        evidence_rows.append((lift, token, model.token_counts[predicted_label][token]))

    evidence_rows.sort(reverse=True)
    formatted_rows = [{"token": token, "lift": f"{lift:.2f}", "support": str(support)} for lift, token, support in evidence_rows if lift > 0][:8]
    return formatted_rows or [{"token": "general-pattern", "lift": "0.00", "support": "0"}]


def _build_inference_explanation(prediction: str, top_probability: float, evidence_rows: list[dict[str, str]]) -> str:
    evidence_tokens = ", ".join(row["token"] for row in evidence_rows[:3])
    return f"The inference model predicts {prediction} with probability {top_probability:.2f}. The strongest evidence tokens were: {evidence_tokens}."


def _build_ml_probability_rows(phishing_probability: float) -> list[dict[str, str]]:
    label_centers = {"legitimate": 0.12, "suspicious": 0.52, "phishing": 0.88}
    distance_weights = {label: math.exp(-7 * abs(phishing_probability - center)) for label, center in label_centers.items()}
    total_weight = sum(distance_weights.values())
    normalized = {label: weight / total_weight for label, weight in distance_weights.items()}
    ordered_labels = sorted(normalized, key=normalized.get, reverse=True)
    return [
        {
            "label": label.title(),
            "percent": f"{normalized[label] * 100:.1f}%",
            "width": f"{normalized[label] * 100:.1f}%",
            "class_name": label,
        }
        for label in ordered_labels
    ]


def _add_label_distribution_percentages(label_rows: list[dict[str, str]], total_examples: int) -> list[dict[str, str]]:
    enriched_rows: list[dict[str, str]] = []
    for row in label_rows:
        count = int(row["count"])
        percentage = (count / total_examples) * 100 if total_examples else 0
        enriched_rows.append({**row, "percent": f"{percentage:.1f}%", "width": f"{percentage:.1f}%", "class_name": row["label"].lower()})
    return enriched_rows


def _add_indicator_bar_widths(top_indicators: list[dict[str, str]]) -> list[dict[str, str]]:
    if not top_indicators:
        return top_indicators
    max_score = max(float(item["score"]) for item in top_indicators) or 1.0
    return [{**item, "width": f"{max(float(item['score']) / max_score, 0) * 100:.1f}%"} for item in top_indicators]
