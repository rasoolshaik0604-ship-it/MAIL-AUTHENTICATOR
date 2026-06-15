from django.db import models
from django.utils import timezone


class EmailAnalysis(models.Model):
    class Prediction(models.TextChoices):
        LEGITIMATE = "legitimate", "Legitimate"
        SUSPICIOUS = "suspicious", "Suspicious"
        PHISHING = "phishing", "Phishing"

    user = models.ForeignKey(
        "auth.User",
        on_delete=models.CASCADE,
        related_name="email_analyses",
    )
    sender_email = models.EmailField()
    subject = models.CharField(max_length=255)
    body = models.TextField()
    raw_headers = models.TextField(blank=True, default="")
    prediction = models.CharField(max_length=20, choices=Prediction.choices)
    confidence = models.DecimalField(max_digits=5, decimal_places=2)
    risk_score = models.PositiveSmallIntegerField()
    risk_band = models.CharField(max_length=30, blank=True, default="")
    explanation = models.TextField()
    signal_rows = models.JSONField(default=list)
    keyword_hits = models.JSONField(default=list)
    url_findings = models.JSONField(default=list)
    header_findings = models.JSONField(default=list)
    score_breakdown = models.JSONField(default=list)
    sender_domain = models.CharField(max_length=255, blank=True, default="")
    sender_domain_status = models.CharField(max_length=50, blank=True, default="")
    sender_domain_summary = models.TextField(blank=True, default="")
    highlighted_subject_html = models.TextField(blank=True, default="")
    highlighted_body_html = models.TextField(blank=True, default="")
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-created_at"]

    def __str__(self) -> str:
        return f"{self.sender_email} - {self.prediction}"


class LoginEvent(models.Model):
    user = models.ForeignKey(
        "auth.User",
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="login_events",
    )
    email_entered = models.EmailField()
    was_successful = models.BooleanField()
    ip_address = models.GenericIPAddressField(null=True, blank=True)
    user_agent = models.CharField(max_length=255, blank=True, default="")
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-created_at"]

    def __str__(self) -> str:
        return f"{self.email_entered} - {'success' if self.was_successful else 'failed'}"


class MlLabRun(models.Model):
    user = models.ForeignKey(
        "auth.User",
        on_delete=models.CASCADE,
        related_name="ml_lab_runs",
    )
    source_analysis = models.ForeignKey(
        EmailAnalysis,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="ml_lab_runs",
    )
    sender_email = models.EmailField()
    subject = models.CharField(max_length=255)
    body = models.TextField()
    prediction = models.CharField(max_length=20, choices=EmailAnalysis.Prediction.choices)
    probability = models.DecimalField(max_digits=5, decimal_places=2)
    confidence = models.DecimalField(max_digits=5, decimal_places=2)
    model_score = models.DecimalField(max_digits=6, decimal_places=2)
    explanation = models.TextField()
    feature_rows = models.JSONField(default=list)
    probability_rows = models.JSONField(default=list)
    rule_prediction = models.CharField(max_length=20, choices=EmailAnalysis.Prediction.choices)
    rule_confidence = models.DecimalField(max_digits=5, decimal_places=2)
    rule_risk_score = models.PositiveSmallIntegerField()
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-created_at"]

    def __str__(self) -> str:
        return f"{self.sender_email} - {self.prediction}"


class ModelTrainingRun(models.Model):
    user = models.ForeignKey(
        "auth.User",
        on_delete=models.CASCADE,
        related_name="model_training_runs",
    )
    dataset_text = models.TextField()
    sample_count = models.PositiveIntegerField()
    vocabulary_size = models.PositiveIntegerField()
    training_accuracy = models.DecimalField(max_digits=5, decimal_places=2)
    label_rows = models.JSONField(default=list)
    top_indicators = models.JSONField(default=list)
    preview_rows = models.JSONField(default=list)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-created_at"]

    def __str__(self) -> str:
        return f"Training run {self.id} - {self.user.username}"


class InferenceRun(models.Model):
    user = models.ForeignKey(
        "auth.User",
        on_delete=models.CASCADE,
        related_name="inference_runs",
    )
    source_analysis = models.ForeignKey(
        EmailAnalysis,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="inference_runs",
    )
    dataset_text = models.TextField()
    sender_email = models.EmailField()
    subject = models.CharField(max_length=255)
    body = models.TextField()
    prediction = models.CharField(max_length=20, choices=EmailAnalysis.Prediction.choices)
    confidence = models.DecimalField(max_digits=5, decimal_places=2)
    explanation = models.TextField()
    probability_rows = models.JSONField(default=list)
    evidence_rows = models.JSONField(default=list)
    sample_count = models.PositiveIntegerField()
    vocabulary_size = models.PositiveIntegerField()
    rule_prediction = models.CharField(max_length=20, choices=EmailAnalysis.Prediction.choices)
    rule_confidence = models.DecimalField(max_digits=5, decimal_places=2)
    rule_risk_score = models.PositiveSmallIntegerField()
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-created_at"]

    def __str__(self) -> str:
        return f"{self.sender_email} - {self.prediction}"


class KeywordRule(models.Model):
    phrase = models.CharField(max_length=100, unique=True)
    weight = models.PositiveSmallIntegerField(default=10)
    category = models.CharField(max_length=40, default="custom")
    description = models.CharField(max_length=255, blank=True, default="")
    is_active = models.BooleanField(default=True)
    created_by = models.ForeignKey(
        "auth.User",
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="created_keyword_rules",
    )
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ["phrase"]

    def __str__(self) -> str:
        return self.phrase

    def as_engine_rule(self) -> dict[str, object]:
        return {
            "phrase": self.phrase.lower(),
            "weight": self.weight,
            "category": self.category.lower(),
            "description": self.description or "Custom keyword rule",
            "source": "custom",
        }


class SuspiciousActivityFlag(models.Model):
    class Severity(models.TextChoices):
        LOW = "low", "Low"
        MEDIUM = "medium", "Medium"
        HIGH = "high", "High"

    class Status(models.TextChoices):
        OPEN = "open", "Open"
        REVIEWED = "reviewed", "Reviewed"
        RESOLVED = "resolved", "Resolved"

    user = models.ForeignKey(
        "auth.User",
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="suspicious_activity_flags",
    )
    analysis = models.ForeignKey(
        EmailAnalysis,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="suspicious_activity_flags",
    )
    login_event = models.ForeignKey(
        LoginEvent,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="suspicious_activity_flags",
    )
    title = models.CharField(max_length=160)
    reason = models.TextField()
    severity = models.CharField(max_length=10, choices=Severity.choices, default=Severity.MEDIUM)
    status = models.CharField(max_length=10, choices=Status.choices, default=Status.OPEN)
    auto_created = models.BooleanField(default=True)
    metadata = models.JSONField(default=dict)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ["-created_at"]

    def __str__(self) -> str:
        return f"{self.title} ({self.severity})"


class ApiSession(models.Model):
    user = models.ForeignKey(
        "auth.User",
        on_delete=models.CASCADE,
        related_name="api_sessions",
    )
    refresh_jti = models.CharField(max_length=128, unique=True)
    ip_address = models.GenericIPAddressField(null=True, blank=True)
    user_agent = models.CharField(max_length=255, blank=True, default="")
    expires_at = models.DateTimeField()
    last_used_at = models.DateTimeField(null=True, blank=True)
    revoked_at = models.DateTimeField(null=True, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-created_at"]

    def __str__(self) -> str:
        return f"API session for {self.user.username}"

    @property
    def is_active(self) -> bool:
        return self.revoked_at is None and self.expires_at > timezone.now()
