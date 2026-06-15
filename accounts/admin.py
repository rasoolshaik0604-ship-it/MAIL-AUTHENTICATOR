from django.contrib import admin

from .models import (
    ApiSession,
    EmailAnalysis,
    InferenceRun,
    KeywordRule,
    LoginEvent,
    MlLabRun,
    ModelTrainingRun,
    SuspiciousActivityFlag,
)


@admin.register(EmailAnalysis)
class EmailAnalysisAdmin(admin.ModelAdmin):
    list_display = ("sender_email", "prediction", "risk_score", "risk_band", "user", "created_at")
    list_filter = ("prediction", "risk_band", "created_at")
    search_fields = ("sender_email", "subject", "body", "user__username", "sender_domain")


@admin.register(LoginEvent)
class LoginEventAdmin(admin.ModelAdmin):
    list_display = ("email_entered", "was_successful", "user", "ip_address", "created_at")
    list_filter = ("was_successful", "created_at")
    search_fields = ("email_entered", "user__username", "user__email")


@admin.register(MlLabRun)
class MlLabRunAdmin(admin.ModelAdmin):
    list_display = ("sender_email", "prediction", "probability", "user", "created_at")
    list_filter = ("prediction", "created_at")
    search_fields = ("sender_email", "subject", "body", "user__username")


@admin.register(ModelTrainingRun)
class ModelTrainingRunAdmin(admin.ModelAdmin):
    list_display = ("id", "user", "sample_count", "vocabulary_size", "training_accuracy", "created_at")
    list_filter = ("created_at",)
    search_fields = ("user__username", "user__email", "dataset_text")


@admin.register(InferenceRun)
class InferenceRunAdmin(admin.ModelAdmin):
    list_display = ("sender_email", "prediction", "confidence", "user", "created_at")
    list_filter = ("prediction", "created_at")
    search_fields = ("sender_email", "subject", "body", "user__username")


@admin.register(KeywordRule)
class KeywordRuleAdmin(admin.ModelAdmin):
    list_display = ("phrase", "weight", "category", "is_active", "created_by", "updated_at")
    list_filter = ("is_active", "category", "updated_at")
    search_fields = ("phrase", "description", "created_by__username", "created_by__email")


@admin.register(SuspiciousActivityFlag)
class SuspiciousActivityFlagAdmin(admin.ModelAdmin):
    list_display = ("title", "severity", "status", "auto_created", "user", "created_at")
    list_filter = ("severity", "status", "auto_created", "created_at")
    search_fields = ("title", "reason", "user__username", "user__email")


@admin.register(ApiSession)
class ApiSessionAdmin(admin.ModelAdmin):
    list_display = ("user", "ip_address", "expires_at", "revoked_at", "created_at")
    list_filter = ("created_at", "revoked_at", "expires_at")
    search_fields = ("user__username", "user__email", "refresh_jti", "ip_address", "user_agent")
