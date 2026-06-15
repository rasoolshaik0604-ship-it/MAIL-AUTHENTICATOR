import json

from django.contrib.auth.models import User
from django.test import Client, TestCase
from django.urls import reverse

from .models import ApiSession, EmailAnalysis, InferenceRun, LoginEvent, MlLabRun, ModelTrainingRun, SuspiciousActivityFlag
from .services import analyze_email


class PageTests(TestCase):
    def setUp(self) -> None:
        self.user = User.objects.create_user(
            username="nayab",
            email="nayab@example.com",
            password="SafePass123!",
        )

    def test_index_page_loads(self) -> None:
        response = self.client.get(reverse("accounts:index"))
        self.assertEqual(response.status_code, 200)

    def test_login_page_loads(self) -> None:
        response = self.client.get(reverse("accounts:login"))
        self.assertEqual(response.status_code, 200)

    def test_login_success_creates_login_event(self) -> None:
        response = self.client.post(
            reverse("accounts:login"),
            {
                "email": "nayab@example.com",
                "password": "SafePass123!",
            },
            follow=True,
        )
        self.assertEqual(response.status_code, 200)
        self.assertEqual(LoginEvent.objects.count(), 1)
        login_event = LoginEvent.objects.get()
        self.assertTrue(login_event.was_successful)
        self.assertEqual(login_event.user, self.user)

    def test_login_failure_creates_failed_login_event(self) -> None:
        response = self.client.post(
            reverse("accounts:login"),
            {
                "email": "nayab@example.com",
                "password": "WrongPass123!",
            },
        )
        self.assertEqual(response.status_code, 200)
        self.assertEqual(LoginEvent.objects.count(), 1)
        login_event = LoginEvent.objects.get()
        self.assertFalse(login_event.was_successful)
        self.assertIsNone(login_event.user)

    def test_signup_page_loads(self) -> None:
        response = self.client.get(reverse("accounts:signup"))
        self.assertEqual(response.status_code, 200)

    def test_signup_creates_regular_user_and_logs_in(self) -> None:
        response = self.client.post(
            reverse("accounts:signup"),
            {
                "username": "newmember",
                "email": "newmember@mailauth.com",
                "password1": "NewPass123!",
                "password2": "NewPass123!",
            },
            follow=True,
        )

        self.assertEqual(response.status_code, 200)
        created_user = User.objects.get(username="newmember")
        self.assertEqual(created_user.email, "newmember@mailauth.com")
        self.assertFalse(created_user.is_staff)
        self.assertFalse(created_user.is_superuser)
        self.assertContains(response, "Account created successfully.")
        self.assertContains(response, "Welcome, newmember")

    def test_signup_rejects_duplicate_email(self) -> None:
        response = self.client.post(
            reverse("accounts:signup"),
            {
                "username": "anotheruser",
                "email": "nayab@example.com",
                "password1": "NewPass123!",
                "password2": "NewPass123!",
            },
        )

        self.assertEqual(response.status_code, 200)
        self.assertContains(response, "An account with this email already exists.")

    def test_signup_rejects_numeric_username(self) -> None:
        response = self.client.post(
            reverse("accounts:signup"),
            {
                "username": "12345",
                "email": "lettersonly@example.com",
                "password1": "NewPass123!",
                "password2": "NewPass123!",
            },
        )

        self.assertEqual(response.status_code, 200)
        self.assertContains(response, "Username must contain letters only.")

    def test_signup_rejects_email_domain_with_numbers(self) -> None:
        response = self.client.post(
            reverse("accounts:signup"),
            {
                "username": "domaincheck",
                "email": "domaincheck@example1.com",
                "password1": "NewPass123!",
                "password2": "NewPass123!",
            },
        )

        self.assertEqual(response.status_code, 200)
        self.assertContains(response, "Email domain must not contain numbers.")

    def test_dashboard_requires_login(self) -> None:
        response = self.client.get(reverse("accounts:dashboard"))
        self.assertEqual(response.status_code, 302)

    def test_dashboard_analysis_submission_is_saved(self) -> None:
        self.client.login(username="nayab", password="SafePass123!")
        response = self.client.post(
            reverse("accounts:dashboard"),
            {
                "sender_email": "security-alert@gmail.com",
                "subject": "URGENT!! VERIFY YOUR PASSWORD",
                "body": "Click here http://bit.ly/reset and confirm your password immediately!",
            },
            follow=True,
        )

        self.assertEqual(response.status_code, 200)
        self.assertEqual(EmailAnalysis.objects.count(), 1)
        saved_result = EmailAnalysis.objects.get()
        self.assertEqual(saved_result.prediction, EmailAnalysis.Prediction.PHISHING)
        self.assertContains(response, "Email analyzed successfully.")
        self.assertContains(response, "Latest Result")
        self.assertContains(response, "URL Analysis")
        self.assertContains(response, "Sender Domain Validation")
        self.assertContains(response, "Open Detailed Report")

    def test_analysis_service_extracts_urls_and_domain_validation_signals(self) -> None:
        result = analyze_email(
            sender_email="alerts@paypa1-support.xyz",
            subject="URGENT VERIFY YOUR PASSWORD",
            body=(
                "Click http://bit.ly/paypa1-reset and also review "
                "https://paypa1-secure-login.xyz/verify immediately."
            ),
        )

        self.assertEqual(result.prediction, EmailAnalysis.Prediction.PHISHING)
        self.assertTrue(result.url_findings)
        self.assertEqual(result.sender_domain_status, "Spoof Risk")
        self.assertTrue(any(finding["verdict"] in {"Unsafe", "Review"} for finding in result.url_findings))
        self.assertIn("warning patterns", result.explanation.lower())

    def test_analysis_detail_requires_login(self) -> None:
        analysis = EmailAnalysis.objects.create(
            user=self.user,
            sender_email="alerts@example.com",
            subject="Please verify",
            body="Click here to verify",
            prediction=EmailAnalysis.Prediction.SUSPICIOUS,
            confidence="0.63",
            risk_score=44,
            explanation="Contains risky wording.",
        )
        response = self.client.get(reverse("accounts:analysis-detail", args=[analysis.id]))
        self.assertEqual(response.status_code, 302)

    def test_analysis_detail_is_visible_only_to_owner(self) -> None:
        other_user = User.objects.create_user(
            username="other",
            email="other@example.com",
            password="SafePass123!",
        )
        analysis = EmailAnalysis.objects.create(
            user=other_user,
            sender_email="alerts@example.com",
            subject="Please verify",
            body="Click here to verify",
            prediction=EmailAnalysis.Prediction.SUSPICIOUS,
            confidence="0.63",
            risk_score=44,
            explanation="Contains risky wording.",
        )
        self.client.login(username="nayab", password="SafePass123!")
        response = self.client.get(reverse("accounts:analysis-detail", args=[analysis.id]))
        self.assertEqual(response.status_code, 404)

    def test_dashboard_saves_explainable_analysis_fields(self) -> None:
        self.client.login(username="nayab", password="SafePass123!")
        response = self.client.post(
            reverse("accounts:dashboard"),
            {
                "sender_email": "alerts@paypa1-support.xyz",
                "subject": "URGENT VERIFY YOUR PASSWORD",
                "body": "Click here http://bit.ly/paypa1-reset and verify your password.",
                "raw_headers": (
                    "From: PayPal <security@paypal-alerts.xyz>\n"
                    "Reply-To: support@paypal-alerts.xyz\n"
                    "Authentication-Results: mx.example; spf=fail smtp.mailfrom=paypal-alerts.xyz; "
                    "dkim=fail; dmarc=fail"
                ),
            },
            follow=True,
        )

        self.assertEqual(response.status_code, 200)
        analysis = EmailAnalysis.objects.get()
        self.assertTrue(analysis.keyword_hits)
        self.assertTrue(analysis.url_findings)
        self.assertTrue(analysis.header_findings)
        self.assertTrue(analysis.signal_rows)
        self.assertTrue(analysis.score_breakdown)
        self.assertContains(response, "Why It Was Classified This Way")
        self.assertContains(response, "Risk Score Breakdown")
        self.assertContains(response, "Header Analysis")

    def test_ml_lab_requires_login(self) -> None:
        response = self.client.get(reverse("accounts:ml-lab"))
        self.assertEqual(response.status_code, 302)

    def test_ml_lab_prefills_from_owned_analysis(self) -> None:
        analysis = EmailAnalysis.objects.create(
            user=self.user,
            sender_email="alerts@example.com",
            subject="Please verify your login",
            body="Click here to keep your mailbox active.",
            prediction=EmailAnalysis.Prediction.SUSPICIOUS,
            confidence="0.61",
            risk_score=48,
            explanation="Contains risky wording.",
        )
        self.client.login(username="nayab", password="SafePass123!")
        response = self.client.get(reverse("accounts:ml-lab"), {"analysis": analysis.id})
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, "Loaded saved analysis")
        self.assertContains(response, "alerts@example.com")

    def test_ml_lab_runs_model_and_comparison(self) -> None:
        self.client.login(username="nayab", password="SafePass123!")
        response = self.client.post(
            reverse("accounts:ml-lab"),
            {
                "sender_email": "security-alert@gmail.com",
                "subject": "URGENT!! VERIFY YOUR PASSWORD",
                "body": "Click here http://bit.ly/reset and confirm your password immediately!",
            },
            follow=True,
        )
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, "Prototype ML Result")
        self.assertContains(response, "Rule Engine Comparison")
        self.assertContains(response, "Extracted Feature Table")
        self.assertEqual(MlLabRun.objects.count(), 1)

    def test_ml_lab_history_shows_saved_runs(self) -> None:
        MlLabRun.objects.create(
            user=self.user,
            source_analysis=None,
            sender_email="alerts@example.com",
            subject="Verify your login",
            body="Click here to verify login activity.",
            prediction=EmailAnalysis.Prediction.SUSPICIOUS,
            probability="0.62",
            confidence="0.70",
            model_score="1.24",
            explanation="Prototype run saved.",
            feature_rows=[{"name": "Keyword Hits", "value": "2"}],
            probability_rows=[{"label": "Suspicious", "percent": "62.0%", "width": "62.0%"}],
            rule_prediction=EmailAnalysis.Prediction.SUSPICIOUS,
            rule_confidence="0.64",
            rule_risk_score=44,
        )
        self.client.login(username="nayab", password="SafePass123!")
        response = self.client.get(reverse("accounts:ml-lab-history"))
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, "ML Lab History")
        self.assertContains(response, "alerts@example.com")

    def test_model_studio_trains_and_shows_metrics(self) -> None:
        self.client.login(username="nayab", password="SafePass123!")
        dataset_text = (
            "label,sender_email,subject,body\n"
            "legitimate,hr@company.com,Interview confirmed,Please join the office at 10 AM tomorrow.\n"
            "suspicious,alerts@notice.net,Review your account,Please review the recent account activity.\n"
            "phishing,security-alert@gmail.com,URGENT VERIFY PASSWORD,Click here to verify your password immediately.\n"
        )
        response = self.client.post(reverse("accounts:model-studio"), {"dataset_text": dataset_text}, follow=True)
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, "Training run completed successfully.")
        self.assertContains(response, "Training Metrics")
        self.assertContains(response, "Top Learned Indicators")
        self.assertContains(response, "Prediction Preview")
        self.assertEqual(ModelTrainingRun.objects.count(), 1)

    def test_model_training_history_shows_saved_runs(self) -> None:
        ModelTrainingRun.objects.create(
            user=self.user,
            dataset_text="label,sender_email,subject,body",
            sample_count=9,
            vocabulary_size=74,
            training_accuracy="0.89",
            label_rows=[{"label": "Phishing", "count": "3", "percent": "33.3%", "width": "33.3%"}],
            top_indicators=[{"token": "verify", "score": "1.45", "hits": "2", "width": "100.0%"}],
            preview_rows=[{"subject": "Verify password", "label": "Phishing", "predicted": "Phishing", "score": "-3.21"}],
        )
        self.client.login(username="nayab", password="SafePass123!")
        response = self.client.get(reverse("accounts:model-training-history"))
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, "Model Studio History")
        self.assertContains(response, "Training Run")

    def test_inference_console_predicts_new_email(self) -> None:
        self.client.login(username="nayab", password="SafePass123!")
        dataset_text = (
            "label,sender_email,subject,body\n"
            "legitimate,hr@company.com,Interview confirmed,Please join the office at 10 AM tomorrow.\n"
            "suspicious,alerts@notice.net,Review your account,Please review the recent account activity.\n"
            "phishing,security-alert@gmail.com,URGENT VERIFY PASSWORD,Click here to verify your password immediately.\n"
        )
        response = self.client.post(
            reverse("accounts:inference-console"),
            {
                "dataset_text": dataset_text,
                "sender_email": "security-alert@gmail.com",
                "subject": "URGENT VERIFY PASSWORD",
                "body": "Click here to verify your password immediately.",
            },
            follow=True,
        )
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, "Inference completed successfully.")
        self.assertContains(response, "Predicted Label")
        self.assertContains(response, "Class Probabilities")
        self.assertContains(response, "Evidence Tokens")
        self.assertEqual(InferenceRun.objects.count(), 1)

    def test_inference_history_shows_saved_runs(self) -> None:
        InferenceRun.objects.create(
            user=self.user,
            source_analysis=None,
            dataset_text="label,sender_email,subject,body",
            sender_email="alerts@example.com",
            subject="Verify your login",
            body="Click here to verify login activity.",
            prediction=EmailAnalysis.Prediction.SUSPICIOUS,
            confidence="0.76",
            explanation="Inference run saved.",
            probability_rows=[{"label": "Suspicious", "probability": "62.0%", "raw_probability": "0.62"}],
            evidence_rows=[{"token": "verify", "lift": "1.12", "support": "2"}],
            sample_count=9,
            vocabulary_size=74,
            rule_prediction=EmailAnalysis.Prediction.SUSPICIOUS,
            rule_confidence="0.64",
            rule_risk_score=44,
        )
        self.client.login(username="nayab", password="SafePass123!")
        response = self.client.get(reverse("accounts:inference-history"))
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, "Inference History")
        self.assertContains(response, "alerts@example.com")

    def test_my_activity_shows_saved_backend_records(self) -> None:
        LoginEvent.objects.create(user=self.user, email_entered="nayab@example.com", was_successful=True, ip_address="127.0.0.1")
        LoginEvent.objects.create(user=None, email_entered="nayab@example.com", was_successful=False, ip_address="127.0.0.2")
        analysis = EmailAnalysis.objects.create(
            user=self.user,
            sender_email="reports-analysis@example.com",
            subject="Payroll verification",
            body="Please verify your payroll account.",
            prediction=EmailAnalysis.Prediction.PHISHING,
            confidence="0.82",
            risk_score=78,
            explanation="Stored dashboard report.",
        )
        MlLabRun.objects.create(
            user=self.user,
            source_analysis=analysis,
            sender_email="reports-ml@example.com",
            subject="ML lab example",
            body="Prototype ML body",
            prediction=EmailAnalysis.Prediction.SUSPICIOUS,
            probability="0.67",
            confidence="0.71",
            model_score="1.40",
            explanation="Stored ML report.",
            feature_rows=[{"name": "Keyword Hits", "value": "2", "note": "risk"}],
            probability_rows=[{"label": "Suspicious", "percent": "67.0%", "width": "67.0%"}],
            rule_prediction=EmailAnalysis.Prediction.SUSPICIOUS,
            rule_confidence="0.64",
            rule_risk_score=44,
        )
        ModelTrainingRun.objects.create(
            user=self.user,
            dataset_text="label,sender_email,subject,body",
            sample_count=12,
            vocabulary_size=90,
            training_accuracy="0.88",
            label_rows=[{"label": "Phishing", "count": "4", "percent": "33.3%", "width": "33.3%"}],
            top_indicators=[{"token": "verify", "score": "1.45", "hits": "2", "width": "100.0%"}],
            preview_rows=[{"subject": "Verify", "label": "Phishing", "predicted": "Phishing", "score": "-3.21"}],
        )
        InferenceRun.objects.create(
            user=self.user,
            source_analysis=analysis,
            dataset_text="label,sender_email,subject,body",
            sender_email="reports-inference@example.com",
            subject="Inference subject",
            body="Inference body",
            prediction=EmailAnalysis.Prediction.LEGITIMATE,
            confidence="0.86",
            explanation="Stored inference report.",
            probability_rows=[{"label": "Legitimate", "probability": "86.0%", "raw_probability": "0.86"}],
            evidence_rows=[{"token": "meeting", "lift": "1.12", "support": "2"}],
            sample_count=12,
            vocabulary_size=90,
            rule_prediction=EmailAnalysis.Prediction.SUSPICIOUS,
            rule_confidence="0.64",
            rule_risk_score=44,
        )
        self.client.login(username="nayab", password="SafePass123!")
        response = self.client.get(reverse("accounts:my-activity"))
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, "My Activity / Reports")
        self.assertContains(response, "Total Backend Events")
        self.assertContains(response, "reports-analysis@example.com")
        self.assertContains(response, "reports-ml@example.com")
        self.assertContains(response, "reports-inference@example.com")
        self.assertContains(response, "Training run on 12 samples")
        self.assertContains(response, "Failed login attempt")

    def test_api_token_issue_refresh_profile_and_logout(self) -> None:
        token_response = self.client.post(
            reverse("accounts:api-token"),
            data=json.dumps({"email": "nayab@example.com", "password": "SafePass123!"}),
            content_type="application/json",
        )
        self.assertEqual(token_response.status_code, 200)
        token_payload = token_response.json()
        self.assertIn("access", token_payload)
        self.assertIn("refresh", token_payload)
        self.assertEqual(ApiSession.objects.count(), 1)

        profile_response = self.client.get(
            reverse("accounts:api-profile"),
            HTTP_AUTHORIZATION=f"Bearer {token_payload['access']}",
        )
        self.assertEqual(profile_response.status_code, 200)
        self.assertEqual(profile_response.json()["email"], "nayab@example.com")

        refresh_response = self.client.post(
            reverse("accounts:api-refresh"),
            data=json.dumps({"refresh": token_payload["refresh"]}),
            content_type="application/json",
        )
        self.assertEqual(refresh_response.status_code, 200)
        self.assertIn("access", refresh_response.json())

        logout_response = self.client.post(
            reverse("accounts:api-logout"),
            data=json.dumps({"refresh": token_payload["refresh"]}),
            content_type="application/json",
        )
        self.assertEqual(logout_response.status_code, 200)
        self.assertTrue(ApiSession.objects.filter(revoked_at__isnull=False).exists())

    def test_api_token_endpoint_is_csrf_exempt_for_json_clients(self) -> None:
        csrf_client = Client(enforce_csrf_checks=True)
        response = csrf_client.post(
            reverse("accounts:api-token"),
            data=json.dumps({"email": "nayab@example.com", "password": "SafePass123!"}),
            content_type="application/json",
        )
        self.assertEqual(response.status_code, 200)

    def test_repeated_failed_logins_create_suspicious_activity_flag(self) -> None:
        for _ in range(3):
            self.client.post(
                reverse("accounts:login"),
                {
                    "email": "nayab@example.com",
                    "password": "WrongPass123!",
                },
            )

        self.assertGreaterEqual(SuspiciousActivityFlag.objects.count(), 1)
        flag = SuspiciousActivityFlag.objects.first()
        self.assertEqual(flag.title, "Repeated failed login attempts")
