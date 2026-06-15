from collections import Counter
from datetime import timedelta

from django.contrib import messages
from django.contrib.auth import authenticate, login, logout
from django.contrib.auth.decorators import login_required
from django.contrib.auth.models import User
from django.db.models import Q
from django.http import JsonResponse
from django.shortcuts import get_object_or_404, redirect, render
from django.urls import reverse
from django.utils import timezone
from django.views.decorators.csrf import csrf_exempt
from django.views.decorators.http import require_POST

from .forms import EmailLoginForm, InferenceConsoleForm, MailAnalysisForm, MlPrototypeForm, ModelStudioForm, SignUpForm
from .jwt_auth import issue_api_tokens, jwt_required, refresh_access_token, revoke_refresh_token
from .models import EmailAnalysis, InferenceRun, KeywordRule, LoginEvent, MlLabRun, ModelTrainingRun, SuspiciousActivityFlag
from .security import get_client_ip, get_request_user_agent, json_error, parse_json_request, sanitize_search_query
from .services import (
    analyze_email,
    get_backend_pipeline_steps,
    get_default_training_dataset,
    get_inference_steps,
    get_ml_pipeline_steps,
    get_model_studio_steps,
    get_prediction_display_label,
    get_recommended_actions,
    run_demo_inference,
    run_ml_prototype,
    train_demo_model,
)


def index(request):
    return render(request, "index.html")


def login_view(request):
    if request.user.is_authenticated:
        return redirect("accounts:dashboard")

    form = EmailLoginForm(request.POST or None)

    if request.method == "POST" and form.is_valid():
        email = form.cleaned_data["email"]
        password = form.cleaned_data["password"]

        user = None
        account = User.objects.filter(email__iexact=email).first()
        if account is not None:
            user = authenticate(request, username=account.username, password=password)

        login_event = LoginEvent.objects.create(
            user=user if user is not None else None,
            email_entered=email,
            was_successful=user is not None,
            ip_address=get_client_ip(request),
            user_agent=get_request_user_agent(request),
        )
        _flag_login_event_if_needed(login_event)

        if user is None:
            form.add_error(None, "Invalid email or password.")
        else:
            login(request, user)
            messages.success(request, "Login successful. Welcome back.")
            return redirect("accounts:dashboard")

    return render(request, "login.html", {"form": form})


def signup_view(request):
    if request.user.is_authenticated:
        return redirect("accounts:dashboard")

    form = SignUpForm(request.POST or None)

    if request.method == "POST" and form.is_valid():
        user = User.objects.create_user(
            username=form.cleaned_data["username"],
            email=form.cleaned_data["email"],
            password=form.cleaned_data["password1"],
        )
        user.is_staff = False
        user.is_superuser = False
        user.save()
        login(request, user)
        messages.success(request, "Account created successfully. Welcome to Mail Authenticator.")
        return redirect("accounts:dashboard")

    return render(request, "signup.html", {"form": form})


@login_required
def dashboard(request):
    form = MailAnalysisForm(request.POST or None)
    selected_analysis = None
    active_keyword_rules = _get_active_keyword_rules()

    if request.method == "POST" and form.is_valid():
        latest_result = analyze_email(
            sender_email=form.cleaned_data["sender_email"],
            subject=form.cleaned_data["subject"],
            body=form.cleaned_data["body"],
            raw_headers=form.cleaned_data.get("raw_headers", ""),
            custom_keyword_rules=active_keyword_rules,
        )
        analysis = EmailAnalysis.objects.create(
            user=request.user,
            sender_email=form.cleaned_data["sender_email"],
            subject=form.cleaned_data["subject"],
            body=form.cleaned_data["body"],
            raw_headers=form.cleaned_data.get("raw_headers", ""),
            prediction=latest_result.prediction,
            confidence=latest_result.confidence,
            risk_score=latest_result.risk_score,
            risk_band=latest_result.risk_band,
            explanation=latest_result.explanation,
            signal_rows=latest_result.reason_groups,
            keyword_hits=latest_result.keyword_hits,
            url_findings=latest_result.url_findings,
            header_findings=latest_result.header_findings,
            score_breakdown=latest_result.score_breakdown,
            sender_domain=latest_result.sender_domain,
            sender_domain_status=latest_result.sender_domain_status,
            sender_domain_summary=latest_result.sender_domain_summary,
            highlighted_subject_html=latest_result.highlighted_subject_html,
            highlighted_body_html=latest_result.highlighted_body_html,
        )
        _flag_analysis_if_needed(analysis)
        messages.success(request, "Email analyzed successfully.")
        return redirect(f"{reverse('accounts:dashboard')}?analysis={analysis.id}")

    analysis_queryset = EmailAnalysis.objects.filter(user=request.user)
    analysis_id = request.GET.get("analysis")
    if analysis_id:
        selected_analysis = get_object_or_404(analysis_queryset, id=analysis_id)
    else:
        selected_analysis = analysis_queryset.first()

    analysis_history = [
        _build_dashboard_history_entry(item)
        for item in analysis_queryset[:5]
    ]
    if selected_analysis is not None:
        for item in analysis_history:
            item["is_selected"] = item["id"] == selected_analysis.id

    latest_result = _build_dashboard_analysis_result(selected_analysis)
    stats = _build_dashboard_stats(analysis_queryset)
    recent_activity = _build_recent_dashboard_activity(request.user)

    return render(
        request,
        "dashboard.html",
        {
            "form": form,
            "latest_result": latest_result,
            "analysis_history": analysis_history,
            "selected_analysis_id": selected_analysis.id if selected_analysis is not None else None,
            "just_analyzed": bool(analysis_id),
            "dashboard_stats": stats["cards"],
            "prediction_rows": stats["prediction_rows"],
            "pie_style": stats["pie_style"],
            "recent_activity": recent_activity,
        },
    )


@login_required
def analysis_detail(request, analysis_id):
    analysis = get_object_or_404(EmailAnalysis, id=analysis_id, user=request.user)
    rebuilt_result = _get_analysis_result_for_record(analysis)
    return render(
        request,
        "analysis_detail.html",
        {
            "analysis": analysis,
            "signals": rebuilt_result.signals,
            "risk_band": rebuilt_result.risk_band,
            "prediction_label": get_prediction_display_label(analysis.prediction),
            "recommended_actions": get_recommended_actions(analysis.prediction),
            "backend_steps": get_backend_pipeline_steps(),
            "keyword_hits": rebuilt_result.keyword_hits,
            "url_findings": _decorate_url_findings(rebuilt_result.url_findings),
            "header_findings": _decorate_header_findings(rebuilt_result.header_findings),
            "reason_groups": _decorate_reason_groups(rebuilt_result.reason_groups),
            "score_breakdown": rebuilt_result.score_breakdown,
            "highlighted_subject_html": (
                analysis.highlighted_subject_html or rebuilt_result.highlighted_subject_html
            ),
            "highlighted_body_html": (
                analysis.highlighted_body_html or rebuilt_result.highlighted_body_html
            ),
            "sender_domain": rebuilt_result.sender_domain,
            "sender_domain_status": rebuilt_result.sender_domain_status,
            "sender_domain_summary": rebuilt_result.sender_domain_summary,
            "sender_domain_class": _result_badge_class_for_signal(rebuilt_result.sender_domain_status),
        },
    )


@csrf_exempt
@require_POST
def api_token_view(request):
    try:
        payload = parse_json_request(request)
    except ValueError as exc:
        return json_error(str(exc), 400)

    email = sanitize_search_query(str(payload.get("email", "")).lower(), max_length=254)
    password = str(payload.get("password", ""))
    if not email or not password:
        return json_error("Email and password are required.", 400)

    user = None
    account = User.objects.filter(email__iexact=email).first()
    if account is not None:
        user = authenticate(request, username=account.username, password=password)

    login_event = LoginEvent.objects.create(
        user=user if user is not None else None,
        email_entered=email,
        was_successful=user is not None,
        ip_address=get_client_ip(request),
        user_agent=get_request_user_agent(request),
    )
    _flag_login_event_if_needed(login_event)

    if user is None:
        return json_error("Invalid email or password.", 401)

    return JsonResponse(issue_api_tokens(user, request))


@csrf_exempt
@require_POST
def api_refresh_view(request):
    try:
        payload = parse_json_request(request)
    except ValueError as exc:
        return json_error(str(exc), 400)

    refresh_token = str(payload.get("refresh", "")).strip()
    if not refresh_token:
        return json_error("Refresh token is required.", 400)

    try:
        refreshed_payload = refresh_access_token(refresh_token)
    except ValueError as exc:
        return json_error(str(exc), 401)

    return JsonResponse(refreshed_payload)


@csrf_exempt
@require_POST
def api_logout_view(request):
    try:
        payload = parse_json_request(request)
    except ValueError as exc:
        return json_error(str(exc), 400)

    refresh_token = str(payload.get("refresh", "")).strip()
    if not refresh_token:
        return json_error("Refresh token is required.", 400)

    try:
        revoke_refresh_token(refresh_token)
    except ValueError as exc:
        return json_error(str(exc), 400)

    return JsonResponse({"success": True})


@jwt_required()
def api_profile_view(request):
    user = request.jwt_user
    return JsonResponse(
        {
            "id": user.id,
            "username": user.username,
            "email": user.email,
            "role": "admin" if user.is_staff or user.is_superuser else "user",
        }
    )


@login_required
def ml_lab(request):
    selected_analysis = None
    selected_run = None
    initial_data = {}
    analysis_id = request.GET.get("analysis")
    run_id = request.GET.get("run")

    if run_id:
        selected_run = get_object_or_404(MlLabRun, id=run_id, user=request.user)
        initial_data = {
            "sender_email": selected_run.sender_email,
            "subject": selected_run.subject,
            "body": selected_run.body,
        }
        if selected_run.source_analysis_id:
            selected_analysis = selected_run.source_analysis
    elif analysis_id:
        selected_analysis = get_object_or_404(EmailAnalysis, id=analysis_id, user=request.user)
        initial_data = {
            "sender_email": selected_analysis.sender_email,
            "subject": selected_analysis.subject,
            "body": selected_analysis.body,
        }
    else:
        selected_run = MlLabRun.objects.filter(user=request.user).first()
        if selected_run is not None:
            initial_data = {
                "sender_email": selected_run.sender_email,
                "subject": selected_run.subject,
                "body": selected_run.body,
            }
            if selected_run.source_analysis_id:
                selected_analysis = selected_run.source_analysis

    form = MlPrototypeForm(request.POST or None, initial=initial_data)
    ml_result = selected_run
    rule_result = _stored_rule_result(selected_run)

    if request.method == "POST" and form.is_valid():
        sender_email = form.cleaned_data["sender_email"]
        subject = form.cleaned_data["subject"]
        body = form.cleaned_data["body"]
        ml_result = run_ml_prototype(sender_email=sender_email, subject=subject, body=body)
        rule_result = analyze_email(sender_email=sender_email, subject=subject, body=body)
        saved_run = MlLabRun.objects.create(
            user=request.user,
            source_analysis=selected_analysis,
            sender_email=sender_email,
            subject=subject,
            body=body,
            prediction=ml_result.prediction,
            probability=ml_result.probability,
            confidence=ml_result.confidence,
            model_score=ml_result.model_score,
            explanation=ml_result.explanation,
            feature_rows=ml_result.feature_rows,
            probability_rows=ml_result.probability_rows,
            rule_prediction=rule_result.prediction,
            rule_confidence=rule_result.confidence,
            rule_risk_score=rule_result.risk_score,
        )
        messages.success(request, "ML Lab run saved successfully.")
        return redirect(f"{reverse('accounts:ml-lab')}?run={saved_run.id}")

    return render(
        request,
        "ml_lab.html",
        {
            "form": form,
            "selected_analysis": selected_analysis,
            "ml_result": ml_result,
            "rule_result": rule_result,
            "ml_pipeline_steps": get_ml_pipeline_steps(),
        },
    )


@login_required
def ml_lab_history(request):
    runs = MlLabRun.objects.filter(user=request.user)[:20]
    return render(request, "ml_lab_history.html", {"runs": runs})


@login_required
def model_studio(request):
    selected_run = None
    run_id = request.GET.get("run")

    if run_id:
        selected_run = get_object_or_404(ModelTrainingRun, id=run_id, user=request.user)
    else:
        selected_run = ModelTrainingRun.objects.filter(user=request.user).first()

    initial_dataset = {
        "dataset_text": selected_run.dataset_text if selected_run is not None else get_default_training_dataset()
    }
    form = ModelStudioForm(request.POST or None, initial=initial_dataset)
    training_result = selected_run

    if request.method == "POST" and form.is_valid():
        try:
            training_result = train_demo_model(form.cleaned_data["dataset_text"])
            saved_run = ModelTrainingRun.objects.create(
                user=request.user,
                dataset_text=form.cleaned_data["dataset_text"],
                sample_count=training_result.sample_count,
                vocabulary_size=training_result.vocabulary_size,
                training_accuracy=training_result.training_accuracy,
                label_rows=training_result.label_rows,
                top_indicators=training_result.top_indicators,
                preview_rows=training_result.preview_rows,
            )
            messages.success(request, "Training run completed successfully.")
            return redirect(f"{reverse('accounts:model-studio')}?run={saved_run.id}")
        except ValueError as exc:
            form.add_error(None, str(exc))

    return render(
        request,
        "model_studio.html",
        {
            "form": form,
            "training_result": training_result,
            "model_studio_steps": get_model_studio_steps(),
        },
    )


@login_required
def model_training_history(request):
    runs = ModelTrainingRun.objects.filter(user=request.user)[:20]
    return render(request, "model_training_history.html", {"runs": runs})


@login_required
def inference_console(request):
    selected_analysis = None
    selected_run = None
    initial_data = {"dataset_text": get_default_training_dataset()}
    analysis_id = request.GET.get("analysis")
    run_id = request.GET.get("run")

    if run_id:
        selected_run = get_object_or_404(InferenceRun, id=run_id, user=request.user)
        initial_data.update(
            {
                "dataset_text": selected_run.dataset_text,
                "sender_email": selected_run.sender_email,
                "subject": selected_run.subject,
                "body": selected_run.body,
            }
        )
        if selected_run.source_analysis_id:
            selected_analysis = selected_run.source_analysis
    elif analysis_id:
        selected_analysis = get_object_or_404(EmailAnalysis, id=analysis_id, user=request.user)
        initial_data.update(
            {
                "sender_email": selected_analysis.sender_email,
                "subject": selected_analysis.subject,
                "body": selected_analysis.body,
            }
        )
    else:
        selected_run = InferenceRun.objects.filter(user=request.user).first()
        if selected_run is not None:
            initial_data.update(
                {
                    "dataset_text": selected_run.dataset_text,
                    "sender_email": selected_run.sender_email,
                    "subject": selected_run.subject,
                    "body": selected_run.body,
                }
            )
            if selected_run.source_analysis_id:
                selected_analysis = selected_run.source_analysis

    form = InferenceConsoleForm(request.POST or None, initial=initial_data)
    inference_result = selected_run
    rule_result = _stored_rule_result(selected_run)

    if request.method == "POST" and form.is_valid():
        try:
            inference_result = run_demo_inference(
                dataset_text=form.cleaned_data["dataset_text"],
                sender_email=form.cleaned_data["sender_email"],
                subject=form.cleaned_data["subject"],
                body=form.cleaned_data["body"],
            )
            rule_result = analyze_email(
                sender_email=form.cleaned_data["sender_email"],
                subject=form.cleaned_data["subject"],
                body=form.cleaned_data["body"],
            )
            saved_run = InferenceRun.objects.create(
                user=request.user,
                source_analysis=selected_analysis,
                dataset_text=form.cleaned_data["dataset_text"],
                sender_email=form.cleaned_data["sender_email"],
                subject=form.cleaned_data["subject"],
                body=form.cleaned_data["body"],
                prediction=inference_result.prediction,
                confidence=inference_result.confidence,
                explanation=inference_result.explanation,
                probability_rows=inference_result.probability_rows,
                evidence_rows=inference_result.evidence_rows,
                sample_count=inference_result.sample_count,
                vocabulary_size=inference_result.vocabulary_size,
                rule_prediction=rule_result.prediction,
                rule_confidence=rule_result.confidence,
                rule_risk_score=rule_result.risk_score,
            )
            messages.success(request, "Inference completed successfully.")
            return redirect(f"{reverse('accounts:inference-console')}?run={saved_run.id}")
        except ValueError as exc:
            form.add_error(None, str(exc))

    return render(
        request,
        "inference_console.html",
        {
            "form": form,
            "selected_analysis": selected_analysis,
            "inference_result": inference_result,
            "rule_result": rule_result,
            "inference_steps": get_inference_steps(),
        },
    )


@login_required
def inference_history(request):
    runs = InferenceRun.objects.filter(user=request.user)[:20]
    return render(request, "inference_history.html", {"runs": runs})


@login_required
def my_activity(request):
    login_events = LoginEvent.objects.filter(
        Q(user=request.user) | Q(user__isnull=True, email_entered__iexact=request.user.email)
    )
    analyses = EmailAnalysis.objects.filter(user=request.user)
    ml_runs = MlLabRun.objects.filter(user=request.user)
    training_runs = ModelTrainingRun.objects.filter(user=request.user)
    inference_runs = InferenceRun.objects.filter(user=request.user)

    login_count = login_events.count()
    successful_logins = login_events.filter(was_successful=True).count()
    failed_logins = login_events.filter(was_successful=False).count()
    analysis_count = analyses.count()
    ml_count = ml_runs.count()
    training_count = training_runs.count()
    inference_count = inference_runs.count()
    total_backend_events = login_count + analysis_count + ml_count + training_count + inference_count

    summary_cards = [
        {"label": "Total Backend Events", "value": total_backend_events, "note": "All saved account events."},
        {"label": "Successful Logins", "value": successful_logins, "note": "Accepted sign-ins recorded by the backend."},
        {"label": "Failed Logins", "value": failed_logins, "note": "Rejected login attempts for your email address."},
        {"label": "Dashboard Scans", "value": analysis_count, "note": "Email reports created from the dashboard."},
        {"label": "ML Lab Runs", "value": ml_count, "note": "Prototype ML classifications saved from the ML Lab page."},
        {"label": "Training Runs", "value": training_count, "note": "Model Studio training sessions stored for review."},
        {"label": "Inference Runs", "value": inference_count, "note": "Predictions saved from the Inference Console page."},
    ]

    activity_rows = _build_distribution_rows(
        [
            {"label": "Login Events", "count": login_count, "note": "Successful and failed authentication attempts."},
            {"label": "Dashboard Scans", "count": analysis_count, "note": "Email reports generated from the main dashboard."},
            {"label": "ML Lab Runs", "count": ml_count, "note": "Saved prototype model classifications."},
            {"label": "Training Runs", "count": training_count, "note": "Stored model-training sessions and metrics."},
            {"label": "Inference Runs", "count": inference_count, "note": "Predictions on new unseen email content."},
        ]
    )

    prediction_counter = Counter(analyses.values_list("prediction", flat=True))
    prediction_counter.update(ml_runs.values_list("prediction", flat=True))
    prediction_counter.update(inference_runs.values_list("prediction", flat=True))
    prediction_rows = _build_distribution_rows(
        [
            {"label": label, "count": prediction_counter.get(prediction, 0), "note": f"Saved records classified as {label.lower()}."}
            for prediction, label in EmailAnalysis.Prediction.choices
        ]
    )

    latest_reports = []
    latest_analysis = analyses.first()
    latest_ml_run = ml_runs.first()
    latest_training_run = training_runs.first()
    latest_inference_run = inference_runs.first()

    if latest_analysis is not None:
        latest_reports.append(
            {
                "eyebrow": "Dashboard Report",
                "title": latest_analysis.subject,
                "created_at": latest_analysis.created_at,
                "description": f"Saved scan for {latest_analysis.sender_email}. {latest_analysis.explanation}",
                "badge_text": latest_analysis.get_prediction_display(),
                "badge_class": f"result-{latest_analysis.prediction}",
                "link": reverse("accounts:analysis-detail", args=[latest_analysis.id]),
                "action_label": "Open report",
            }
        )
    if latest_ml_run is not None:
        latest_reports.append(
            {
                "eyebrow": "ML Lab Run",
                "title": latest_ml_run.subject,
                "created_at": latest_ml_run.created_at,
                "description": f"Saved ML classification for {latest_ml_run.sender_email}. {latest_ml_run.explanation}",
                "badge_text": latest_ml_run.get_prediction_display(),
                "badge_class": f"result-{latest_ml_run.prediction}",
                "link": f"{reverse('accounts:ml-lab')}?run={latest_ml_run.id}",
                "action_label": "Open saved run",
            }
        )
    if latest_training_run is not None:
        latest_reports.append(
            {
                "eyebrow": "Model Studio Run",
                "title": f"Training run on {latest_training_run.sample_count} samples",
                "created_at": latest_training_run.created_at,
                "description": f"Accuracy {latest_training_run.training_accuracy} with {latest_training_run.vocabulary_size} learned vocabulary terms.",
                "badge_text": None,
                "badge_class": "",
                "link": f"{reverse('accounts:model-studio')}?run={latest_training_run.id}",
                "action_label": "Open training run",
            }
        )
    if latest_inference_run is not None:
        latest_reports.append(
            {
                "eyebrow": "Inference Console",
                "title": latest_inference_run.subject,
                "created_at": latest_inference_run.created_at,
                "description": f"Saved inference for {latest_inference_run.sender_email}. {latest_inference_run.explanation}",
                "badge_text": latest_inference_run.get_prediction_display(),
                "badge_class": f"result-{latest_inference_run.prediction}",
                "link": f"{reverse('accounts:inference-console')}?run={latest_inference_run.id}",
                "action_label": "Open inference",
            }
        )
    latest_reports.sort(key=lambda item: item["created_at"], reverse=True)

    activity_items = []
    for event in login_events[:6]:
        detail = f"Email used: {event.email_entered}."
        if event.ip_address:
            detail += f" IP address: {event.ip_address}."
        activity_items.append(
            {
                "eyebrow": "Login Event",
                "title": "Successful login" if event.was_successful else "Failed login attempt",
                "created_at": event.created_at,
                "description": detail,
                "badge_text": "Success" if event.was_successful else "Failed",
                "badge_class": "result-legitimate" if event.was_successful else "result-suspicious",
                "link": None,
                "action_label": "",
            }
        )
    for analysis in analyses[:6]:
        activity_items.append(
            {
                "eyebrow": "Dashboard Scan",
                "title": analysis.subject,
                "created_at": analysis.created_at,
                "description": f"Sender {analysis.sender_email} was classified as {analysis.get_prediction_display()} with risk score {analysis.risk_score}/100.",
                "badge_text": analysis.get_prediction_display(),
                "badge_class": f"result-{analysis.prediction}",
                "link": reverse("accounts:analysis-detail", args=[analysis.id]),
                "action_label": "Open report",
            }
        )
    for run in ml_runs[:6]:
        activity_items.append(
            {
                "eyebrow": "ML Lab Run",
                "title": run.subject,
                "created_at": run.created_at,
                "description": f"Prototype ML classified {run.sender_email} as {run.get_prediction_display()} at confidence {run.confidence}.",
                "badge_text": run.get_prediction_display(),
                "badge_class": f"result-{run.prediction}",
                "link": f"{reverse('accounts:ml-lab')}?run={run.id}",
                "action_label": "Open saved run",
            }
        )
    for run in training_runs[:6]:
        activity_items.append(
            {
                "eyebrow": "Training Run",
                "title": f"Training run on {run.sample_count} samples",
                "created_at": run.created_at,
                "description": f"Model Studio recorded accuracy {run.training_accuracy} and vocabulary size {run.vocabulary_size}.",
                "badge_text": None,
                "badge_class": "",
                "link": f"{reverse('accounts:model-studio')}?run={run.id}",
                "action_label": "Open training run",
            }
        )
    for run in inference_runs[:6]:
        activity_items.append(
            {
                "eyebrow": "Inference Console",
                "title": f"Inference from {run.sender_email}",
                "created_at": run.created_at,
                "description": f"Predicted {run.get_prediction_display()} for subject '{run.subject}' with confidence {run.confidence}.",
                "badge_text": run.get_prediction_display(),
                "badge_class": f"result-{run.prediction}",
                "link": f"{reverse('accounts:inference-console')}?run={run.id}",
                "action_label": "Open inference",
            }
        )
    activity_items.sort(key=lambda item: item["created_at"], reverse=True)

    return render(
        request,
        "my_activity.html",
        {
            "summary_cards": summary_cards,
            "activity_rows": activity_rows,
            "prediction_rows": prediction_rows,
            "latest_reports": latest_reports,
            "activity_items": activity_items[:12],
        },
    )


def _stored_rule_result(saved_run):
    if saved_run is None:
        return None
    return analyze_email(sender_email=saved_run.sender_email, subject=saved_run.subject, body=saved_run.body)


def logout_view(request):
    logout(request)
    messages.info(request, "You have been logged out.")
    return redirect("accounts:login")


def _build_distribution_rows(items):
    total = sum(item["count"] for item in items)
    if total == 0:
        return []

    rows = []
    for item in items:
        if item["count"] <= 0:
            continue
        percent = (item["count"] / total) * 100
        rows.append(
            {
                "label": item["label"],
                "count": item["count"],
                "percent": f"{percent:.1f}%",
                "width": f"{percent:.1f}%",
                "note": item["note"],
            }
        )
    return rows


def _get_active_keyword_rules() -> list[dict[str, object]]:
    return [rule.as_engine_rule() for rule in KeywordRule.objects.filter(is_active=True)]


def _get_analysis_result_for_record(analysis):
    if analysis is None:
        return None

    rebuilt_result = analyze_email(
        sender_email=analysis.sender_email,
        subject=analysis.subject,
        body=analysis.body,
        raw_headers=analysis.raw_headers,
        custom_keyword_rules=_get_active_keyword_rules(),
    )
    rebuilt_result.prediction = analysis.prediction
    rebuilt_result.confidence = analysis.confidence
    rebuilt_result.risk_score = analysis.risk_score
    rebuilt_result.explanation = analysis.explanation
    rebuilt_result.risk_band = analysis.risk_band or rebuilt_result.risk_band
    rebuilt_result.url_findings = analysis.url_findings or rebuilt_result.url_findings
    rebuilt_result.keyword_hits = analysis.keyword_hits or rebuilt_result.keyword_hits
    rebuilt_result.header_findings = analysis.header_findings or rebuilt_result.header_findings
    rebuilt_result.reason_groups = analysis.signal_rows or rebuilt_result.reason_groups
    rebuilt_result.score_breakdown = analysis.score_breakdown or rebuilt_result.score_breakdown
    rebuilt_result.sender_domain = analysis.sender_domain or rebuilt_result.sender_domain
    rebuilt_result.sender_domain_status = analysis.sender_domain_status or rebuilt_result.sender_domain_status
    rebuilt_result.sender_domain_summary = analysis.sender_domain_summary or rebuilt_result.sender_domain_summary
    rebuilt_result.highlighted_subject_html = (
        analysis.highlighted_subject_html or rebuilt_result.highlighted_subject_html
    )
    rebuilt_result.highlighted_body_html = (
        analysis.highlighted_body_html or rebuilt_result.highlighted_body_html
    )
    return rebuilt_result


def _build_dashboard_analysis_result(analysis):
    if analysis is None:
        return None

    result = _get_analysis_result_for_record(analysis)
    return {
        "id": analysis.id,
        "sender_email": analysis.sender_email,
        "subject": analysis.subject,
        "prediction": result.prediction,
        "prediction_label": get_prediction_display_label(result.prediction),
        "confidence_percent": _format_confidence_percent(result.confidence),
        "risk_score": result.risk_score,
        "risk_band": result.risk_band,
        "explanation": result.explanation,
        "created_label": analysis.created_at.strftime("%b %d, %Y %H:%M"),
        "url_findings": _decorate_url_findings(result.url_findings),
        "header_findings": _decorate_header_findings(result.header_findings),
        "reason_groups": _decorate_reason_groups(result.reason_groups),
        "keyword_hits": result.keyword_hits,
        "score_breakdown": result.score_breakdown,
        "sender_domain": result.sender_domain,
        "sender_domain_status": result.sender_domain_status,
        "sender_domain_summary": result.sender_domain_summary,
        "sender_domain_class": _result_badge_class_for_signal(result.sender_domain_status),
        "highlighted_subject_html": result.highlighted_subject_html,
        "highlighted_body_html": result.highlighted_body_html,
    }


def _build_dashboard_history_entry(analysis):
    return {
        "id": analysis.id,
        "sender_email": analysis.sender_email,
        "subject": analysis.subject,
        "prediction": analysis.prediction,
        "prediction_label": get_prediction_display_label(analysis.prediction),
        "confidence_percent": _format_confidence_percent(analysis.confidence),
        "risk_score": analysis.risk_score,
        "risk_band": analysis.risk_band or _risk_band_from_score(analysis.risk_score),
        "created_label": analysis.created_at.strftime("%b %d, %Y %H:%M"),
        "is_selected": False,
    }


def _build_dashboard_stats(queryset):
    total = queryset.count()
    safe_count = queryset.filter(prediction=EmailAnalysis.Prediction.LEGITIMATE).count()
    spam_count = queryset.filter(prediction=EmailAnalysis.Prediction.SUSPICIOUS).count()
    phishing_count = queryset.filter(prediction=EmailAnalysis.Prediction.PHISHING).count()

    cards = [
        {
            "label": "Total Emails Analyzed",
            "value": total,
            "note": "All dashboard email scans stored under your account.",
        },
        {
            "label": "Spam Detected",
            "value": spam_count,
            "note": "Messages classified as Spam by the analyzer.",
        },
        {
            "label": "Safe Emails",
            "value": safe_count,
            "note": "Messages that stayed below the suspicious threshold.",
        },
    ]

    prediction_rows = _build_distribution_rows(
        [
            {
                "label": "Safe",
                "count": safe_count,
                "note": "Stored analyses classified as safe.",
            },
            {
                "label": "Spam",
                "count": spam_count,
                "note": "Stored analyses classified as spam or medium-risk mail.",
            },
            {
                "label": "Phishing",
                "count": phishing_count,
                "note": "Stored analyses classified as phishing.",
            },
        ]
    )

    return {
        "cards": cards,
        "prediction_rows": prediction_rows,
        "pie_style": _build_prediction_pie_style(safe_count, spam_count, phishing_count),
    }


def _build_recent_dashboard_activity(user):
    items = []

    for event in LoginEvent.objects.filter(
        Q(user=user) | Q(user__isnull=True, email_entered__iexact=user.email)
    )[:4]:
        items.append(
            {
                "title": "Successful login" if event.was_successful else "Failed login attempt",
                "description": (
                    f"Email used: {event.email_entered}."
                    + (f" IP address: {event.ip_address}." if event.ip_address else "")
                ),
                "created_at": event.created_at,
                "created_label": event.created_at.strftime("%b %d, %Y %H:%M"),
                "badge_text": "Success" if event.was_successful else "Review",
                "badge_class": "legitimate" if event.was_successful else "suspicious",
                "link": "",
            }
        )

    for analysis in EmailAnalysis.objects.filter(user=user)[:4]:
        items.append(
            {
                "title": analysis.subject,
                "description": (
                    f"{analysis.sender_email} classified as "
                    f"{get_prediction_display_label(analysis.prediction)} with risk score {analysis.risk_score}/100."
                ),
                "created_at": analysis.created_at,
                "created_label": analysis.created_at.strftime("%b %d, %Y %H:%M"),
                "badge_text": get_prediction_display_label(analysis.prediction),
                "badge_class": analysis.prediction,
                "link": reverse("accounts:analysis-detail", args=[analysis.id]),
            }
        )

    items.sort(key=lambda item: item["created_at"], reverse=True)
    return [
        {
            key: value
            for key, value in item.items()
            if key != "created_at"
        }
        for item in items[:6]
    ]


def _decorate_url_findings(findings):
    return [
        {
            **finding,
            "badge_class": _result_badge_class_for_signal(finding.get("verdict", "")),
        }
        for finding in findings
    ]


def _decorate_header_findings(findings):
    decorated = []
    for finding in findings:
        verdict = finding.get("verdict", "")
        badge_class = "legitimate" if verdict.lower() == "pass" else _result_badge_class_for_signal(verdict)
        decorated.append({**finding, "badge_class": badge_class})
    return decorated


def _decorate_reason_groups(groups):
    return [
        {
            **group,
            "badge_class": _result_badge_class_for_signal(group.get("severity", "")),
        }
        for group in groups
    ]


def _build_prediction_pie_style(safe_count, spam_count, phishing_count):
    total = safe_count + spam_count + phishing_count
    if total <= 0:
        return "background: conic-gradient(var(--chart-empty) 0 100%);"

    safe_percent = (safe_count / total) * 100
    spam_percent = (spam_count / total) * 100
    phishing_start = safe_percent + spam_percent
    return (
        "background: conic-gradient("
        f"var(--chart-safe) 0 {safe_percent:.1f}%, "
        f"var(--chart-spam) {safe_percent:.1f}% {phishing_start:.1f}%, "
        f"var(--chart-phishing) {phishing_start:.1f}% 100%);"
    )


def _flag_login_event_if_needed(login_event):
    if login_event.was_successful:
        return

    window_start = timezone.now() - timedelta(hours=24)
    failed_attempts = LoginEvent.objects.filter(
        email_entered__iexact=login_event.email_entered,
        was_successful=False,
        created_at__gte=window_start,
    ).count()
    if failed_attempts < 3:
        return

    SuspiciousActivityFlag.objects.create(
        user=login_event.user,
        login_event=login_event,
        title="Repeated failed login attempts",
        reason=(
            f"{failed_attempts} failed logins were recorded for {login_event.email_entered} "
            "within the last 24 hours."
        ),
        severity=SuspiciousActivityFlag.Severity.MEDIUM,
        metadata={"email": login_event.email_entered},
    )


def _flag_analysis_if_needed(analysis):
    if analysis.risk_score < 70 and analysis.sender_domain_status != "Spoof Risk":
        return

    SuspiciousActivityFlag.objects.create(
        user=analysis.user,
        analysis=analysis,
        title="High-risk email detected",
        reason=(
            f"The analysis for '{analysis.subject}' reached {analysis.risk_score}/100 "
            f"with sender status {analysis.sender_domain_status or 'Unknown'}."
        ),
        severity=SuspiciousActivityFlag.Severity.HIGH,
        metadata={
            "sender_email": analysis.sender_email,
            "prediction": analysis.prediction,
            "risk_score": analysis.risk_score,
        },
    )


def _format_confidence_percent(value) -> str:
    return f"{round(float(value) * 100):.0f}%"


def _result_badge_class_for_signal(status: str) -> str:
    normalized_status = status.lower()
    if normalized_status in {"safe", "valid", "pass", "low", "reviewed", "resolved"}:
        return "legitimate"
    if normalized_status in {"review", "spam", "medium", "mismatch", "open"}:
        return "suspicious"
    return "phishing"


def _risk_band_from_score(risk_score: int) -> str:
    if risk_score >= 85:
        return "Critical risk"
    if risk_score >= 70:
        return "High risk"
    if risk_score >= 40:
        return "Medium risk"
    return "Low risk"
