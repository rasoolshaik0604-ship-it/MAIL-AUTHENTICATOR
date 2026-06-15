from django.urls import path

from . import views

app_name = "accounts"

urlpatterns = [
    path("", views.index, name="index"),
    path("login/", views.login_view, name="login"),
    path("signup/", views.signup_view, name="signup"),
    path("dashboard/", views.dashboard, name="dashboard"),
    path("analysis/<int:analysis_id>/", views.analysis_detail, name="analysis-detail"),
    path("ml-lab/", views.ml_lab, name="ml-lab"),
    path("ml-lab/history/", views.ml_lab_history, name="ml-lab-history"),
    path("model-studio/", views.model_studio, name="model-studio"),
    path("model-studio/history/", views.model_training_history, name="model-training-history"),
    path("inference-console/", views.inference_console, name="inference-console"),
    path("inference-console/history/", views.inference_history, name="inference-history"),
    path("my-activity/", views.my_activity, name="my-activity"),
    path("api/auth/token/", views.api_token_view, name="api-token"),
    path("api/auth/refresh/", views.api_refresh_view, name="api-refresh"),
    path("api/auth/logout/", views.api_logout_view, name="api-logout"),
    path("api/auth/profile/", views.api_profile_view, name="api-profile"),
    path("logout/", views.logout_view, name="logout"),
]
