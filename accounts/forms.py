import re

from django import forms
from django.contrib.auth.models import User

from .security import sanitize_headers, sanitize_multiline_text, sanitize_single_line_text

GENERAL_EMAIL_PATTERN = re.compile(r"^[^\s@]+@[^\s@]+\.[^\s@]+$")


class EmailLoginForm(forms.Form):
    email = forms.EmailField(
        label="Email address",
        widget=forms.EmailInput(
            attrs={
                "placeholder": "you@example.com",
                "autocomplete": "email",
                "class": "form-input",
            }
        ),
    )
    password = forms.CharField(
        label="Password",
        widget=forms.PasswordInput(
            attrs={
                "placeholder": "Enter your password",
                "autocomplete": "current-password",
                "class": "form-input",
            }
        ),
    )


class MailAnalysisForm(forms.Form):
    sender_email = forms.EmailField(
        label="Sender email",
        widget=forms.EmailInput(
            attrs={
                "placeholder": "alerts@example.com",
                "autocomplete": "off",
                "class": "form-input",
            }
        ),
    )
    subject = forms.CharField(
        label="Email subject",
        max_length=255,
        widget=forms.TextInput(
            attrs={
                "placeholder": "Urgent: verify your mailbox access",
                "class": "form-input",
            }
        ),
    )
    body = forms.CharField(
        label="Email content",
        widget=forms.Textarea(
            attrs={
                "placeholder": "Paste the email body here...",
                "class": "form-input textarea-input",
                "rows": 9,
            }
        ),
    )
    raw_headers = forms.CharField(
        label="Headers (optional)",
        required=False,
        widget=forms.Textarea(
            attrs={
                "placeholder": "Optional: paste email headers for SPF/DKIM/DMARC checks...",
                "class": "form-input textarea-input",
                "rows": 6,
            }
        ),
    )

    def clean_sender_email(self) -> str:
        return self.cleaned_data["sender_email"].strip().lower()

    def clean_subject(self) -> str:
        return sanitize_single_line_text(self.cleaned_data["subject"], max_length=255)

    def clean_body(self) -> str:
        return sanitize_multiline_text(self.cleaned_data["body"], max_length=12000)

    def clean_raw_headers(self) -> str:
        return sanitize_headers(self.cleaned_data.get("raw_headers", ""), max_length=8000)


class MlPrototypeForm(MailAnalysisForm):
    pass


class ModelStudioForm(forms.Form):
    dataset_text = forms.CharField(
        label="Training dataset",
        widget=forms.Textarea(
            attrs={
                "class": "form-input textarea-input",
                "rows": 14,
                "placeholder": (
                    "label,sender_email,subject,body\n"
                    "phishing,alerts@example.com,Verify your mailbox,Click here to keep access"
                ),
            }
        ),
    )

    def clean_dataset_text(self) -> str:
        return sanitize_headers(self.cleaned_data["dataset_text"], max_length=25000)


class InferenceConsoleForm(MailAnalysisForm):
    dataset_text = forms.CharField(
        label="Training dataset",
        widget=forms.Textarea(
            attrs={
                "class": "form-input textarea-input",
                "rows": 12,
                "placeholder": (
                    "label,sender_email,subject,body\n"
                    "phishing,alerts@example.com,Verify your mailbox,Click here to keep access"
                ),
            }
        ),
    )

    def clean_dataset_text(self) -> str:
        return sanitize_headers(self.cleaned_data["dataset_text"], max_length=25000)


class SignUpForm(forms.Form):
    username = forms.CharField(
        label="Username",
        max_length=150,
        widget=forms.TextInput(
            attrs={
                "placeholder": "Choose a username",
                "autocomplete": "username",
                "class": "form-input",
            }
        ),
    )
    email = forms.CharField(
        label="Email address",
        widget=forms.EmailInput(
            attrs={
                "placeholder": "you@example.com",
                "autocomplete": "email",
                "class": "form-input",
            }
        ),
    )
    password1 = forms.CharField(
        label="Password",
        widget=forms.PasswordInput(
            attrs={
                "placeholder": "Create a password",
                "autocomplete": "new-password",
                "class": "form-input",
            }
        ),
    )
    password2 = forms.CharField(
        label="Confirm password",
        widget=forms.PasswordInput(
            attrs={
                "placeholder": "Re-enter your password",
                "autocomplete": "new-password",
                "class": "form-input",
            }
        ),
    )

    def clean_username(self) -> str:
        username = sanitize_single_line_text(self.cleaned_data["username"], max_length=150)
        if not re.fullmatch(r"[A-Za-z]+", username):
            raise forms.ValidationError("Username must contain letters only.")
        if User.objects.filter(username__iexact=username).exists():
            raise forms.ValidationError("This username is already taken.")
        return username

    def clean_email(self) -> str:
        email = self.cleaned_data["email"].strip().lower()

        if not GENERAL_EMAIL_PATTERN.fullmatch(email):
            raise forms.ValidationError("Enter a valid email address.")

        _, domain = email.rsplit("@", 1)
        if any(character.isdigit() for character in domain):
            raise forms.ValidationError("Email domain must not contain numbers.")

        if User.objects.filter(email__iexact=email).exists():
            raise forms.ValidationError("An account with this email already exists.")
        return email

    def clean(self) -> dict:
        cleaned_data = super().clean()
        password1 = cleaned_data.get("password1")
        password2 = cleaned_data.get("password2")

        if password1 and password2 and password1 != password2:
            self.add_error("password2", "Passwords do not match.")

        if password1 and len(password1) < 8:
            self.add_error("password1", "Password must be at least 8 characters long.")

        return cleaned_data
