"""Tests for views.py."""
import pytest

import ckan.lib.mailer as mailer
import ckan.model as model
import ckan.plugins.toolkit as tk
from ckan.tests import factories


OLD_PASSWORD = "Old-Passw0rd-123"
STRONG_PASSWORD = "New-Passw0rd-456"
POLICY_ERROR = "Your password must be {} characters or longer and contain"


@pytest.fixture
def reset_password(app):
    """Post the password reset form as a user who got a reset link.

    Returns the response, and the user as it is in the database afterwards.
    """
    def post(password1, password2=None):
        user = factories.User(password=OLD_PASSWORD)
        mailer.create_reset_key(model.User.get(user["id"]))
        url = tk.url_for("user.perform_reset", id=user["id"],
                         key=model.User.get(user["id"]).reset_key)
        response = app.post(url, data={
            "password1": password1,
            "password2": password1 if password2 is None else password2,
        }, follow_redirects=False)
        model.Session.expire_all()
        return response, model.User.get(user["id"])

    return post


@pytest.mark.usefixtures("clean_db", "with_plugins")
class TestPasswordReset:

    @pytest.mark.parametrize("password", [
        "abcdefgh",          # long enough for CKAN itself, not for the policy
        "Sh0rt-pass",        # 10 characters
        "no-uppercase-123",
        "NO-LOWERCASE-123",
        "No-Digits-Here",
        "NoSymbolsHere123",
    ])
    def test_weak_password_is_refused(self, reset_password, password):
        response, user = reset_password(password)

        assert response.status_code == 200
        assert POLICY_ERROR.format(12) in response.body
        assert user.validate_password(OLD_PASSWORD)
        assert not user.validate_password(password)

    @pytest.mark.ckan_config("ckanext.password_policy.password_length", "20")
    def test_configured_length_is_used(self, reset_password):
        response, user = reset_password(STRONG_PASSWORD)

        assert "Your password must be" in response.body
        assert user.validate_password(OLD_PASSWORD)

    def test_strong_password_is_accepted(self, reset_password):
        response, user = reset_password(STRONG_PASSWORD)

        assert response.status_code == 302
        assert user.validate_password(STRONG_PASSWORD)

    def test_different_passwords_are_refused(self, reset_password):
        response, user = reset_password(STRONG_PASSWORD, "Other-Passw0rd-789")

        assert "The passwords you entered do not match" in response.body
        assert user.validate_password(OLD_PASSWORD)

    def test_empty_password_is_refused(self, reset_password):
        response, user = reset_password("")

        assert response.status_code == 200
        assert user.validate_password(OLD_PASSWORD)
