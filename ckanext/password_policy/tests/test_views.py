"""Tests for views.py."""
import re

import pytest

import ckan.lib.mailer as mailer
import ckan.model as model
import ckan.plugins.toolkit as tk
from ckan.common import config
from ckan.lib.redis import connect_to_redis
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

    @pytest.mark.ckan_config("ckanext.password_policy.password_length", 20)
    def test_configured_length_is_used(self, reset_password):
        response, user = reset_password(STRONG_PASSWORD)

        assert POLICY_ERROR.format(20) in response.body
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


@pytest.fixture
def user():
    """A user whose failed logins are removed from Redis after the test."""
    user = factories.UserWithToken(password=OLD_PASSWORD)
    connect_to_redis().delete(user["name"])
    yield user
    connect_to_redis().delete(user["name"])


@pytest.fixture
def login(app):
    """Post the login form, each time from a new browser session.

    Returns "logged in", "failed" or "locked".
    """
    def post(username, password):
        response = app.test_client().post(tk.url_for("user.login"), data={
            "login": username,
            "password": password,
        }, follow_redirects=False)
        if response.status_code == 302:
            return "logged in"
        if "you have been locked out" in response.body:
            return "locked"
        assert "Login failed" in response.body
        return "failed"

    return post


@pytest.mark.usefixtures("clean_db", "with_plugins")
class TestLockout:

    def test_third_failed_login_locks(self, login, user):
        results = [login(user["name"], "wrong") for _ in range(3)]

        assert results == ["failed", "failed", "locked"]

    @pytest.mark.ckan_config("ckanext.password_policy.failed_logins", 2)
    def test_configured_number_of_failed_logins(self, login, user):
        results = [login(user["name"], "wrong") for _ in range(2)]

        assert results == ["failed", "locked"]

    def test_correct_logins_never_lock(self, login, user):
        results = [login(user["name"], OLD_PASSWORD) for _ in range(5)]

        assert results == ["logged in"] * 5

    def test_correct_login_after_two_failed_ones(self, login, user):
        login(user["name"], "wrong")
        login(user["name"], "wrong")

        assert login(user["name"], OLD_PASSWORD) == "logged in"

    def test_correct_login_resets_the_counter(self, login, user):
        login(user["name"], "wrong")
        login(user["name"], "wrong")
        login(user["name"], OLD_PASSWORD)
        results = [login(user["name"], "wrong") for _ in range(3)]

        assert results == ["failed", "failed", "locked"]

    def test_active_lock_refuses_the_right_password(self, login, user):
        for _ in range(3):
            login(user["name"], "wrong")

        assert login(user["name"], OLD_PASSWORD) == "locked"
        assert login(user["email"], OLD_PASSWORD) == "locked"
        # The refused logins didn't reset the counter
        assert login(user["name"], OLD_PASSWORD) == "locked"

    def test_name_and_email_share_the_counter(self, login, user):
        login(user["name"], "wrong")
        login(user["email"], "wrong")

        assert login(user["name"], "wrong") == "locked"

    @pytest.mark.ckan_config("ckanext.password_policy.user_locked_time", 120)
    def test_lock_expires(self, login, user):
        for _ in range(4):
            login(user["name"], "wrong")

        assert 0 < connect_to_redis().ttl(user["name"]) <= 120

    @pytest.mark.ckan_config("ckanext.password_policy.failed_logins", 2)
    @pytest.mark.parametrize("seconds,text", [
        (120, "2 minutes"),
        (45, "45 seconds"),
    ])
    def test_locked_page_uses_the_settings(
            self, app, ckan_config, monkeypatch, seconds, text):
        monkeypatch.setitem(
            ckan_config, "ckanext.password_policy.user_locked_time", seconds)

        body = app.get("/user/locked").body

        assert "You failed 2 attempts to login" in body
        assert f"locked out for {text}." in body

    def test_unknown_user_is_never_locked(self, login):
        results = [login("no-such-user", "wrong") for _ in range(4)]

        assert results == ["failed"] * 4


@pytest.mark.usefixtures("clean_db", "with_plugins")
class TestLogout:

    @pytest.mark.parametrize("method", ["get", "post"])
    def test_logout_clears_the_counter(self, app, login, user, method):
        login(user["name"], "wrong")

        response = getattr(app, method)(
            tk.url_for("user.logout"),
            headers={"Authorization": user["token"]}, follow_redirects=False)

        assert response.status_code == 302
        assert connect_to_redis().get(user["name"]) is None


# Sessions stored on the server: Flask-Session since CKAN 2.11, Beaker in 2.10
@pytest.mark.ckan_config("SESSION_TYPE", "redis")
@pytest.mark.ckan_config("beaker.session.type", "ext:redis")
@pytest.mark.ckan_config("beaker.session.url", config.get("ckan.redis.url"))
# CKAN 2.12 sets this to test.ckan.net for tests. The CKAN images use another
# site URL, so the test browser would not send the session cookie back.
@pytest.mark.ckan_config("SESSION_COOKIE_DOMAIN", None)
@pytest.mark.usefixtures("clean_db", "with_plugins")
class TestSessionAtLogin:

    @pytest.mark.parametrize("remember", [{}, {"remember": "63072000"}])
    def test_session_known_before_login_is_not_logged_in(
            self, app, user, remember):
        browser = app.test_client()
        old_session = re.search(
            r"\bckan=([^;]+)", browser.get("/").headers["set-cookie"]).group(1)

        response = browser.post(tk.url_for("user.login"), data=dict(
            remember, login=user["name"], password=OLD_PASSWORD,
        ), follow_redirects=False)

        assert response.status_code == 302

        login_page = tk.url_for("user.login")
        assert "already logged in" in browser.get(login_page).body
        attacker = app.test_client(use_cookies=False)
        assert "already logged in" not in attacker.get(
            login_page, headers={"Cookie": f"ckan={old_session}"}).body


@pytest.mark.usefixtures("clean_db", "with_plugins")
class TestPages:

    def test_old_logged_in_page_is_gone(self, app):
        assert app.get("/user/logged_in").status_code == 404

    @pytest.mark.ckan_config("ckan.auth.create_user_via_web", True)
    def test_locked_page_buttons_have_a_style(self, app):
        body = app.get("/user/locked").body

        for page in ("user.register", "user.request_reset"):
            link = f'<a class="btn btn-secondary" href="{tk.url_for(page)}">'
            assert link in body
