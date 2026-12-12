"""The headless sign-in walker, against canned pages (no stack needed)."""

from __future__ import annotations

import httpx
import pytest

from tests.core.signin import Browser, Credentials, SignInError, drive_sign_in

REDIRECT = "http://127.0.0.1:8767/callback"
CREDS = {
    "dial": Credentials("idp-user", "x"),
    "upstream": Credentials("up-user", "y"),
}
LOGIN = '<html><form action="http://keycloak:8900/realms/{realm}/login-actions/authenticate?s=1&amp;t=2" method="post"></form></html>'
CONSENT = (
    '<html><form action="/dial/consent" method="post">'
    '<input type="hidden" name="flow_id" value="f&amp;1"></form></html>'
)


def _walk(
    pages: dict[tuple[str, str], httpx.Response], posted: list[dict[str, str]]
) -> Browser:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.method == "POST":
            posted.append(dict(httpx.QueryParams(request.content.decode())))
        key = (request.method, str(request.url).split("?")[0])
        return pages[key]

    return Browser(transport=httpx.MockTransport(handler))


def _html(body: str) -> httpx.Response:
    return httpx.Response(200, text=body)


def _redirect(to: str) -> httpx.Response:
    return httpx.Response(302, headers={"location": to})


def test_walks_login_consent_refresh_and_second_login_to_the_client() -> None:
    posted: list[dict[str, str]] = []
    pages = {
        ("GET", "http://gw/dial/authorize"): _redirect(
            "http://keycloak:8900/realms/dial/auth"
        ),
        ("GET", "http://keycloak:8900/realms/dial/auth"): _html(
            LOGIN.format(realm="dial")
        ),
        (
            "POST",
            "http://keycloak:8900/realms/dial/login-actions/authenticate",
        ): _redirect("http://gw/dial/callback"),
        ("GET", "http://gw/dial/callback"): _html(CONSENT),
        ("POST", "http://gw/dial/consent"): _html(
            '<meta http-equiv="refresh" content="0; url=http://keycloak:8900/realms/upstream/auth?a=1&amp;b=2">'
        ),
        ("GET", "http://keycloak:8900/realms/upstream/auth"): _html(
            LOGIN.format(realm="upstream")
        ),
        (
            "POST",
            "http://keycloak:8900/realms/upstream/login-actions/authenticate",
        ): _redirect(f"{REDIRECT}?code=abc&state=s"),
    }
    result = drive_sign_in(
        _walk(pages, posted), "http://gw/dial/authorize", REDIRECT, CREDS
    )
    assert result == {"code": "abc", "state": "s"}
    assert posted[0] == {"username": "idp-user", "password": "x"}
    assert posted[1] == {"flow_id": "f&1", "action": "approve"}
    assert posted[2] == {"username": "up-user", "password": "y"}


def test_an_unanswerable_page_is_an_error_without_the_query() -> None:
    pages = {("GET", "http://gw/x"): _html("<html>nothing to click</html>")}
    with pytest.raises(SignInError) as caught:
        drive_sign_in(_walk(pages, []), "http://gw/x?code=secret", REDIRECT, CREDS)
    assert "secret" not in str(caught.value)


def test_a_form_for_an_unknown_realm_is_refused() -> None:
    pages = {("GET", "http://gw/x"): _html(LOGIN.format(realm="other"))}
    with pytest.raises(SignInError):
        drive_sign_in(_walk(pages, []), "http://gw/x", REDIRECT, CREDS)
