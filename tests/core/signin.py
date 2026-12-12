"""A headless browser for the gateway's sign-in chain, over plain HTTP.

The chain crosses several HTML pages a person would click through: an identity provider's
login form, the gateway's own consent page, a notice that navigates to the upstream, the
upstream's login form, and a final page that navigates to the client's redirect URI. The
`Browser` here follows redirects by hand, one hop at a time, keeps one cookie jar, and
answers each page the way its form would, so a test can run the whole chain with no real
browser. The client's redirect URI is never requested: the hop that names it ends the walk
and its query string is returned.
"""

from __future__ import annotations

import base64
import hashlib
import html
import re
import secrets
from dataclasses import dataclass
from typing import NoReturn
from urllib.parse import parse_qs, urljoin, urlparse

import httpx

HTTP_OK = 200
REDIRECT_STATUSES = (301, 302, 303, 307, 308)
MAX_HOPS = 25

# The gateway's decision page is recognized by what it carries: a form posting to the
# consent route, and the flow id that form submits. Checking for both means a login form is
# never mistaken for it, so a provider password is never posted to the gateway.
CONSENT_PATH = "/dial/consent"
_CONSENT_FORM = re.compile(
    r'<form[^>]*\baction="' + re.escape(CONSENT_PATH) + r'"', re.IGNORECASE
)
_FLOW_ID = re.compile(r'name="flow_id"\s+value="([^"]+)"', re.IGNORECASE)
_META_REFRESH = re.compile(r'http-equiv="refresh"[^>]*url=([^"]+)"', re.IGNORECASE)
_FORM_ACTION = re.compile(r'<form[^>]*\baction="([^"]+)"', re.IGNORECASE)
_REALM = re.compile(r"/realms/([^/]+)/")


class SignInError(AssertionError):
    """The chain produced a page or status the next step cannot use.

    Raised through `_fail`, from a fixed reason and the facts of the hop.
    """


def _fail(reason: str, detail: str = "") -> NoReturn:
    message = f"{reason}: {detail}" if detail else reason
    raise SignInError(message)


@dataclass(frozen=True)
class Credentials:
    """A username and password for one identity-provider realm."""

    username: str
    password: str


class Browser:
    """One cookie jar, manual redirects, and an optional origin rewrite.

    `rewrites` maps an origin the chain names to the origin this process reaches it on:
    the gateway's public origin is `http://localhost:8090`, which a test running in a
    container cannot dial, so its requests are sent to the host alias instead.
    """

    def __init__(
        self,
        rewrites: dict[str, str] | None = None,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        self._rewrites = rewrites or {}
        self._client = httpx.Client(
            follow_redirects=False, timeout=60, transport=transport
        )

    def close(self) -> None:
        self._client.close()

    def _rewrite(self, url: str) -> str:
        for origin, target in self._rewrites.items():
            if url == origin or url.startswith(origin + "/"):
                return target + url[len(origin) :]
        return url

    def get(self, url: str) -> httpx.Response:
        return self._client.get(self._rewrite(url))

    def post(self, url: str, form: dict[str, str]) -> httpx.Response:
        return self._client.post(self._rewrite(url), data=form)


def _page_text(body: str) -> str:
    """A page's visible text, for an error message: no styles, no tags, one line."""
    without_style = re.sub(r"(?is)<style.*?</style>", " ", body)
    return " ".join(re.sub(r"(?s)<[^>]+>", " ", without_style).split())


def _safe(url: str) -> str:
    """A URL without its query string: a hop's query can carry a code or a token."""
    parsed = urlparse(url)
    return f"{parsed.scheme}://{parsed.netloc}{parsed.path}"


def drive_sign_in(
    browser: Browser,
    start_url: str,
    redirect_uri: str,
    credentials: dict[str, Credentials],
) -> dict[str, str]:
    """Walk the chain from `start_url` until a hop names `redirect_uri`.

    `credentials` is keyed by identity-provider realm name; a login form's realm is read
    from its action URL, so one call logs in at the identity provider and at the upstream.
    Returns the query parameters the client's redirect carried.
    """
    step: tuple[str, str, dict[str, str] | None] = ("GET", start_url, None)
    for _ in range(MAX_HOPS):
        method, url, form = step
        if url.startswith(redirect_uri):
            return {k: v[0] for k, v in parse_qs(urlparse(url).query).items()}
        response = (
            browser.post(url, form or {}) if method == "POST" else browser.get(url)
        )
        location = response.headers.get("location")
        if response.status_code in REDIRECT_STATUSES and location:
            step = ("GET", urljoin(url, location), None)
            continue
        if response.status_code != HTTP_OK:
            _fail(
                f"{_safe(url)} answered HTTP {response.status_code}",
                _page_text(response.text)[:300],
            )
        step = _answer_page(url, response.text, credentials)
    _fail("the chain never reached the client redirect", redirect_uri)


def _answer_page(
    url: str, body: str, credentials: dict[str, Credentials]
) -> tuple[str, str, dict[str, str] | None]:
    """The next request for an HTML page: consent approve, a refresh, or a login."""
    if _CONSENT_FORM.search(body):
        flow = _FLOW_ID.search(body)
        if flow is None:
            _fail("the consent page carried no flow id")
        consent = urljoin(url, CONSENT_PATH)
        return (
            "POST",
            consent,
            {"flow_id": html.unescape(flow.group(1)), "action": "approve"},
        )
    refresh = _META_REFRESH.search(body)
    if refresh is not None:
        return ("GET", urljoin(url, html.unescape(refresh.group(1))), None)
    form = _FORM_ACTION.search(body)
    if form is not None:
        action = urljoin(url, html.unescape(form.group(1)))
        realm = _REALM.search(action)
        creds = credentials.get(realm.group(1)) if realm else None
        if creds is None:
            _fail("no credentials for the form", _safe(action))
        return (
            "POST",
            action,
            {"username": creds.username, "password": creds.password},
        )
    _fail("a page this walk cannot answer", _safe(url))


@dataclass(frozen=True)
class Pkce:
    """The client's own proof key pair and the state it round-trips."""

    verifier: str
    challenge: str
    state: str


def new_pkce() -> Pkce:
    verifier = secrets.token_urlsafe(64)
    challenge = (
        base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest())
        .rstrip(b"=")
        .decode()
    )
    return Pkce(verifier=verifier, challenge=challenge, state=secrets.token_urlsafe(16))
