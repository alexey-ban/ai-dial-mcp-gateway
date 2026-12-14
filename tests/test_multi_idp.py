"""Several identity providers behind one gateway: selection, the chooser, and binding.

The flow is driven through the real endpoints with respx standing in for each provider and
for Core, so every assertion is about what the routes produce: which provider a sign-in
reaches, that a token one provider signed never establishes a sign-in bound to another, that
the bound provider survives into the refresh token, and what the minted `sub` is.
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterator
from contextlib import contextmanager
from http import HTTPStatus
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

import httpx
import jwt
import pytest
import respx
from fastapi.testclient import TestClient
from gateway.idp import IdentityProviderError
from gateway.settings import Settings

from tests.conftest import (
    CUSTODY_KEY_B64,
    CUSTODY_KEY_ID,
    IDP_LIFESPAN_SECONDS,
    LOOPBACK_REDIRECT_URI,
    PRE_REGISTERED_CLIENT_ID,
    TOOLSET_NAME,
    assert_hardening_headers,
    make_client,
    runtime_of,
)
from tests.test_federation import (
    CORE_LISTING_URL,
    HARNESS_STATE,
    HARNESS_VERIFIER,
    ORIGIN,
    PROVIDER_REFRESH_TOKEN,
    RESOURCE,
    SUBJECT,
    Idp,
    authorize_params,
    toolset_projection,
)

ISSUER = {
    "a": "https://idp-a.example.test/realms/a",
    "b": "https://idp-b.example.test/b",
}


def endpoints(pid: str) -> dict[str, str]:
    host = f"https://idp-{pid}.example.test"
    return {
        "authorization_endpoint": f"{host}/auth",
        "token_endpoint": f"{host}/token",
        "jwks_uri": f"{host}/jwks",
    }


def provider_entry(tmp_path: Path, pid: str, **extra: object) -> dict[str, object]:
    secret = tmp_path / f"secret-{pid}"
    secret.write_text("a-test-client-secret\n", encoding="utf-8")
    return {
        "id": pid,
        "issuer": ISSUER[pid],
        "client_id": f"gateway-{pid}",
        "client_secret_file": str(secret),
        "sso_session_max_seconds": IDP_LIFESPAN_SECONDS,
        "display_name": f"Provider {pid.upper()}",
        **endpoints(pid),
        **extra,
    }


def multi_settings(tmp_path: Path, **per_provider: dict[str, object]) -> Settings:
    providers = [
        provider_entry(tmp_path, pid, **per_provider.get(pid, {})) for pid in ("a", "b")
    ]
    path = tmp_path / "providers.json"
    path.write_text(json.dumps({"providers": providers}), encoding="utf-8")
    return Settings(
        _env_file=None,
        idp_providers_file=str(path),
        roles_source_path="roles",
        gateway_custody_keys={CUSTODY_KEY_ID: CUSTODY_KEY_B64},
        dcr_store_path=str(tmp_path / "store.json"),
        toolsets={TOOLSET_NAME: {}},
        pre_registered_clients={
            PRE_REGISTERED_CLIENT_ID: {
                "redirect_uris": [LOOPBACK_REDIRECT_URI],
                "client_name": "A pre-registered harness",
            }
        },
    )


def token_from(idp: Idp, pid: str, **overrides: Any) -> str:
    return idp.token(iss=ISSUER[pid], **overrides)


@contextmanager
def two_provider_gateway(
    private_key_pem: str,
    tmp_path: Path,
    approved: tuple[str, ...] = (SUBJECT,),
    **per_provider: dict[str, object],
) -> Iterator[tuple[TestClient, respx.MockRouter, dict[str, Idp]]]:
    idps = {"a": Idp(), "b": Idp()}
    settings = multi_settings(tmp_path, **per_provider)
    with respx.mock(assert_all_called=False) as router:
        for pid, idp in idps.items():
            urls = endpoints(pid)
            router.get(urls["jwks_uri"]).mock(
                return_value=httpx.Response(200, json=idp.jwks)
            )
            router.post(urls["token_endpoint"]).mock(
                return_value=httpx.Response(
                    200,
                    json={
                        "access_token": token_from(idp, pid),
                        "refresh_token": PROVIDER_REFRESH_TOKEN,
                        "token_type": "Bearer",
                    },
                )
            )
        router.get(CORE_LISTING_URL).mock(
            return_value=httpx.Response(
                200, json=toolset_projection(user_level_auth_status="SIGNED_IN")
            )
        )
        with make_client(settings, private_key_pem) as client:
            for subject in approved:
                runtime_of(client).approved_clients.approve(
                    subject, PRE_REGISTERED_CLIENT_ID
                )
            yield client, router, idps


def authorize(client: TestClient, **overrides: str) -> httpx.Response:
    response: httpx.Response = client.get(
        "/dial/authorize", params=authorize_params(**overrides)
    )
    return response


def flow_id_of(location: str) -> str:
    return parse_qs(urlparse(location).query)["state"][0]


def redeem(client: TestClient, location: str) -> dict[str, Any]:
    code = parse_qs(urlparse(location).query)["code"][0]
    response = client.post(
        "/dial/token",
        data={
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": LOOPBACK_REDIRECT_URI,
            "client_id": PRE_REGISTERED_CLIENT_ID,
            "code_verifier": HARNESS_VERIFIER,
            "resource": RESOURCE,
        },
    )
    assert response.status_code == HTTPStatus.OK, response.text
    body: dict[str, Any] = response.json()
    return body


def sign_in_through(client: TestClient, pid: str) -> dict[str, Any]:
    response = authorize(client, idp=pid)
    assert response.status_code == HTTPStatus.FOUND
    assert response.headers["location"].startswith(
        endpoints(pid)["authorization_endpoint"]
    )
    callback = client.get(
        "/dial/callback/idp",
        params={"state": flow_id_of(response.headers["location"]), "code": "c"},
    )
    assert callback.status_code == HTTPStatus.FOUND, callback.text
    return redeem(client, callback.headers["location"])


def claims_of(token: str) -> dict[str, Any]:
    payload: dict[str, Any] = jwt.decode(token, options={"verify_signature": False})
    return payload


# ----------------------------------------------------------------------- selection


def test_a_hint_selects_the_provider_and_binds_the_flow(
    private_key_pem: str, tmp_path: Path
) -> None:
    with two_provider_gateway(private_key_pem, tmp_path) as (client, _, _):
        response = authorize(client, idp="b")
        flow = runtime_of(client).flows.get(flow_id_of(response.headers["location"]))

    assert response.status_code == HTTPStatus.FOUND
    assert response.headers["location"].startswith(
        endpoints("b")["authorization_endpoint"]
    )
    assert "client_id=gateway-b" in response.headers["location"]
    assert flow is not None
    assert flow.provider_id == "b"


@pytest.mark.parametrize("bad", ["c", "https://idp-a.example.test", "A", "default"])
def test_an_unknown_hint_is_refused_with_no_fallback(
    private_key_pem: str, tmp_path: Path, bad: str
) -> None:
    with two_provider_gateway(private_key_pem, tmp_path) as (client, router, _):
        response = authorize(client, idp=bad)
        live = runtime_of(client).flows.live_count()
        provider_calls = [c for c in router.calls if "idp-" in str(c.request.url)]

    assert response.status_code == HTTPStatus.FOUND
    location = response.headers["location"]
    assert location.startswith(LOOPBACK_REDIRECT_URI)
    assert parse_qs(urlparse(location).query)["error"] == ["invalid_request"]
    assert parse_qs(urlparse(location).query)["state"] == [HARNESS_STATE]
    assert live == 0
    assert provider_calls == []


# ------------------------------------------------------------------------ chooser


def test_without_a_hint_several_providers_get_a_chooser(
    private_key_pem: str, tmp_path: Path
) -> None:
    with two_provider_gateway(private_key_pem, tmp_path) as (client, _, _):
        response = authorize(client)
        live = runtime_of(client).flows.live_count()

    assert response.status_code == HTTPStatus.OK
    assert "Provider A" in response.text
    assert "Provider B" in response.text
    assert_hardening_headers(response)
    assert live == 1


def test_the_chooser_reflects_nothing_from_the_request(
    private_key_pem: str, tmp_path: Path
) -> None:
    with two_provider_gateway(private_key_pem, tmp_path) as (client, _, _):
        response = authorize(client, state="<script>alert(1)</script>")
        extra = client.get(
            "/dial/authorize",
            params={**authorize_params(), "evil": "reflect-me-please"},
        )

    assert "<script>" not in response.text
    assert "reflect-me-please" not in extra.text
    assert HARNESS_STATE not in extra.text


def test_the_chooser_carries_no_script_and_forbids_framing(
    private_key_pem: str, tmp_path: Path
) -> None:
    with two_provider_gateway(private_key_pem, tmp_path) as (client, _, _):
        response = authorize(client)

    assert "<script" not in response.text
    assert "<form" not in response.text
    assert "frame-ancestors 'none'" in response.headers["content-security-policy"]
    assert response.headers["x-frame-options"] == "DENY"


def choice_links(page: str) -> dict[str, str]:
    found = re.findall(r'<a href="([^"]+)">([^<]+)</a>', page)
    return {label: href.replace("&amp;", "&") for href, label in found}


def test_a_choice_binds_the_flow_once_and_continues_to_that_provider(
    private_key_pem: str, tmp_path: Path
) -> None:
    with two_provider_gateway(private_key_pem, tmp_path) as (client, _, _):
        links = choice_links(authorize(client).text)
        first = client.get(links["Provider A"])
        again = client.get(links["Provider B"])

    assert first.status_code == HTTPStatus.FOUND
    assert first.headers["location"].startswith(
        endpoints("a")["authorization_endpoint"]
    )
    assert (
        again.status_code == HTTPStatus.BAD_REQUEST or "expired" in again.text.lower()
    )


def test_a_choice_naming_an_unknown_provider_is_refused(
    private_key_pem: str, tmp_path: Path
) -> None:
    with two_provider_gateway(private_key_pem, tmp_path) as (client, _, _):
        link = choice_links(authorize(client).text)["Provider A"]
        response = client.get(link.replace("idp=a", "idp=zzz"))
        flow = next(iter(runtime_of(client).flows._flows.values()))

    assert response.status_code == HTTPStatus.BAD_REQUEST
    assert flow.provider_id is None


# ------------------------------------------------------------------------- binding


def test_a_token_from_the_other_provider_never_completes_the_sign_in(
    private_key_pem: str, tmp_path: Path
) -> None:
    with two_provider_gateway(private_key_pem, tmp_path) as (client, router, idps):
        flow_id = flow_id_of(authorize(client, idp="a").headers["location"])
        # Provider A's token endpoint answers with a token provider B signed and issued.
        router.post(endpoints("a")["token_endpoint"]).mock(
            return_value=httpx.Response(
                200,
                json={
                    "access_token": token_from(idps["b"], "b"),
                    "refresh_token": PROVIDER_REFRESH_TOKEN,
                    "token_type": "Bearer",
                },
            )
        )
        response = client.get(
            "/dial/callback/idp", params={"state": flow_id, "code": "c"}
        )
        record = runtime_of(client).flows.get(flow_id)

    assert response.status_code == HTTPStatus.BAD_REQUEST
    assert record is not None
    assert record.identity_claims is None


def test_the_provider_survives_into_the_refresh_token_and_the_refresh_goes_there(
    private_key_pem: str, tmp_path: Path
) -> None:
    with two_provider_gateway(private_key_pem, tmp_path) as (client, router, _):
        tokens = sign_in_through(client, "b")
        assert claims_of(tokens["refresh_token"])["idp_id"] == "b"
        router.calls.clear()
        refreshed = client.post(
            "/dial/token",
            data={
                "grant_type": "refresh_token",
                "refresh_token": tokens["refresh_token"],
                "client_id": PRE_REGISTERED_CLIENT_ID,
                "resource": RESOURCE,
            },
        )
        hosts = {c.request.url.host for c in router.calls}

    assert refreshed.status_code == HTTPStatus.OK, refreshed.text
    assert "idp-b.example.test" in hosts
    assert "idp-a.example.test" not in hosts


def test_a_refresh_bound_to_a_removed_provider_is_refused(
    private_key_pem: str, tmp_path: Path
) -> None:
    with two_provider_gateway(private_key_pem, tmp_path) as (client, router, _):
        tokens = sign_in_through(client, "b")
        registry = runtime_of(client).providers
        del registry._clients["b"]
        router.calls.clear()
        refreshed = client.post(
            "/dial/token",
            data={
                "grant_type": "refresh_token",
                "refresh_token": tokens["refresh_token"],
                "client_id": PRE_REGISTERED_CLIENT_ID,
                "resource": RESOURCE,
            },
        )
        provider_calls = [c for c in router.calls if "idp-" in str(c.request.url)]

    assert refreshed.status_code == HTTPStatus.BAD_REQUEST
    assert refreshed.json()["error"] == "invalid_grant"
    assert provider_calls == []


def test_a_disabled_provider_is_neither_offered_nor_accepted(
    private_key_pem: str, tmp_path: Path
) -> None:
    with two_provider_gateway(private_key_pem, tmp_path, b={"enabled": False}) as (
        client,
        _,
        _,
    ):
        refused = authorize(client, idp="b")
        runtime_ids = runtime_of(client).providers.ids

    assert runtime_ids == ("a",)
    assert parse_qs(urlparse(refused.headers["location"]).query)["error"] == [
        "invalid_request"
    ]


# --------------------------------------------------------------------------- subject


def test_the_subject_is_copied_bare_by_default(
    private_key_pem: str, tmp_path: Path
) -> None:
    with two_provider_gateway(private_key_pem, tmp_path) as (client, _, _):
        tokens = sign_in_through(client, "a")

    assert claims_of(tokens["access_token"])["sub"] == SUBJECT
    assert claims_of(tokens["refresh_token"])["sub"] == SUBJECT


def test_an_opt_in_prefix_applies_at_sign_in_and_at_refresh(
    private_key_pem: str, tmp_path: Path
) -> None:
    with two_provider_gateway(
        private_key_pem, tmp_path, approved=(f"b:{SUBJECT}",), b={"sub_prefix": "b:"}
    ) as (client, _, _):
        tokens = sign_in_through(client, "b")
        refreshed = client.post(
            "/dial/token",
            data={
                "grant_type": "refresh_token",
                "refresh_token": tokens["refresh_token"],
                "client_id": PRE_REGISTERED_CLIENT_ID,
                "resource": RESOURCE,
            },
        ).json()

    assert claims_of(tokens["access_token"])["sub"] == f"b:{SUBJECT}"
    assert claims_of(tokens["refresh_token"])["sub"] == f"b:{SUBJECT}"
    assert claims_of(refreshed["access_token"])["sub"] == f"b:{SUBJECT}"


def test_the_same_person_through_two_providers_is_two_subjects_when_prefixed(
    private_key_pem: str, tmp_path: Path
) -> None:
    with two_provider_gateway(
        private_key_pem,
        tmp_path,
        approved=(f"a:{SUBJECT}", f"b:{SUBJECT}"),
        a={"sub_prefix": "a:"},
        b={"sub_prefix": "b:"},
    ) as (client, _, _):
        via_a = sign_in_through(client, "a")
        via_b = sign_in_through(client, "b")

    assert (
        claims_of(via_a["access_token"])["sub"]
        != claims_of(via_b["access_token"])["sub"]
    )


def callback_for(client: TestClient, pid: str) -> httpx.Response:
    location = authorize(client, idp=pid).headers["location"]
    response: httpx.Response = client.get(
        "/dial/callback/idp", params={"state": flow_id_of(location), "code": "c"}
    )
    return response


def test_an_approval_is_keyed_on_the_subject_the_gateway_mints(
    private_key_pem: str, tmp_path: Path
) -> None:
    """Core sees `b:<sub>` and `<sub>` as two users, so an approval recorded for the bare
    `<sub>` (another provider's user, or a gateway-only one) must not pass the consent
    checkpoint for the prefixed identity."""
    with two_provider_gateway(
        private_key_pem, tmp_path, approved=(SUBJECT,), b={"sub_prefix": "b:"}
    ) as (client, _, _):
        response = callback_for(client, "b")

    assert response.status_code == HTTPStatus.OK
    assert "/dial/consent" in response.text


def test_an_approval_for_the_minted_subject_passes_the_checkpoint(
    private_key_pem: str, tmp_path: Path
) -> None:
    with two_provider_gateway(
        private_key_pem, tmp_path, approved=(f"b:{SUBJECT}",), b={"sub_prefix": "b:"}
    ) as (client, _, _):
        response = callback_for(client, "b")

    assert response.status_code == HTTPStatus.FOUND
    assert response.headers["location"].startswith(LOOPBACK_REDIRECT_URI)


def test_each_provider_reads_roles_at_its_own_path(
    private_key_pem: str, tmp_path: Path
) -> None:
    """Provider A's roles live at `entitlements`; the deployment-wide path (`roles`) holds
    a different, broader set in the same token. The minted token carries A's own path."""
    with two_provider_gateway(
        private_key_pem, tmp_path, a={"roles_source_path": "entitlements"}
    ) as (client, router, idps):
        router.post(endpoints("a")["token_endpoint"]).mock(
            return_value=httpx.Response(
                200,
                json={
                    "access_token": token_from(
                        idps["a"],
                        "a",
                        roles=["admin"],
                        entitlements=["viewer"],
                    ),
                    "refresh_token": PROVIDER_REFRESH_TOKEN,
                    "token_type": "Bearer",
                },
            )
        )
        tokens = sign_in_through(client, "a")
        refreshed = client.post(
            "/dial/token",
            data={
                "grant_type": "refresh_token",
                "refresh_token": tokens["refresh_token"],
                "client_id": PRE_REGISTERED_CLIENT_ID,
                "resource": RESOURCE,
            },
        ).json()

    assert claims_of(tokens["access_token"])["roles"] == ["viewer"]
    assert claims_of(refreshed["access_token"])["roles"] == ["viewer"]


def test_origin_is_the_gateways_own() -> None:
    # Guards the shared constants these tests import: a drift in the origin they assume
    # would make every redirect assertion above vacuous.
    assert ORIGIN == "http://localhost:8090"


def test_a_bare_providers_subject_that_mimics_a_prefixed_identity_mints_nothing(
    private_key_pem: str, tmp_path: Path
) -> None:
    """Provider A has no prefix; provider B prefixes with `b:`. A user at A whose `sub` is
    `b:<x>` would otherwise mint exactly B's identity for `<x>`."""
    with two_provider_gateway(
        private_key_pem, tmp_path, approved=("b:victim",), b={"sub_prefix": "b:"}
    ) as (client, router, idps):
        router.post(endpoints("a")["token_endpoint"]).mock(
            return_value=httpx.Response(
                200,
                json={
                    "access_token": token_from(idps["a"], "a", sub="b:victim"),
                    "refresh_token": PROVIDER_REFRESH_TOKEN,
                    "token_type": "Bearer",
                },
            )
        )
        response = callback_for(client, "a")

    assert response.status_code == HTTPStatus.BAD_REQUEST
    assert "code=" not in response.headers.get("location", "")


def audit_events(caplog: pytest.LogCaptureFixture) -> list[dict[str, Any]]:
    return [
        json.loads(r.getMessage())
        for r in caplog.records
        if r.name == "gateway.audit" and r.getMessage().startswith("{")
    ]


def test_the_chooser_binding_and_its_refusals_are_audited(
    private_key_pem: str, tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level("INFO", logger="gateway.audit")
    with two_provider_gateway(private_key_pem, tmp_path) as (client, _, _):
        links = choice_links(authorize(client).text)
        client.get(links["Provider A"].replace("idp=a", "idp=zzz"))
        client.get(links["Provider A"])
        client.get(links["Provider B"])

    events = audit_events(caplog)
    chosen = [e for e in events if e["event"] == "idp_chosen"]
    refused = [e for e in events if e["event"] == "idp_choice_refused"]
    assert [e["idp"] for e in chosen] == ["a"]
    assert [e["reason"] for e in refused] == ["unknown_idp", "no_open_flow"]
    assert "zzz" not in json.dumps(events)


def test_a_chooser_choice_whose_leg_cannot_start_leaves_the_flow_unbound(
    private_key_pem: str, tmp_path: Path
) -> None:
    with two_provider_gateway(private_key_pem, tmp_path) as (client, _, _):
        link = choice_links(authorize(client).text)["Provider A"]
        flows = runtime_of(client).flows
        flow = next(iter(flows._flows.values()))
        provider = runtime_of(client).providers.client("a")
        assert provider is not None

        async def broken(**_: object) -> str:
            raise IdentityProviderError("unreachable")

        provider.authorization_url = broken  # type: ignore[method-assign]
        failed = client.get(link)

    assert failed.status_code >= HTTPStatus.BAD_REQUEST
    assert flow.provider_id is None
