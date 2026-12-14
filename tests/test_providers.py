"""The provider registry: the legacy default, the providers file, and its refusals."""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest
from gateway.providers import (
    DEFAULT_PROVIDER_ID,
    ProviderConfigError,
    ProviderRegistry,
    SubjectCollisionError,
)
from gateway.settings import Settings
from pydantic import ValidationError

from tests.conftest import (
    CUSTODY_KEY_B64,
    CUSTODY_KEY_ID,
    IDP_LIFESPAN_SECONDS,
    make_settings,
)

ISSUER_A = "https://idp-a.example.com/realms/a"
ISSUER_B = "https://idp-b.example.com/realms/b"


def write_secret(tmp_path: Path, name: str = "secret", value: str = "s3cret\n") -> str:
    path = tmp_path / name
    path.write_text(value, encoding="utf-8")
    return str(path)


def entry(tmp_path: Path, pid: str, issuer: str, **extra: object) -> dict[str, object]:
    return {
        "id": pid,
        "issuer": issuer,
        "client_id": f"client-{pid}",
        "client_secret_file": write_secret(tmp_path, f"secret-{abs(hash(pid))}"),
        "sso_session_max_seconds": IDP_LIFESPAN_SECONDS,
        **extra,
    }


def providers_settings(
    tmp_path: Path, providers: list[dict[str, object]], **more: object
) -> Settings:
    path = tmp_path / "providers.json"
    path.write_text(json.dumps({"providers": providers}), encoding="utf-8")
    return make_settings(
        idp_providers_file=str(path),
        idp_issuer="https://idp.example.com/",
        **more,
    )


def settings_without_legacy(
    tmp_path: Path, providers: list[dict[str, object]]
) -> Settings:
    """Settings in providers-file mode: none of the single-provider values are set."""

    path = tmp_path / "providers.json"
    path.write_text(json.dumps({"providers": providers}), encoding="utf-8")
    return Settings(
        _env_file=None,
        idp_providers_file=str(path),
        roles_source_path="roles",
        gateway_custody_keys={CUSTODY_KEY_ID: CUSTODY_KEY_B64},
    )


def test_legacy_settings_define_one_default_provider() -> None:
    registry = ProviderRegistry.from_settings(make_settings())

    assert registry.ids == (DEFAULT_PROVIDER_ID,)
    assert registry.is_single
    assert registry.client(DEFAULT_PROVIDER_ID) is not None


def test_a_providers_file_defines_several_providers(tmp_path: Path) -> None:
    settings = settings_without_legacy(
        tmp_path,
        [
            entry(tmp_path, "a", ISSUER_A, display_name="Workforce"),
            entry(tmp_path, "b", ISSUER_B),
        ],
    )

    registry = ProviderRegistry.from_settings(settings)

    assert registry.ids == ("a", "b")
    assert not registry.is_single
    assert registry.config("a").label == "Workforce"  # type: ignore[union-attr]
    assert registry.config("b").label == "b"  # type: ignore[union-attr]
    assert registry.client("a").issuer == ISSUER_A  # type: ignore[union-attr]
    assert registry.client("b").issuer == ISSUER_B  # type: ignore[union-attr]
    assert registry.client("nope") is None


def test_each_provider_client_carries_its_own_secret_and_pkce(tmp_path: Path) -> None:
    settings = settings_without_legacy(
        tmp_path,
        [
            entry(tmp_path, "a", ISSUER_A),
            entry(tmp_path, "b", ISSUER_B, pkce_enabled=False),
        ],
    )

    registry = ProviderRegistry.from_settings(settings)

    assert registry.client("a").client_id == "client-a"  # type: ignore[union-attr]
    assert registry.client("b").client_id == "client-b"  # type: ignore[union-attr]
    assert registry.client("a")._settings.idp_pkce_enabled is True  # type: ignore[union-attr]
    assert registry.client("b")._settings.idp_pkce_enabled is False  # type: ignore[union-attr]


def test_both_spellings_are_refused(tmp_path: Path) -> None:
    with pytest.raises(ValidationError) as excinfo:
        providers_settings(tmp_path, [entry(tmp_path, "a", ISSUER_A)])

    assert "idp_providers_file" in str(excinfo.value)
    assert "idp_issuer" in str(excinfo.value)


def test_duplicate_ids_are_refused(tmp_path: Path) -> None:
    settings = settings_without_legacy(
        tmp_path,
        [entry(tmp_path, "a", ISSUER_A), entry(tmp_path, "a", ISSUER_B)],
    )

    with pytest.raises(ProviderConfigError, match="duplicate"):
        ProviderRegistry.from_settings(settings)


def test_duplicate_issuers_are_refused(tmp_path: Path) -> None:
    settings = settings_without_legacy(
        tmp_path,
        [entry(tmp_path, "a", ISSUER_A), entry(tmp_path, "b", ISSUER_A + "/")],
    )

    with pytest.raises(ProviderConfigError, match="issuer"):
        ProviderRegistry.from_settings(settings)


def test_an_inline_secret_is_refused_without_echoing_it(tmp_path: Path) -> None:
    bad = entry(tmp_path, "a", ISSUER_A, client_secret="do-not-print-this")
    settings = settings_without_legacy(tmp_path, [bad])

    with pytest.raises(ProviderConfigError) as excinfo:
        ProviderRegistry.from_settings(settings)

    assert "do-not-print-this" not in str(excinfo.value)
    assert "client_secret" in str(excinfo.value)


@pytest.mark.parametrize("bad_id", ["", "Has Space", "UPPER", "https://x", "a" * 40])
def test_an_id_that_could_pass_for_a_url_or_overflow_is_refused(
    tmp_path: Path, bad_id: str
) -> None:
    settings = settings_without_legacy(tmp_path, [entry(tmp_path, bad_id, ISSUER_A)])

    with pytest.raises(ProviderConfigError):
        ProviderRegistry.from_settings(settings)


def test_a_missing_or_blank_secret_file_is_refused(tmp_path: Path) -> None:
    missing = entry(tmp_path, "a", ISSUER_A, client_secret_file=str(tmp_path / "nope"))
    with pytest.raises(ProviderConfigError, match="cannot be read"):
        ProviderRegistry.from_settings(settings_without_legacy(tmp_path, [missing]))

    blank = entry(
        tmp_path,
        "b",
        ISSUER_B,
        client_secret_file=write_secret(tmp_path, "blank", "\n"),
    )
    with pytest.raises(ProviderConfigError, match="blank"):
        ProviderRegistry.from_settings(settings_without_legacy(tmp_path, [blank]))


def test_a_partial_direct_endpoint_set_is_refused(tmp_path: Path) -> None:
    partial = entry(
        tmp_path, "a", ISSUER_A, token_endpoint="https://idp-a.example.com/token"
    )

    with pytest.raises(ProviderConfigError, match="partial"):
        ProviderRegistry.from_settings(settings_without_legacy(tmp_path, [partial]))


def test_a_refresh_window_beyond_the_provider_bound_is_refused(tmp_path: Path) -> None:
    short = entry(tmp_path, "a", ISSUER_A, sso_session_max_seconds=60)

    with pytest.raises(ProviderConfigError, match="sso_session_max_seconds"):
        ProviderRegistry.from_settings(settings_without_legacy(tmp_path, [short]))


def test_a_plain_http_issuer_needs_an_owned_backchannel(tmp_path: Path) -> None:
    plain = entry(tmp_path, "a", "http://idp.internal/realms/a")

    with pytest.raises(ProviderConfigError, match="plain http"):
        ProviderRegistry.from_settings(settings_without_legacy(tmp_path, [plain]))


def test_an_unreadable_or_malformed_file_is_refused(tmp_path: Path) -> None:

    bad = tmp_path / "bad.json"
    bad.write_text("{not json", encoding="utf-8")
    settings = Settings(
        _env_file=None,
        idp_providers_file=str(bad),
        roles_source_path="roles",
        gateway_custody_keys={CUSTODY_KEY_ID: CUSTODY_KEY_B64},
    )

    with pytest.raises(ProviderConfigError, match="not valid JSON"):
        ProviderRegistry.from_settings(settings)


@pytest.mark.parametrize("bad", ["", "has space", "x" * 40, "a/b", "<b>"])
def test_a_prefix_outside_the_narrow_alphabet_is_refused(
    tmp_path: Path, bad: str
) -> None:
    config = entry(tmp_path, "a", ISSUER_A, sub_prefix=bad)

    with pytest.raises(ProviderConfigError):
        ProviderRegistry.from_settings(settings_without_legacy(tmp_path, [config]))


@pytest.mark.parametrize(
    ("first", "second"), [("a:", "a:"), ("a:", "a:b:"), ("x", "xy")]
)
def test_prefixes_must_be_distinct_and_none_may_start_another(
    tmp_path: Path, first: str, second: str
) -> None:
    settings = settings_without_legacy(
        tmp_path,
        [
            entry(tmp_path, "a", ISSUER_A, sub_prefix=first),
            entry(tmp_path, "b", ISSUER_B, sub_prefix=second),
        ],
    )

    with pytest.raises(ProviderConfigError, match="prefix"):
        ProviderRegistry.from_settings(settings)


def test_a_bare_provider_cannot_assert_a_subject_that_starts_with_a_prefix(
    tmp_path: Path,
) -> None:
    settings = settings_without_legacy(
        tmp_path,
        [
            entry(tmp_path, "a", ISSUER_A),
            entry(tmp_path, "b", ISSUER_B, sub_prefix="b:"),
        ],
    )
    registry = ProviderRegistry.from_settings(settings)

    assert registry.subject_for("a", "123") == "123"
    assert registry.subject_for("b", "123") == "b:123"
    with pytest.raises(SubjectCollisionError):
        registry.subject_for("a", "b:123")


@pytest.mark.parametrize(
    "spelling",
    [
        "HTTPS://IDP-B.EXAMPLE.COM/realms/b",
        "https://idp-b.example.com:443/realms/b/",
        "https://idp-b.example.com/realms/b//",
        "https://idp-b.example.com./realms/b",
        "https://idp-b.example.com/realms/%62",
    ],
)
def test_duplicate_issuers_are_found_across_spellings(
    tmp_path: Path, spelling: str
) -> None:
    settings = settings_without_legacy(
        tmp_path,
        [entry(tmp_path, "a", ISSUER_B), entry(tmp_path, "b", spelling)],
    )

    with pytest.raises(ProviderConfigError, match="issuer"):
        ProviderRegistry.from_settings(settings)


# ----------------------------------------------------------- entries from the environment


def env_secret(tmp_path: Path, pid: str) -> str:
    return write_secret(tmp_path, f"env-secret-{pid}")


def env_settings(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, **init: object
) -> Settings:
    """Settings built from the process environment alone, with the env file switched off."""
    return Settings(
        _env_file=None,
        roles_source_path="roles",
        gateway_custody_keys={CUSTODY_KEY_ID: CUSTODY_KEY_B64},
        **init,  # type: ignore[arg-type]
    )


def clear_idp_env(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in list(os.environ):
        if name.upper().startswith("IDP_"):
            monkeypatch.delenv(name)


def set_provider_env(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, pid: str, issuer: str, **more: str
) -> None:
    prefix = f"IDP_PROVIDERS_{pid.upper()}_"
    monkeypatch.setenv(prefix + "ISSUER", issuer)
    monkeypatch.setenv(prefix + "CLIENT_ID", f"client-{pid}")
    monkeypatch.setenv(prefix + "CLIENT_SECRET_FILE", env_secret(tmp_path, pid))
    monkeypatch.setenv(prefix + "SSO_SESSION_MAX_SECONDS", str(IDP_LIFESPAN_SECONDS))
    for field, value in more.items():
        monkeypatch.setenv(prefix + field.upper(), value)


def test_providers_come_from_nested_environment_variables(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    for name in list(os.environ):
        if name.upper().startswith("IDP_"):
            monkeypatch.delenv(name)
    set_provider_env(monkeypatch, tmp_path, "zeta", ISSUER_B, PKCE_ENABLED="false")
    set_provider_env(monkeypatch, tmp_path, "alpha", ISSUER_A, DISPLAY_NAME="First")

    registry = ProviderRegistry.from_settings(env_settings(tmp_path, monkeypatch))

    assert registry.ids == ("alpha", "zeta")
    assert registry.config("alpha").label == "First"  # type: ignore[union-attr]
    assert registry.client("zeta")._settings.idp_pkce_enabled is False  # type: ignore[union-attr]
    assert registry.client("alpha").client_id == "client-alpha"  # type: ignore[union-attr]


def test_providers_come_from_one_inline_json_variable(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    clear_idp_env(monkeypatch)
    monkeypatch.setenv(
        "IDP_PROVIDERS",
        json.dumps(
            {
                "a": {
                    "issuer": ISSUER_A,
                    "client_id": "client-a",
                    "client_secret_file": env_secret(tmp_path, "a"),
                    "sso_session_max_seconds": IDP_LIFESPAN_SECONDS,
                }
            }
        ),
    )

    registry = ProviderRegistry.from_settings(env_settings(tmp_path, monkeypatch))

    assert registry.ids == ("a",)


def test_the_environment_wins_over_the_env_file_and_both_contribute(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    secret_a, secret_b = env_secret(tmp_path, "a"), env_secret(tmp_path, "b")
    env_file = tmp_path / "providers.env"
    env_file.write_text(
        "\n".join(
            [
                "IDP_PROVIDERS=",
                f"IDP_PROVIDERS_A_ISSUER={ISSUER_A}",
                "IDP_PROVIDERS_A_CLIENT_ID=from-file",
                f"IDP_PROVIDERS_A_CLIENT_SECRET_FILE={secret_a}",
                f"IDP_PROVIDERS_A_SSO_SESSION_MAX_SECONDS={IDP_LIFESPAN_SECONDS}",
                f"IDP_PROVIDERS_B_ISSUER={ISSUER_B}",
                "IDP_PROVIDERS_B_CLIENT_ID=b-client",
                f"IDP_PROVIDERS_B_CLIENT_SECRET_FILE={secret_b}",
                f"IDP_PROVIDERS_B_SSO_SESSION_MAX_SECONDS={IDP_LIFESPAN_SECONDS}",
            ]
        ),
        encoding="utf-8",
    )
    for name in list(os.environ):
        if name.upper().startswith("IDP_"):
            monkeypatch.delenv(name)
    monkeypatch.setenv("IDP_PROVIDERS_A_CLIENT_ID", "from-environment")

    settings = Settings(
        _env_file=str(env_file),
        roles_source_path="roles",
        gateway_custody_keys={CUSTODY_KEY_ID: CUSTODY_KEY_B64},
    )
    registry = ProviderRegistry.from_settings(settings)

    assert registry.ids == ("a", "b")
    assert registry.client("a").client_id == "from-environment"  # type: ignore[union-attr]
    assert registry.client("b").client_id == "b-client"  # type: ignore[union-attr]


def test_a_blank_inline_variable_is_unset(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    clear_idp_env(monkeypatch)
    monkeypatch.setenv("IDP_PROVIDERS", "")
    monkeypatch.setenv("IDP_SSO_SESSION_MAX_SECONDS", str(IDP_LIFESPAN_SECONDS))
    monkeypatch.setenv("IDP_CLIENT_SECRET", "legacy-secret")

    registry = ProviderRegistry.from_settings(env_settings_legacy(monkeypatch))

    assert registry.ids == (DEFAULT_PROVIDER_ID,)


def env_settings_legacy(monkeypatch: pytest.MonkeyPatch) -> Settings:
    return Settings(
        _env_file=None,
        roles_source_path="roles",
        gateway_custody_keys={CUSTODY_KEY_ID: CUSTODY_KEY_B64},
    )


def test_environment_entries_and_a_file_are_not_mixed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    clear_idp_env(monkeypatch)
    set_provider_env(monkeypatch, tmp_path, "a", ISSUER_A)
    path = tmp_path / "providers.json"
    path.write_text(json.dumps({"providers": []}), encoding="utf-8")

    with pytest.raises(ValidationError, match="exactly one source"):
        env_settings(tmp_path, monkeypatch, idp_providers_file=str(path))


def test_environment_entries_and_the_single_provider_settings_are_not_mixed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    for name in list(os.environ):
        if name.upper().startswith("IDP_"):
            monkeypatch.delenv(name)
    set_provider_env(monkeypatch, tmp_path, "a", ISSUER_A)
    monkeypatch.setenv("IDP_ISSUER", "https://legacy.example.com/")

    with pytest.raises(ValidationError, match="idp_issuer"):
        Settings(
            _env_file=None,
            roles_source_path="roles",
            gateway_custody_keys={CUSTODY_KEY_ID: CUSTODY_KEY_B64},
        )


@pytest.mark.parametrize(
    "name", ["IDP_PROVIDERS_A", "IDP_PROVIDERS_CLIENT_ID", "IDP_PROVIDERS_A_UNKNOWN"]
)
def test_a_malformed_variable_name_is_refused_by_name(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, name: str
) -> None:
    for existing in list(os.environ):
        if existing.upper().startswith("IDP_"):
            monkeypatch.delenv(existing)
    monkeypatch.setenv(name, "do-not-echo-this")

    with pytest.raises(Exception, match="IDP_PROVIDERS_<ID>_<FIELD>") as excinfo:
        Settings(
            _env_file=None,
            roles_source_path="roles",
            gateway_custody_keys={CUSTODY_KEY_ID: CUSTODY_KEY_B64},
        )
    assert "do-not-echo-this" not in str(excinfo.value)


def test_invalid_inline_json_is_refused_without_echoing_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    for existing in list(os.environ):
        if existing.upper().startswith("IDP_"):
            monkeypatch.delenv(existing)
    monkeypatch.setenv("IDP_PROVIDERS", "{not json do-not-echo")

    with pytest.raises(Exception, match="IDP_PROVIDERS is not valid JSON") as excinfo:
        Settings(
            _env_file=None,
            roles_source_path="roles",
            gateway_custody_keys={CUSTODY_KEY_ID: CUSTODY_KEY_B64},
        )
    assert "do-not-echo" not in str(excinfo.value)


def test_an_inline_secret_in_an_environment_entry_is_refused_by_name(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    for existing in list(os.environ):
        if existing.upper().startswith("IDP_"):
            monkeypatch.delenv(existing)
    set_provider_env(monkeypatch, tmp_path, "a", ISSUER_A, client_secret="do-not-echo")

    # `CLIENT_SECRET` is not a field name (there is no literal-secret field), so the
    # variable is refused by name at the source, before any value is read into an entry.
    with pytest.raises(ValueError, match="IDP_PROVIDERS_A_CLIENT_SECRET") as excinfo:
        env_settings(tmp_path, monkeypatch)

    assert "do-not-echo" not in str(excinfo.value)


def test_a_process_inline_value_beats_a_nested_value_in_the_env_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    secret = env_secret(tmp_path, "a")
    env_file = tmp_path / "providers.env"
    env_file.write_text(
        f"IDP_PROVIDERS_A_ISSUER={ISSUER_B}\nIDP_PROVIDERS_A_CLIENT_ID=from-file\n",
        encoding="utf-8",
    )
    clear_idp_env(monkeypatch)
    monkeypatch.setenv(
        "IDP_PROVIDERS",
        json.dumps(
            {
                "a": {
                    "issuer": ISSUER_A,
                    "client_secret_file": secret,
                    "sso_session_max_seconds": IDP_LIFESPAN_SECONDS,
                }
            }
        ),
    )

    settings = Settings(
        _env_file=str(env_file),
        roles_source_path="roles",
        gateway_custody_keys={CUSTODY_KEY_ID: CUSTODY_KEY_B64},
    )

    assert settings.idp_providers["a"]["issuer"] == ISSUER_A
    assert settings.idp_providers["a"]["client_id"] == "from-file"


def test_inline_ids_that_differ_only_in_case_are_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    clear_idp_env(monkeypatch)
    monkeypatch.setenv(
        "IDP_PROVIDERS",
        json.dumps({"Prod": {"issuer": ISSUER_A}, "prod": {"issuer": ISSUER_B}}),
    )

    with pytest.raises(ValueError, match="differ only in case"):
        Settings(
            _env_file=None,
            roles_source_path="roles",
            gateway_custody_keys={CUSTODY_KEY_ID: CUSTODY_KEY_B64},
        )


def test_a_disabled_providers_prefix_still_guards_the_subject_space(
    tmp_path: Path,
) -> None:
    settings = settings_without_legacy(
        tmp_path,
        [
            entry(tmp_path, "a", ISSUER_A, sub_prefix="corp:", enabled=False),
            entry(tmp_path, "b", ISSUER_B),
        ],
    )
    registry = ProviderRegistry.from_settings(settings)

    with pytest.raises(SubjectCollisionError):
        registry.subject_for("b", "corp:alice")


def _file_settings(tmp_path: Path, text: str) -> Settings:
    path = tmp_path / "providers.json"
    path.write_text(text, encoding="utf-8")
    return Settings(
        _env_file=None,
        idp_providers_file=str(path),
        roles_source_path="roles",
        gateway_custody_keys={CUSTODY_KEY_ID: CUSTODY_KEY_B64},
    )


def test_the_providers_file_may_key_its_entries_by_id(tmp_path: Path) -> None:
    members = {
        pid: {
            key: value
            for key, value in entry(tmp_path, pid, issuer).items()
            if key != "id"
        }
        for pid, issuer in (("zeta", ISSUER_A), ("alpha", ISSUER_B))
    }
    settings = _file_settings(tmp_path, json.dumps({"providers": members}))

    registry = ProviderRegistry.from_settings(settings)

    assert registry.ids == ("zeta", "alpha")  # the file's order, not alphabetical


def test_a_repeated_key_in_the_providers_file_is_refused(tmp_path: Path) -> None:
    text = '{"providers": {"a": {"issuer": "x"}, "a": {"issuer": "y"}}}'

    with pytest.raises(ProviderConfigError, match="repeated"):
        ProviderRegistry.from_settings(_file_settings(tmp_path, text))


def test_an_id_with_underscores_is_split_from_its_field_name(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    clear_idp_env(monkeypatch)
    set_provider_env(monkeypatch, tmp_path, "my_corp", ISSUER_A)
    monkeypatch.setenv("IDP_PROVIDERS_FILE", "")

    settings = Settings(
        _env_file=None,
        roles_source_path="roles",
        gateway_custody_keys={CUSTODY_KEY_ID: CUSTODY_KEY_B64},
    )

    assert list(settings.idp_providers) == ["my_corp"]
    assert ProviderRegistry.from_settings(settings).ids == ("my_corp",)


def test_an_out_of_range_issuer_port_is_refused_naming_the_provider(
    tmp_path: Path,
) -> None:
    settings = settings_without_legacy(
        tmp_path, [entry(tmp_path, "a", "https://idp-a.example.com:99999/realms/a")]
    )

    with pytest.raises(ProviderConfigError, match=r"'a'.*port"):
        ProviderRegistry.from_settings(settings)


def test_a_stray_provider_entries_variable_does_not_drop_the_providers(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    clear_idp_env(monkeypatch)
    set_provider_env(monkeypatch, tmp_path, "a", ISSUER_A)
    monkeypatch.setenv("IDP_PROVIDER_ENTRIES", "")

    settings = Settings(
        _env_file=None,
        roles_source_path="roles",
        gateway_custody_keys={CUSTODY_KEY_ID: CUSTODY_KEY_B64},
    )

    assert ProviderRegistry.from_settings(settings).ids == ("a",)
