"""The dtool identity commands."""

import json

import dtoolcore
import pytest
from click.testing import CliRunner

import dtool_identity_oidc
from dtool_identity_oidc import cli, public_jwk

from .conftest import CREATOR_ID, ORCID_ID, ORCID_ISSUER, orcid_token


def run(*args):
    return CliRunner().invoke(cli.identity, list(args))


def test_show_without_identity(dataset):
    result = run("show", dataset.uri)
    assert result.exit_code == 0
    assert "No creator identity" in result.output


@pytest.mark.parametrize("given", [
    ORCID_ID, CREATOR_ID, "http://orcid.org/" + ORCID_ID,
])
def test_set_orcid(dataset, given):
    result = run("set", dataset.uri, given)
    assert result.exit_code == 0, result.output
    creator = dtoolcore.DataSet.from_uri(dataset.uri).creator
    assert creator["creator_scheme"] == "orcid"
    assert creator["creator_id"] == CREATOR_ID

    result = run("show", dataset.uri)
    assert CREATOR_ID in result.output
    assert "this is a claim" in result.output

    result = run("show", "--json", dataset.uri)
    assert json.loads(result.output)["creator_id"] == CREATOR_ID


def test_set_rejects_wrong_check_digit(dataset):
    result = run("set", dataset.uri, "0000-0002-1825-0098")
    assert result.exit_code != 0
    assert "check digit" in result.output
    assert dtoolcore.DataSet.from_uri(dataset.uri).creator == {}


def test_orcid_checksum():
    assert cli.orcid_checksum_is_valid("0000-0002-1825-0097")
    assert cli.orcid_checksum_is_valid("0000-0002-1694-233X")
    assert not cli.orcid_checksum_is_valid("0000-0002-1694-2330")


def test_set_other_identity_needs_scheme(dataset):
    result = run("set", dataset.uri, "jane@example.org")
    assert result.exit_code != 0
    assert "--scheme" in result.output

    result = run("set", dataset.uri, "jane", "--scheme", "github")
    assert result.exit_code == 0, result.output
    creator = dtoolcore.DataSet.from_uri(dataset.uri).creator
    assert (creator["creator_scheme"], creator["creator_id"]) \
        == ("github", "jane")


def test_verify(dataset, provider_key, tmp_path):
    keys = tmp_path / "keys.json"
    keys.write_text(json.dumps(
        {"keys": [public_jwk(provider_key.public_key())]}))

    result = run("verify", dataset.uri, "--keys", str(keys))
    assert result.exit_code == 1
    assert "no creator identity" in result.output.lower()

    dataset.put_creator("orcid", CREATOR_ID)
    result = run("verify", dataset.uri, "--keys", str(keys))
    assert result.exit_code == 1
    assert "not been confirmed" in result.output

    token = orcid_token(provider_key, dataset.creator_confirmation_nonce())
    dataset.put_creator_confirmation(ORCID_ISSUER, token, 1765486400)
    result = run("verify", dataset.uri, "--keys", str(keys))
    assert result.exit_code == 0, result.output
    assert "Verified" in result.output
    assert "by https://orcid.org" in result.output

    # A confirmed identity is not replaced by accident.
    result = run("set", dataset.uri, "0000-0001-5109-3700")
    assert result.exit_code != 0
    assert "--replace-confirmed" in result.output
    result = run(
        "set", dataset.uri, "0000-0001-5109-3700", "--replace-confirmed")
    assert result.exit_code == 0, result.output
    result = run("verify", dataset.uri, "--keys", str(keys))
    assert result.exit_code == 1


def test_verify_fetches_keys(dataset, provider_key, monkeypatch):
    dataset.put_creator("orcid", CREATOR_ID)
    token = orcid_token(provider_key, dataset.creator_confirmation_nonce())
    dataset.put_creator_confirmation(ORCID_ISSUER, token, 1765486400)

    result = run("verify", dataset.uri)
    assert result.exit_code == 1
    assert "No public key" in result.output

    monkeypatch.setattr(
        dtool_identity_oidc, "fetch_keys",
        lambda issuer, use_cache=True: {
            "keys": [public_jwk(provider_key.public_key())]})
    result = run("verify", dataset.uri)
    assert result.exit_code == 0, result.output


def test_confirm_needs_a_dserver(dataset):
    dataset.put_creator("orcid", CREATOR_ID)
    result = run("confirm", dataset.uri)
    assert result.exit_code != 0
    assert "dserver" in result.output


def test_confirm_through_storage_broker(dataset, provider_key, monkeypatch):
    """The storage broker of a dserver asks the server to confirm."""
    from dtoolcore.storagebroker import DiskStorageBroker

    dataset.put_creator("orcid", CREATOR_ID)
    token = orcid_token(provider_key, dataset.creator_confirmation_nonce())
    requests = []

    def request_creator_confirmation(self, method=None):
        requests.append(method)
        if method == "server":
            dtoolcore.DataSet.from_uri(dataset.uri).put_creator_confirmation(
                "https://dserver.example.org", token, 1765486400)
            return {"status": "confirmed"}
        return {"confirmation_url": "https://dserver.example.org/confirm"}

    monkeypatch.setattr(
        DiskStorageBroker, "request_creator_confirmation",
        request_creator_confirmation, raising=False)
    monkeypatch.setattr(cli, "CONFIRMATION_TIMEOUT", 0.05)
    monkeypatch.setattr(cli, "CONFIRMATION_POLL_INTERVAL", 0.01)

    result = run("confirm", dataset.uri, "--no-browser")
    assert result.exit_code != 0
    assert "https://dserver.example.org/confirm" in result.output
    assert "not been confirmed within" in result.output

    result = run("confirm", dataset.uri, "--server-signed")
    assert result.exit_code == 0, result.output
    assert "confirmed by https://dserver.example.org" in result.output
    assert requests == [None, "server"]
