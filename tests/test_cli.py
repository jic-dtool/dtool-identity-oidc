"""The dtool identity commands."""

import json

import dtoolcore
import pytest
from click.testing import CliRunner
from dtoolcore.signature import statement_nonce

import dtool_identity_oidc
from dtool_identity_oidc import cli, public_jwk

from .conftest import CREATOR_ID, ORCID_ID, ORCID_ISSUER, orcid_token

OTHER_ID = "https://orcid.org/0000-0001-5109-3700"


def run(*args):
    return CliRunner().invoke(cli.identity, list(args))


def sign(dataset, key, subject=CREATOR_ID, issuer=ORCID_ISSUER, **claims):
    """Add a signature of the subject to the dataset; return its name."""
    statement = dataset.signature_statement("orcid", subject)
    token = orcid_token(
        key, statement_nonce(statement), sub=subject.rsplit("/", 1)[1],
        iss=issuer, **claims)
    return dataset.put_signature(statement, issuer, token)


def test_show_without_creator_and_signature(dataset):
    result = run("show", dataset.uri)
    assert result.exit_code == 0
    assert "none named" in result.output
    assert "Signature: none" in result.output


@pytest.mark.parametrize("given", [
    ORCID_ID, CREATOR_ID, "http://orcid.org/" + ORCID_ID,
])
def test_set_orcid(proto_dataset, given):
    result = run("set", proto_dataset.uri, given)
    assert result.exit_code == 0, result.output
    creator = dtoolcore.ProtoDataSet.from_uri(proto_dataset.uri).creator
    assert creator == {"creator_scheme": "orcid", "creator_id": CREATOR_ID}

    result = run("show", proto_dataset.uri)
    assert CREATOR_ID in result.output

    result = run("show", "--json", proto_dataset.uri)
    assert json.loads(result.output) == {
        "creator": creator, "signatures": {}}

    # The creator is frozen with the dataset.
    dtoolcore.ProtoDataSet.from_uri(proto_dataset.uri).freeze()
    assert dtoolcore.DataSet.from_uri(proto_dataset.uri).creator == creator


def test_set_rejects_wrong_check_digit(proto_dataset):
    result = run("set", proto_dataset.uri, "0000-0002-1825-0098")
    assert result.exit_code != 0
    assert "check digit" in result.output
    assert dtoolcore.ProtoDataSet.from_uri(proto_dataset.uri).creator == {}


def test_orcid_checksum():
    assert cli.orcid_checksum_is_valid("0000-0002-1825-0097")
    assert cli.orcid_checksum_is_valid("0000-0002-1694-233X")
    assert not cli.orcid_checksum_is_valid("0000-0002-1694-2330")


def test_set_other_identity_needs_scheme(proto_dataset):
    result = run("set", proto_dataset.uri, "jane@example.org")
    assert result.exit_code != 0
    assert "--scheme" in result.output

    result = run("set", proto_dataset.uri, "jane", "--scheme", "github")
    assert result.exit_code == 0, result.output
    creator = dtoolcore.ProtoDataSet.from_uri(proto_dataset.uri).creator
    assert (creator["creator_scheme"], creator["creator_id"]) \
        == ("github", "jane")


def test_set_is_refused_once_frozen(dataset):
    result = run("set", dataset.uri, ORCID_ID)
    assert result.exit_code != 0
    assert "frozen" in result.output
    assert dtoolcore.DataSet.from_uri(dataset.uri).creator == {}


def test_verify(dataset, provider_key, other_key, tmp_path):
    keys = tmp_path / "keys.json"
    keys.write_text(json.dumps(
        {"keys": [public_jwk(provider_key.public_key())]}))

    result = run("verify", dataset.uri, "--keys", str(keys))
    assert result.exit_code == 1
    assert "no valid signature" in result.output

    name = sign(dataset, provider_key)
    result = run("verify", dataset.uri, "--keys", str(keys))
    assert result.exit_code == 0, result.output
    assert "Verified" in result.output
    assert "signature of https://orcid.org is valid" in result.output
    assert "README has changed" not in result.output

    result = run("show", dataset.uri)
    assert "{} as creator, issued by https://orcid.org".format(CREATOR_ID) \
        in result.output
    result = run("show", "--json", dataset.uri)
    assert list(json.loads(result.output)["signatures"]) == [name]

    # The README may change after signing.
    dataset.put_readme("---\nproject: test\nschema: 2\n")
    result = run("verify", dataset.uri, "--keys", str(keys))
    assert result.exit_code == 0, result.output
    assert "README has changed" in result.output

    # A second signature that does not verify is reported; the dataset
    # still has a valid one.
    sign(dataset, other_key, subject=OTHER_ID)
    result = run("verify", dataset.uri, "--keys", str(keys))
    assert result.exit_code == 0, result.output
    assert "Not verified" in result.output
    assert result.output.count("Verified:") == 1


def test_verify_tells_if_the_named_creator_has_not_signed(proto_dataset, provider_key, tmp_path):  # NOQA
    keys = tmp_path / "keys.json"
    keys.write_text(json.dumps(
        {"keys": [public_jwk(provider_key.public_key())]}))
    proto_dataset.put_creator("orcid", OTHER_ID)
    proto_dataset.freeze()
    dataset = dtoolcore.DataSet.from_uri(proto_dataset.uri)

    sign(dataset, provider_key)
    result = run("verify", dataset.uri, "--keys", str(keys))
    assert result.exit_code == 0, result.output
    assert "creator the dataset names has not signed" in result.output

    sign(dataset, provider_key, subject=OTHER_ID)
    result = run("verify", dataset.uri, "--keys", str(keys))
    assert result.exit_code == 0, result.output
    assert "has not signed" not in result.output


def test_verify_fetches_keys(dataset, provider_key, monkeypatch):
    sign(dataset, provider_key)

    result = run("verify", dataset.uri)
    assert result.exit_code == 1
    assert "No public key" in result.output

    monkeypatch.setattr(
        dtool_identity_oidc, "fetch_keys",
        lambda issuer, use_cache=True: {
            "keys": [public_jwk(provider_key.public_key())]})
    result = run("verify", dataset.uri)
    assert result.exit_code == 0, result.output


def test_sign_needs_a_dserver_and_a_frozen_dataset(dataset, proto_dataset):
    result = run("sign", dataset.uri)
    assert result.exit_code != 0
    assert "dserver" in result.output

    result = run("sign", proto_dataset.uri)
    assert result.exit_code != 0
    assert "frozen" in result.output


def test_sign_through_storage_broker(dataset, provider_key, monkeypatch):
    """The storage broker of a dserver asks the server for a signature."""
    from dtoolcore.storagebroker import DiskStorageBroker

    server = "https://dserver.example.org"
    requests = []

    def request_signature(self, method=None, return_url=None):
        requests.append(method)
        if method == "server":
            name = sign(dtoolcore.DataSet.from_uri(dataset.uri),
                        provider_key, issuer=server)
            record = dtoolcore.DataSet.from_uri(
                dataset.uri).get_signature(name)
            return {"signing_url": None, "signature": dict(
                record, name=name, role="creator", subject=CREATOR_ID)}
        return {"signing_url": server + "/sign", "signature": None}

    monkeypatch.setattr(
        DiskStorageBroker, "request_signature", request_signature,
        raising=False)
    monkeypatch.setattr(cli, "SIGNING_TIMEOUT", 0.05)
    monkeypatch.setattr(cli, "SIGNING_POLL_INTERVAL", 0.01)

    result = run("sign", dataset.uri, "--no-browser")
    assert result.exit_code != 0
    assert server + "/sign" in result.output
    assert "not been signed within" in result.output

    result = run("sign", dataset.uri, "--server-signed")
    assert result.exit_code == 0, result.output
    assert "Signed by {} as creator, issued by {}".format(
        CREATOR_ID, server) in result.output
    assert requests == [None, "server"]


def test_sign_in_a_web_browser(dataset, provider_key, monkeypatch):
    """The signature of the provider appears in the dataset while waiting."""
    from dtoolcore.storagebroker import DiskStorageBroker

    def request_signature(self, method=None, return_url=None):
        sign(dtoolcore.DataSet.from_uri(dataset.uri), provider_key)
        return {"signing_url": "https://dserver.example.org/sign",
                "signature": None}

    monkeypatch.setattr(
        DiskStorageBroker, "request_signature", request_signature,
        raising=False)
    monkeypatch.setattr(cli, "SIGNING_POLL_INTERVAL", 0.01)

    result = run("sign", dataset.uri, "--no-browser")
    assert result.exit_code == 0, result.output
    assert "Signed by {} as creator, issued by {}".format(
        CREATOR_ID, ORCID_ISSUER) in result.output
