import os

import pytest
from cryptography.hazmat.primitives.asymmetric import rsa

ORCID_ISSUER = "https://orcid.org"
ORCID_ID = "0000-0002-1825-0097"
CREATOR_ID = ORCID_ISSUER + "/" + ORCID_ID


@pytest.fixture(scope="session")
def provider_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


@pytest.fixture(scope="session")
def other_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


@pytest.fixture(autouse=True)
def no_network(monkeypatch):
    """Tests never fetch keys from the network, nor read a key archive."""
    import dtool_identity_oidc

    def refuse(url):
        raise dtool_identity_oidc.KeyLookupError(
            "network access in a test: {}".format(url))

    monkeypatch.setattr(dtool_identity_oidc, "_get_json", refuse)
    monkeypatch.setattr(dtool_identity_oidc, "_key_cache", {})
    monkeypatch.delenv("DTOOL_IDENTITY_KEY_ARCHIVE", raising=False)


@pytest.fixture
def proto_dataset(tmp_path):
    """A proto dataset on disk with one item."""
    import dtoolcore

    item = tmp_path / "item.txt"
    item.write_text("content")
    base = tmp_path / "datasets"
    base.mkdir()
    proto_dataset = dtoolcore.generate_proto_dataset(
        admin_metadata=dtoolcore.generate_admin_metadata("test_dataset"),
        base_uri=dtoolcore.utils.sanitise_uri(str(base)),
    )
    proto_dataset.create()
    proto_dataset.put_item(str(item), "item.txt")
    proto_dataset.put_readme("---\nproject: test\n")
    return proto_dataset


@pytest.fixture
def dataset(tmp_path):
    """A frozen dataset on disk with one item."""
    import dtoolcore

    item = tmp_path / "frozen-item.txt"
    item.write_text("content")
    base = tmp_path / "frozen-datasets"
    base.mkdir()
    proto_dataset = dtoolcore.generate_proto_dataset(
        admin_metadata=dtoolcore.generate_admin_metadata("frozen_dataset"),
        base_uri=dtoolcore.utils.sanitise_uri(str(base)),
    )
    proto_dataset.create()
    proto_dataset.put_item(str(item), "item.txt")
    proto_dataset.put_readme("---\nproject: test\n")
    proto_dataset.freeze()
    return dtoolcore.DataSet.from_uri(proto_dataset.uri)


def orcid_token(key, nonce, sub=ORCID_ID, iss=ORCID_ISSUER, **claims):
    """A token as ORCID issues it at login: subject is the bare iD."""
    import jwt

    import dtool_identity_oidc

    payload = {
        "iss": iss, "sub": sub, "aud": "APP-0000000000000000",
        "iat": 1765486400, "exp": 1765486400 + 86400,
        "nonce": nonce, "given_name": "Josiah", "family_name": "Carberry",
    }
    payload.update(claims)
    kid = dtool_identity_oidc.public_jwk(key.public_key())["kid"]
    return jwt.encode(payload, key, algorithm="RS256", headers={"kid": kid})
