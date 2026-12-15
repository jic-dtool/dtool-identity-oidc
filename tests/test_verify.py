"""Verification of the tokens of signatures."""

import base64
import json

import jwt
import pytest
from cryptography.hazmat.primitives import serialization

import dtool_identity_oidc
from dtool_identity_oidc import (
    KeyLookupError,
    TokenVerificationError,
    public_jwk,
    sign_token,
    verify_token,
)

from .conftest import CREATOR_ID, ORCID_ID, ORCID_ISSUER, orcid_token

NONCE = "kPz1e0Jr1Yc5w2s3-nonce"
SERVER = "https://dserver.example.org"


def _jwks(*keys, issuer=None):
    return {"keys": [public_jwk(k.public_key(), issuer=issuer) for k in keys]}


def test_orcid_token(provider_key):
    token = orcid_token(provider_key, NONCE)
    claims = verify_token(
        token, nonce=NONCE, expected_id=CREATOR_ID, issuer=ORCID_ISSUER,
        keys=_jwks(provider_key))
    assert claims["sub"] == ORCID_ID
    assert claims["iat"] == 1765486400


def test_expired_token_still_verifies(provider_key):
    token = orcid_token(provider_key, NONCE, exp=1)
    assert verify_token(token, nonce=NONCE, keys=_jwks(provider_key))


def test_wrong_key(provider_key, other_key):
    token = orcid_token(provider_key, NONCE)
    with pytest.raises(TokenVerificationError):
        verify_token(token, nonce=NONCE, keys=_jwks(other_key))
    # Not even if the other key claims the key id of the signing key.
    forged = public_jwk(other_key.public_key())
    forged["kid"] = public_jwk(provider_key.public_key())["kid"]
    with pytest.raises(TokenVerificationError):
        verify_token(token, nonce=NONCE, keys={"keys": [forged]})


def test_tampered_payload(provider_key):
    header, payload, signature = orcid_token(provider_key, NONCE).split(".")
    claims = json.loads(base64.urlsafe_b64decode(payload + "=="))
    claims["sub"] = "0000-0001-5109-3700"
    payload = base64.urlsafe_b64encode(
        json.dumps(claims).encode()).rstrip(b"=").decode()
    with pytest.raises(TokenVerificationError):
        verify_token(
            ".".join([header, payload, signature]), keys=_jwks(provider_key))


def test_nonce_binds_token_to_dataset(provider_key):
    token = orcid_token(provider_key, NONCE)
    with pytest.raises(TokenVerificationError, match="nonce"):
        verify_token(token, nonce="another-dataset", keys=_jwks(provider_key))
    token = orcid_token(provider_key, None)
    with pytest.raises(TokenVerificationError, match="nonce"):
        verify_token(token, nonce=NONCE, keys=_jwks(provider_key))


def test_identity_must_match(provider_key):
    token = orcid_token(provider_key, NONCE, sub="0000-0001-5109-3700")
    with pytest.raises(TokenVerificationError, match="issued for"):
        verify_token(
            token, nonce=NONCE, expected_id=CREATOR_ID,
            keys=_jwks(provider_key))


def test_another_issuer_cannot_speak_for_orcid(provider_key):
    """evil.example.org signs a token for the bare iD: not the ORCID iD."""
    token = orcid_token(provider_key, NONCE, iss="https://evil.example.org")
    with pytest.raises(TokenVerificationError, match="issued for"):
        verify_token(
            token, nonce=NONCE, expected_id=CREATOR_ID,
            keys=_jwks(provider_key))
    with pytest.raises(TokenVerificationError, match="issued by"):
        verify_token(
            token, nonce=NONCE, expected_id=CREATOR_ID, issuer=ORCID_ISSUER,
            keys=_jwks(provider_key))


def test_unsigned_and_symmetric_tokens_are_rejected(provider_key):
    def b64(obj):
        return base64.urlsafe_b64encode(
            json.dumps(obj).encode()).rstrip(b"=").decode()

    payload = {"iss": ORCID_ISSUER, "sub": ORCID_ID, "iat": 1, "nonce": NONCE}
    unsigned = "{}.{}.".format(b64({"alg": "none"}), b64(payload))
    with pytest.raises(TokenVerificationError, match="not accepted"):
        verify_token(unsigned, keys=_jwks(provider_key))

    # Signed with the public key as an HMAC secret.
    pem = provider_key.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo)
    signing_input = "{}.{}".format(
        b64({"alg": "HS256", "typ": "JWT"}), b64(payload))
    import hashlib
    import hmac
    signature = base64.urlsafe_b64encode(hmac.new(
        pem, signing_input.encode(), hashlib.sha256).digest()
    ).rstrip(b"=").decode()
    with pytest.raises(TokenVerificationError, match="not accepted"):
        verify_token(
            signing_input + "." + signature, keys=_jwks(provider_key))


def test_not_a_token(provider_key):
    for token in ("", "a.b", "a.b.c", "not a token at all"):
        with pytest.raises(TokenVerificationError):
            verify_token(token, keys=_jwks(provider_key))


def test_token_must_say_when_and_by_whom(provider_key):
    kid = public_jwk(provider_key.public_key())["kid"]
    token = jwt.encode(
        {"iss": ORCID_ISSUER, "sub": ORCID_ID, "nonce": NONCE},
        provider_key, algorithm="RS256", headers={"kid": kid})
    with pytest.raises(TokenVerificationError, match="incomplete"):
        verify_token(token, keys=_jwks(provider_key))
    token = jwt.encode(
        {"sub": ORCID_ID, "nonce": NONCE, "iat": 1},
        provider_key, algorithm="RS256", headers={"kid": kid})
    with pytest.raises(TokenVerificationError, match="issuer"):
        verify_token(token, keys=_jwks(provider_key))


def test_server_signed_token(provider_key):
    token = sign_token(
        provider_key, SERVER + "/", CREATOR_ID, NONCE, issued_at=1765486400,
        claims={"scheme": "orcid"})
    claims = verify_token(
        token, nonce=NONCE, expected_id=CREATOR_ID, issuer=SERVER,
        keys=_jwks(provider_key))
    assert claims["iss"] == SERVER
    assert claims["sub"] == CREATOR_ID
    assert claims["scheme"] == "orcid"

    pem = provider_key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption()).decode()
    assert verify_token(
        sign_token(pem, SERVER, CREATOR_ID, NONCE),
        nonce=NONCE, keys=_jwks(provider_key))


def test_public_jwk_from_pem_and_openssh(provider_key):
    public_key = provider_key.public_key()
    pem = public_key.public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo).decode()
    openssh = public_key.public_bytes(
        serialization.Encoding.OpenSSH,
        serialization.PublicFormat.OpenSSH).decode()
    jwk = public_jwk(public_key)
    assert jwk == public_jwk(pem) == public_jwk(openssh + " user@host")
    assert jwk["kty"] == "RSA" and jwk["use"] == "sig"
    assert "d" not in jwk
    assert len(jwk["kid"]) == 43
    assert public_jwk(public_key, issuer=SERVER + "/")["iss"] == SERVER


def test_archive_keys_of_other_issuers_are_ignored(provider_key, other_key):
    """A key archive holds keys of several issuers."""
    token = orcid_token(provider_key, NONCE)
    archive = {"keys": [
        public_jwk(provider_key.public_key(), issuer=SERVER),
        public_jwk(other_key.public_key(), issuer=ORCID_ISSUER),
    ]}
    with pytest.raises(TokenVerificationError):
        verify_token(token, nonce=NONCE, keys=archive)
    archive["keys"].append(
        public_jwk(provider_key.public_key(), issuer=ORCID_ISSUER))
    assert verify_token(token, nonce=NONCE, keys=archive)


def test_keys_are_fetched_through_discovery(provider_key, monkeypatch):
    documents = {
        ORCID_ISSUER + "/.well-known/openid-configuration": {
            "issuer": ORCID_ISSUER,
            "jwks_uri": ORCID_ISSUER + "/oauth/jwks"},
        ORCID_ISSUER + "/oauth/jwks": _jwks(provider_key),
    }
    fetched = []

    def get_json(url):
        fetched.append(url)
        if url not in documents:
            raise KeyLookupError(url)
        return documents[url]

    monkeypatch.setattr(dtool_identity_oidc, "_get_json", get_json)
    token = orcid_token(provider_key, NONCE)
    assert verify_token(token, nonce=NONCE, expected_id=CREATOR_ID)
    assert fetched == list(documents)
    # Cached from here on.
    assert verify_token(token, nonce=NONCE)
    assert fetched == list(documents)


def test_keys_of_a_dserver(provider_key, monkeypatch):
    def get_json(url):
        if url == SERVER + "/identity/keys":
            return _jwks(provider_key, issuer=SERVER)
        raise KeyLookupError(url)

    monkeypatch.setattr(dtool_identity_oidc, "_get_json", get_json)
    token = sign_token(provider_key, SERVER, CREATOR_ID, NONCE)
    assert verify_token(token, nonce=NONCE, expected_id=CREATOR_ID)


def test_discovery_of_another_issuer_is_not_followed(provider_key, monkeypatch):  # NOQA
    def get_json(url):
        if url.endswith("openid-configuration"):
            return {"issuer": "https://evil.example.org",
                    "jwks_uri": "https://evil.example.org/jwks"}
        raise KeyLookupError(url)

    monkeypatch.setattr(dtool_identity_oidc, "_get_json", get_json)
    with pytest.raises(KeyLookupError):
        verify_token(orcid_token(provider_key, NONCE), nonce=NONCE)


def test_rotated_key_is_found_in_the_archive(provider_key, other_key, monkeypatch, tmp_path):  # NOQA
    """ORCID now publishes another key; the archive still has the old one."""
    def get_json(url):
        if url.endswith("openid-configuration"):
            return {"issuer": ORCID_ISSUER,
                    "jwks_uri": ORCID_ISSUER + "/oauth/jwks"}
        if url == ORCID_ISSUER + "/oauth/jwks":
            return _jwks(other_key)
        raise KeyLookupError(url)

    monkeypatch.setattr(dtool_identity_oidc, "_get_json", get_json)
    token = orcid_token(provider_key, NONCE)
    with pytest.raises(TokenVerificationError):
        verify_token(token, nonce=NONCE)

    archive = tmp_path / "keys.json"
    archive.write_text(json.dumps(_jwks(provider_key, issuer=ORCID_ISSUER)))
    monkeypatch.setenv("DTOOL_IDENTITY_KEY_ARCHIVE", str(archive))
    assert verify_token(token, nonce=NONCE, expected_id=CREATOR_ID)

    # An archived key that does not say whose it is, is nobody's.
    archive.write_text(json.dumps(_jwks(provider_key)))
    with pytest.raises(TokenVerificationError):
        verify_token(token, nonce=NONCE)


def test_keys_are_only_fetched_over_https(monkeypatch):
    monkeypatch.undo()
    with pytest.raises(KeyLookupError, match="https"):
        dtool_identity_oidc._get_json("http://example.org/keys")
    with pytest.raises(KeyLookupError, match="https"):
        dtool_identity_oidc._get_json("file:///etc/passwd")


def test_dataset_verify_signature(dataset, provider_key):
    """The plugin is found by dtoolcore through its entry point."""
    from dtoolcore.signature import (
        SignatureVerificationError,
        statement_nonce,
    )

    statement = dataset.signature_statement("orcid", CREATOR_ID)
    token = orcid_token(provider_key, statement_nonce(statement))
    name = dataset.put_signature(statement, ORCID_ISSUER, token)

    verified = dataset.verify_signature(name, keys=_jwks(provider_key))
    assert verified["subject"] == CREATOR_ID
    assert verified["issuer"] == ORCID_ISSUER
    assert verified["signed_at"] == 1765486400.0
    assert verified["claims"]["sub"] == ORCID_ID

    # The README may change; the signature stays valid.
    dataset.put_readme("---\nproject: test\nschema: 2\n")
    verified = dataset.verify_signature(name, keys=_jwks(provider_key))
    assert verified["readme_changed"] is True

    with pytest.raises(SignatureVerificationError):
        dataset.verify_signature(name, keys={"keys": []})

    # The same token under another statement proves nothing.
    from dtoolcore.storagebroker import DiskStorageBroker
    other = dataset.signature_statement(
        "orcid", "https://orcid.org/0000-0001-5109-3700")
    DiskStorageBroker(dataset.uri).put_signature(
        "forged", {"statement": other, "issuer": ORCID_ISSUER,
                   "token": token})
    with pytest.raises(SignatureVerificationError, match="nonce"):
        dataset.verify_signature("forged", keys=_jwks(provider_key))


def test_signed_dataset(dataset, provider_key, monkeypatch):
    import dtoolcore
    from dtoolcore.signature import statement_nonce

    monkeypatch.setattr(
        dtool_identity_oidc, "fetch_keys",
        lambda issuer, use_cache=True: _jwks(provider_key))

    with pytest.raises(dtoolcore.DtoolCoreUnsignedDataSetError):
        dtoolcore.SignedDataSet.from_uri(dataset.uri)

    statement = dataset.signature_statement("orcid", CREATOR_ID)
    dataset.put_signature(
        statement, ORCID_ISSUER,
        orcid_token(provider_key, statement_nonce(statement)))

    signed = dtoolcore.SignedDataSet.from_uri(dataset.uri)
    assert signed.signers == [CREATOR_ID]
