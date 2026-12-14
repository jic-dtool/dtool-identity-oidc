"""Verify the confirmation of the creator identity of dtool datasets.

A dtool dataset can name its creator (see :mod:`dtoolcore.identity`) and
carry a confirmation: a JSON Web Signature in which an issuer states that
the holder of the identity confirmed being the creator of the dataset. The
issuer is an OpenID Connect identity provider (ORCID issues such tokens at
login) or a dserver vouching for one of its logins.

This package holds the cryptography dtoolcore does without. It registers
:class:`OIDCVerifier` in the ``dtool.identity_verifiers`` entry point group,
which :func:`dtoolcore.identity.verify_creator` uses, and has the helpers a
server needs to issue confirmations of its own (:func:`sign_confirmation`,
:func:`public_jwk`).
"""

import base64
import hashlib
import ipaddress
import json
import logging
import os
import time
import urllib.error
import urllib.request
from urllib.parse import urlsplit

import jwt
from cryptography.hazmat.primitives import serialization
from dtoolcore.identity import IdentityVerificationError, subject_matches
from dtoolcore.utils import get_config_value

try:
    from .version import version as __version__
except ImportError:  # not installed
    __version__ = "0.0.0"

logger = logging.getLogger(__name__)

# Asymmetric algorithms only: a token must never be accepted because it was
# "signed" with a public key as an HMAC secret, or not signed at all.
ALGORITHMS = (
    "RS256", "RS384", "RS512",
    "PS256", "PS384", "PS512",
    "ES256", "ES384", "ES512",
    "EdDSA",
)

# Path of the key set of a dserver, relative to its address.
DSERVER_KEYS_PATH = "/identity/keys"
DISCOVERY_PATH = "/.well-known/openid-configuration"

# A JSON Web Key Set (URL or file) to look keys up in that an issuer no
# longer publishes, e.g. the key archive of a dserver.
KEY_ARCHIVE_CONFIG_KEY = "DTOOL_IDENTITY_KEY_ARCHIVE"

HTTP_TIMEOUT = 10
_MAX_RESPONSE_BYTES = 1024 * 1024

_key_cache = {}


class TokenVerificationError(IdentityVerificationError):
    """The confirmation token is not valid."""


class KeyLookupError(TokenVerificationError):
    """The key that signed the token could not be found."""


# --------------------------------------------------------------------------
# Tokens
# --------------------------------------------------------------------------

def _b64url_decode(text):
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def _b64url_encode(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def unverified_token(token):
    """Return the header and the claims of a token without verifying it.

    Use this to find out who claims to have issued a token; never to decide
    anything else.
    """
    try:
        header, payload, _ = token.split(".")
        header = json.loads(_b64url_decode(header))
        claims = json.loads(_b64url_decode(payload))
    except (ValueError, AttributeError, TypeError) as e:
        raise TokenVerificationError(
            "The confirmation token is not a JSON Web Signature: {}".format(e))
    if not isinstance(header, dict) or not isinstance(claims, dict):
        raise TokenVerificationError(
            "The confirmation token is not a JSON Web Signature")
    return header, claims


def _normalise_issuer(issuer):
    return issuer.rstrip("/") if isinstance(issuer, str) else issuer


def _jwks_keys(keys):
    """Return the list of keys of a key set, a list of keys or one key."""
    if keys is None:
        return []
    if isinstance(keys, dict):
        if "keys" in keys:
            return list(keys["keys"])
        return [keys]
    return list(keys)


def _candidate_keys(jwks, kid, issuer):
    """Return the keys of the set that may have signed a token."""
    candidates = []
    for jwk in _jwks_keys(jwks):
        if not isinstance(jwk, dict):
            continue
        # A key archive holds the keys of several issuers; never check the
        # token of one issuer against the key of another.
        key_issuer = jwk.get("iss")
        if key_issuer is not None \
                and _normalise_issuer(key_issuer) != issuer:
            continue
        if jwk.get("use") not in (None, "sig"):
            continue
        if kid is not None and jwk.get("kid") not in (None, kid):
            continue
        candidates.append(jwk)
    # Prefer the key the token names.
    candidates.sort(key=lambda jwk: jwk.get("kid") != kid)
    return candidates


def verify_token(token, nonce=None, expected_id=None, issuer=None,
                 keys=None):
    """Verify a confirmation token and return its claims.

    Checks that the token is signed by its issuer, was issued for the
    expected identity and carries the nonce. The expiry of the token is not
    checked: the confirmation states what was true when it was issued, and
    is read long after.

    :param token: compact JSON Web Signature
    :param nonce: nonce the token must carry, see
                  :func:`dtoolcore.identity.confirmation_nonce`
    :param expected_id: identity the token must have been issued for; its
                        subject is the identity or the part of it after
                        ``<issuer>/``
    :param issuer: issuer the token must be from (default: whoever the token
                   names)
    :param keys: JSON Web Key Set with the public keys of the issuer;
                 without it the keys are fetched from the issuer (see
                 :func:`fetch_keys`) and, failing that, looked up in the key
                 archive configured as ``DTOOL_IDENTITY_KEY_ARCHIVE``
    :returns: the claims of the token
    :raises: TokenVerificationError
    """
    header, unverified = unverified_token(token)

    algorithm = header.get("alg")
    if algorithm not in ALGORITHMS:
        raise TokenVerificationError(
            "The confirmation token uses the signature algorithm {!r}, "
            "which is not accepted".format(algorithm))

    token_issuer = _normalise_issuer(unverified.get("iss"))
    if not isinstance(token_issuer, str) or not token_issuer:
        raise TokenVerificationError(
            "The confirmation token does not name its issuer")
    if issuer is not None and _normalise_issuer(issuer) != token_issuer:
        raise TokenVerificationError(
            "The confirmation token was issued by {}, not by {}".format(
                token_issuer, _normalise_issuer(issuer)))

    kid = header.get("kid")
    if keys is not None:
        candidates = _candidate_keys(keys, kid, token_issuer)
    else:
        candidates = _lookup_keys(token_issuer, kid)
    if not candidates:
        raise KeyLookupError(
            "No public key of {} to verify the confirmation token with "
            "(key id {!r})".format(token_issuer, kid))

    claims = None
    for jwk in candidates:
        try:
            key = jwt.PyJWK.from_dict(jwk, algorithm=algorithm).key
            claims = jwt.decode(
                token,
                key=key,
                algorithms=[algorithm],
                options={
                    "verify_signature": True,
                    "verify_exp": False,
                    "verify_nbf": False,
                    "verify_iat": False,
                    "verify_aud": False,
                    "verify_iss": False,
                    "require": ["iss", "sub", "iat"],
                },
            )
            break
        except jwt.MissingRequiredClaimError as e:
            raise TokenVerificationError(
                "The confirmation token is incomplete: {}".format(e))
        except (jwt.PyJWTError, ValueError, TypeError) as e:
            logger.debug("Key %s does not verify the token: %s",
                         jwk.get("kid"), e)
    if claims is None:
        raise TokenVerificationError(
            "The signature of the confirmation token is not valid")

    if not isinstance(claims.get("iat"), (int, float)):
        raise TokenVerificationError(
            "The confirmation token does not say when it was issued")

    if nonce is not None and claims.get("nonce") != nonce:
        raise TokenVerificationError(
            "The confirmation token was not issued for this dataset: "
            "the nonce does not match")

    if expected_id is not None and not subject_matches(
            expected_id, token_issuer, claims.get("sub")):
        raise TokenVerificationError(
            "The confirmation token was issued for {}, not for {}".format(
                claims.get("sub"), expected_id))

    return claims


# --------------------------------------------------------------------------
# Keys
# --------------------------------------------------------------------------

def _is_loopback(host):
    if host in ("localhost",):
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _get_json(url):
    """Return the JSON document at an https URL (http on this machine)."""
    parts = urlsplit(url)
    if parts.scheme != "https" and not (
            parts.scheme == "http" and _is_loopback(parts.hostname or "")):
        raise KeyLookupError(
            "Refusing to fetch keys from {}: not an https address".format(url))
    request = urllib.request.Request(
        url, headers={"Accept": "application/json",
                      "User-Agent": "dtool-identity-oidc"})
    try:
        with urllib.request.urlopen(request, timeout=HTTP_TIMEOUT) as response:
            return json.loads(response.read(_MAX_RESPONSE_BYTES))
    except (urllib.error.URLError, OSError, ValueError) as e:
        raise KeyLookupError("Could not fetch {}: {}".format(url, e))


def fetch_keys(issuer, use_cache=True):
    """Return the JSON Web Key Set an issuer publishes.

    An OpenID Connect provider names its key set in the discovery document
    at ``<issuer>/.well-known/openid-configuration``; a dserver publishes it
    at ``<issuer>/identity/keys``.

    :raises: KeyLookupError if the issuer publishes no key set
    """
    issuer = _normalise_issuer(issuer)
    if use_cache and issuer in _key_cache:
        return _key_cache[issuer]

    jwks = None
    try:
        discovery = _get_json(issuer + DISCOVERY_PATH)
        if _normalise_issuer(discovery.get("issuer")) != issuer:
            raise KeyLookupError(
                "{} describes the issuer {}".format(
                    issuer + DISCOVERY_PATH, discovery.get("issuer")))
        jwks = _get_json(discovery["jwks_uri"])
    except (KeyLookupError, KeyError, AttributeError, TypeError) as e:
        logger.debug("No OpenID Connect discovery at %s: %s", issuer, e)
    if jwks is None:
        jwks = _get_json(issuer + DSERVER_KEYS_PATH)

    if not isinstance(jwks, dict) or not isinstance(jwks.get("keys"), list):
        raise KeyLookupError("{} publishes no key set".format(issuer))
    _key_cache[issuer] = jwks
    return jwks


def _archived_keys(config_path=None):
    """Return the key set of the configured key archive, or None."""
    location = get_config_value(KEY_ARCHIVE_CONFIG_KEY, config_path=config_path)
    if not location:
        return None
    if location.startswith(("http://", "https://")):
        return _get_json(location)
    with open(os.path.expanduser(location)) as fh:
        return json.load(fh)


def _lookup_keys(issuer, kid):
    """Return the candidate keys for a token, from the issuer or the archive.

    The issuer is asked first: it is the authority on its own keys. The
    archive only answers for keys the issuer no longer publishes.
    """
    candidates = []
    try:
        candidates = _candidate_keys(fetch_keys(issuer), kid, issuer)
        # A key id the issuer does not know of may have been rotated in
        # since the keys were cached.
        if kid is not None and not any(
                jwk.get("kid") == kid for jwk in candidates):
            candidates = _candidate_keys(
                fetch_keys(issuer, use_cache=False), kid, issuer)
    except KeyLookupError as e:
        logger.info("No keys from %s: %s", issuer, e)

    if kid is None or not any(jwk.get("kid") == kid for jwk in candidates):
        try:
            archived = [
                dict(jwk) for jwk in _candidate_keys(
                    _archived_keys(), kid, issuer)
                # Without an issuer an archived key could be anyone's.
                if _normalise_issuer(jwk.get("iss")) == issuer
            ]
        except (KeyLookupError, OSError, ValueError) as e:
            logger.warning("Could not read the key archive: %s", e)
            archived = []
        candidates = candidates + archived
    return candidates


def load_public_key(text):
    """Return a public key given as PEM or in OpenSSH format."""
    if isinstance(text, str):
        text = text.encode("utf-8")
    text = text.strip()
    if text.startswith(b"ssh-") or text.startswith(b"ecdsa-"):
        return serialization.load_ssh_public_key(text)
    return serialization.load_pem_public_key(text)


def _jwk_thumbprint(jwk):
    """Return the RFC 7638 thumbprint of a key."""
    required = {
        "RSA": ("e", "kty", "n"),
        "EC": ("crv", "kty", "x", "y"),
        "OKP": ("crv", "kty", "x"),
    }[jwk["kty"]]
    canonical = json.dumps(
        {name: jwk[name] for name in required},
        sort_keys=True, separators=(",", ":"))
    return _b64url_encode(hashlib.sha256(canonical.encode("utf-8")).digest())


def public_jwk(public_key, issuer=None):
    """Return a public key as a JSON Web Key.

    The key id is the RFC 7638 thumbprint of the key, so that it is the same
    wherever the key is published.

    :param public_key: key object, or the key as PEM or in OpenSSH format
    :param issuer: issuer the key belongs to, recorded as ``iss`` (key
                   archives hold the keys of several issuers)
    """
    if isinstance(public_key, (str, bytes)):
        public_key = load_public_key(public_key)
    algorithm = jwt.algorithms.get_default_algorithms()[
        _algorithm_of(public_key)]
    jwk = algorithm.to_jwk(public_key, as_dict=True)
    jwk = {k: v for k, v in jwk.items() if k not in ("key_ops",)}
    jwk["use"] = "sig"
    jwk["kid"] = _jwk_thumbprint(jwk)
    if issuer is not None:
        jwk["iss"] = _normalise_issuer(issuer)
    return jwk


def _algorithm_of(key):
    from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa
    if isinstance(key, (rsa.RSAPublicKey, rsa.RSAPrivateKey)):
        return "RS256"
    if isinstance(key, (ec.EllipticCurvePublicKey,
                        ec.EllipticCurvePrivateKey)):
        return {"secp256r1": "ES256", "secp384r1": "ES384",
                "secp521r1": "ES512"}[key.curve.name]
    if isinstance(key, (ed25519.Ed25519PublicKey,
                        ed25519.Ed25519PrivateKey)):
        return "EdDSA"
    raise ValueError("Unsupported key type: {}".format(type(key).__name__))


# --------------------------------------------------------------------------
# Issuing (for servers)
# --------------------------------------------------------------------------

def sign_confirmation(private_key, issuer, subject, nonce, issued_at=None,
                      claims=None):
    """Return a confirmation token signed with the key of a server.

    A server uses this to vouch for a login: it states that the subject,
    authenticated at the server, confirmed being the creator of the dataset
    the nonce stands for.

    :param private_key: private key object or PEM
    :param issuer: address of the server; its public key must be published
                   at ``<issuer>/identity/keys``
    :param subject: the confirmed identity (``creator_id`` of the dataset)
    :param nonce: :func:`dtoolcore.identity.confirmation_nonce` of the
                  dataset
    :param issued_at: time of the confirmation as a timestamp (default: now)
    :param claims: further claims, e.g. how the subject authenticated
    """
    if isinstance(private_key, (str, bytes)):
        if isinstance(private_key, str):
            private_key = private_key.encode("utf-8")
        private_key = serialization.load_pem_private_key(
            private_key, password=None)
    payload = dict(claims or {})
    payload.update({
        "iss": _normalise_issuer(issuer),
        "sub": subject,
        "nonce": nonce,
        "iat": int(time.time() if issued_at is None else issued_at),
    })
    kid = public_jwk(private_key.public_key())["kid"]
    return jwt.encode(
        payload, private_key, algorithm=_algorithm_of(private_key),
        headers={"kid": kid})


# --------------------------------------------------------------------------
# dtoolcore plugin
# --------------------------------------------------------------------------

class OIDCVerifier:
    """Verifier of confirmations signed by an OpenID Connect provider or a
    dserver; registered in the ``dtool.identity_verifiers`` entry point
    group."""

    def handles(self, issuer):
        """Return True if tokens of the issuer can be verified."""
        return isinstance(issuer, str) and issuer.startswith(
            ("https://", "http://"))

    def verify(self, token, nonce, expected_id, issuer, keys=None):
        """Return the claims of the token; raise if it is not valid."""
        return verify_token(
            token, nonce=nonce, expected_id=expected_id, issuer=issuer,
            keys=keys)
