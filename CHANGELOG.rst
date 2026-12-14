CHANGELOG
=========

This project uses `semantic versioning <http://semver.org/>`_.
This change log uses principles from `keep a changelog <http://keepachangelog.com/>`_.

[Unreleased]
------------

Added
^^^^^

- ``OIDCVerifier``, a plugin for the ``dtool.identity_verifiers`` entry point
  group of dtoolcore: verifies the confirmation of the creator identity of a
  dataset, signed by an OpenID Connect provider (e.g. ORCID) or a dserver
- ``dtool identity show``, ``set``, ``verify`` and ``confirm``
- ``sign_confirmation`` and ``public_jwk`` for servers issuing confirmations
- ``DTOOL_IDENTITY_KEY_ARCHIVE``: key set to verify tokens signed with keys
  their issuer no longer publishes
