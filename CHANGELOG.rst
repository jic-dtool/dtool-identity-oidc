CHANGELOG
=========

This project uses `semantic versioning <http://semver.org/>`_.
This change log uses principles from `keep a changelog <http://keepachangelog.com/>`_.

[Unreleased]
------------

Added
^^^^^

- ``OIDCVerifier``, a plugin for the ``dtool.signature_verifiers`` entry
  point group of dtoolcore: verifies signatures of datasets issued by an
  OpenID Connect provider (e.g. ORCID) or a dserver
- ``dtool identity show``, ``verify`` and ``sign`` for the signatures of
  frozen datasets; ``dtool identity set`` names the creator of a dataset
  that is being built
- ``sign_token`` and ``public_jwk`` for servers issuing signatures
- ``DTOOL_IDENTITY_KEY_ARCHIVE``: key set to verify tokens signed with keys
  their issuer no longer publishes
