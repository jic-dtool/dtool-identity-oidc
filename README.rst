dtool-identity-oidc
===================

Verify who created a `dtool <https://dtool.readthedocs.io>`_ dataset.

The administrative metadata of a dtool dataset names the account that
created it (``creator_username``), which identifies nobody. dtoolcore can
store an actual identity next to it, e.g. an ORCID iD, and a *confirmation*
of that identity: a token signed by an identity provider (ORCID) or by a
dserver the creator logged in to. The token is bound to the dataset and its
content, travels with every copy of the dataset and can be verified by
anyone, without the server it was issued through.

dtoolcore has no dependencies and therefore no cryptography. This package
adds it as a plugin:

- a verifier for the ``dtool.identity_verifiers`` entry point group of
  dtoolcore, used by ``dtoolcore.DataSet.verify_creator()``;
- the ``dtool identity`` commands;
- helpers for servers that issue confirmations (``sign_confirmation``,
  ``public_jwk``).

Installation
------------

::

    pip install dtool-identity-oidc

Usage
-----

Set your identity in a dataset. This is a claim, and works on frozen
datasets too::

    dtool identity set file:///data/my-dataset 0000-0002-1825-0097

Confirm it through a dserver you are logged in to (``dtool dserver login``,
from dtool-dserver). With ORCID you confirm in a web browser, and the
signature of ORCID is stored in the dataset::

    dtool identity confirm dserver://dserver.example.org/s3/bucket/<uuid>

Show and verify the identity of any dataset, wherever it is::

    dtool identity show s3://bucket/<uuid>
    dtool identity verify s3://bucket/<uuid>

In Python::

    import dtoolcore

    dataset = dtoolcore.DataSet.from_uri(uri)
    dataset.creator           # the creator_* keys
    dataset.verify_creator()  # raises IdentityVerificationError if not valid

What is verified
----------------

``verify`` checks that the confirmation token

- is signed by its issuer, with a public key the issuer publishes (found
  through OpenID Connect discovery, or at ``<issuer>/identity/keys`` of a
  dserver);
- was issued for the identity in the dataset;
- carries the nonce of the dataset: a hash of its UUID, the relative path,
  size and hash of every item, and the identity.

It does not check the expiry of the token: the confirmation says what was
true when it was issued. It does not judge the issuer either: the issuer is
shown, and it is up to you whether you trust it. A confirmation by
``https://orcid.org`` is a statement by ORCID; a confirmation by a dserver is
a statement by whoever runs that dserver.

Identity providers replace their signing keys from time to time. To verify
tokens signed with a key that is no longer published, set
``DTOOL_IDENTITY_KEY_ARCHIVE`` (environment or dtool configuration file) to
a JSON Web Key Set, as a file or a URL, e.g. ``https://<dserver>/identity/keys``.
An archived key is only as trustworthy as the archive.
