dtool-identity-oidc
===================

Verify who vouches for a `dtool <https://dtool.readthedocs.io>`_ dataset.

The administrative metadata of a dtool dataset names the account that
created it (``creator_username``), which identifies nobody. With dtoolcore,
a dataset can name the identity of its creator, e.g. an ORCID iD, and
anyone who proved who they are can *sign* the frozen dataset: state, for
example, to be its creator. A signature holds a token signed by an identity
provider (ORCID) or by a dserver the signer logged in to. It is bound to the
dataset and its content, travels with every copy of the dataset and can be
verified by anyone, without the server it was issued through.

Signing adds a signature next to the dataset and changes nothing else. A
dataset can carry several signatures, and its README can still be edited
after it has been signed.

dtoolcore has no dependencies and therefore no cryptography. This package
adds it as a plugin:

- a verifier for the ``dtool.signature_verifiers`` entry point group of
  dtoolcore, used by ``dtoolcore.DataSet.verify_signature()`` and
  ``dtoolcore.SignedDataSet``;
- the ``dtool identity`` commands;
- helpers for servers that issue signatures (``sign_token``,
  ``public_jwk``).

Installation
------------

::

    pip install dtool-identity-oidc

Usage
-----

Name yourself as creator while building a dataset. This is a claim that is
frozen with the dataset::

    dtool identity set file:///data/my-dataset 0000-0002-1825-0097
    dtool freeze file:///data/my-dataset

Sign the frozen dataset through a dserver you are logged in to (``dtool
dserver login``, from dtool-dserver). With ORCID you sign in a web browser,
and the signature of ORCID is added to the dataset::

    dtool identity sign dserver://dserver.example.org/s3/bucket/<uuid>

Show and verify the signatures of any dataset, wherever it is::

    dtool identity show s3://bucket/<uuid>
    dtool identity verify s3://bucket/<uuid>

In Python::

    import dtoolcore

    dataset = dtoolcore.DataSet.from_uri(uri)
    dataset.creator                # the creator the dataset names
    dataset.verified_signatures()  # the signatures that are valid

    # Raises DtoolCoreUnsignedDataSetError without a valid signature
    signed = dtoolcore.SignedDataSet.from_uri(uri)
    signed.signers

What is verified
----------------

``verify`` checks for each signature that

- its statement is about this dataset: it names the UUID and a digest of the
  relative path, size and hash of every item;
- its token is signed by its issuer, with a public key the issuer publishes
  (found through OpenID Connect discovery, or at ``<issuer>/identity/keys``
  of a dserver);
- the token was issued for the signer the statement names;
- the token carries the nonce of the statement, a hash of it.

The README is not covered: it is descriptive metadata that keeps evolving.
The signature records which README the signer saw, and ``verify`` tells you
if it has changed since.

It does not check the expiry of the token: the signature says what was true
when it was issued. It does not judge the issuer either: the issuer is
shown, and it is up to you whether you trust it. A signature issued by
``https://orcid.org`` is a statement by ORCID; one issued by a dserver is a
statement by whoever runs that dserver. Nor does it judge the signer: anyone
can sign a dataset, and ``verify`` tells you whether the creator the dataset
names is among the signers.

Identity providers replace their signing keys from time to time. To verify
tokens signed with a key that is no longer published, set
``DTOOL_IDENTITY_KEY_ARCHIVE`` (environment or dtool configuration file) to
a JSON Web Key Set, as a file or a URL, e.g. ``https://<dserver>/identity/keys``.
An archived key is only as trustworthy as the archive.
