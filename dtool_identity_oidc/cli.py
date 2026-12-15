"""``dtool identity`` commands: who created and who signed a dataset.

Registered with the dtool command line interface via the ``dtool.cli``
entry point.
"""

import datetime
import json
import re
import sys
import time
import webbrowser

import click
import dtoolcore
from dtoolcore.signature import SignatureVerificationError

ORCID_ISSUER = "https://orcid.org"
_ORCID_ID = re.compile(r"^(\d{4}-){3}\d{3}[\dX]$")

SIGNING_TIMEOUT = 300
SIGNING_POLL_INTERVAL = 2


def orcid_checksum_is_valid(orcid_id):
    """Return True if the check digit of an ORCID iD is right (ISO 7064)."""
    digits = orcid_id.replace("-", "")
    total = 0
    for digit in digits[:-1]:
        total = (total + int(digit)) * 2
    check = (12 - total % 11) % 11
    return digits[-1] == ("X" if check == 10 else str(check))


def normalise_identity(identifier, scheme=None):
    """Return (scheme, identifier) as stored in a dataset.

    An ORCID iD is accepted bare or as a URL and stored as
    ``https://orcid.org/<iD>``. Any other identity needs a scheme.
    """
    identifier = identifier.strip()
    bare = identifier
    for prefix in ("https://orcid.org/", "http://orcid.org/", "orcid.org/"):
        if identifier.lower().startswith(prefix):
            bare = identifier[len(prefix):]
    bare = bare.upper()
    if scheme in (None, "orcid") and _ORCID_ID.match(bare):
        if not orcid_checksum_is_valid(bare):
            raise click.UsageError(
                "{} is not an ORCID iD: the check digit is wrong".format(
                    identifier))
        return "orcid", "{}/{}".format(ORCID_ISSUER, bare)
    if scheme == "orcid":
        raise click.UsageError(
            "{} is not an ORCID iD (0000-0000-0000-0000)".format(identifier))
    if scheme is None:
        raise click.UsageError(
            "{} is not an ORCID iD; name the kind of identity with "
            "--scheme".format(identifier))
    return scheme, identifier


def _load(uri):
    """Return the dataset or proto dataset at the URI."""
    try:
        return dtoolcore.DataSet.from_uri(uri)
    except dtoolcore.DtoolCoreTypeError:
        pass
    try:
        return dtoolcore.ProtoDataSet.from_uri(uri)
    except dtoolcore.DtoolCoreTypeError:
        raise click.UsageError("Not a dataset: {}".format(uri))


def _load_frozen(uri):
    dataset = _load(uri)
    if not isinstance(dataset, dtoolcore.DataSet):
        raise click.ClickException(
            "The dataset has not been frozen: only frozen datasets are "
            "signed")
    return dataset


def _when(timestamp):
    return datetime.datetime.fromtimestamp(
        float(timestamp), datetime.timezone.utc).strftime("%Y-%m-%d %H:%M UTC")


def _describe_creator(admin_metadata):
    """Return the line describing the creator the dataset names."""
    if admin_metadata.get("creator_id") is None:
        return "Creator:   none named (creator_username: {})".format(
            admin_metadata.get("creator_username"))
    return "Creator:   {} ({})".format(
        admin_metadata["creator_id"], admin_metadata.get("creator_scheme"))


def _describe_signature(record):
    """Return the line describing a signature as it is stored."""
    statement = record.get("statement", {})
    return "Signature: {} as {}, issued by {}".format(
        statement.get("subject"), statement.get("role"),
        record.get("issuer"))


def _signatures(dataset):
    return [
        (name, dataset.get_signature(name))
        for name in dataset.list_signature_names()
    ]


@click.group()
def identity():
    """Who created a dataset, and who signed it."""


@identity.command()
@click.argument("uri")
@click.option("--json", "as_json", is_flag=True,
              help="Print the named creator and the signature records.")
def show(uri, as_json):
    """Show the creator and the signatures of the dataset at URI.

    Signatures are shown as stored; use 'dtool identity verify' to check
    them.
    """
    dataset = _load(uri)
    signatures = []
    if isinstance(dataset, dtoolcore.DataSet):
        signatures = _signatures(dataset)
    if as_json:
        click.echo(json.dumps(
            {"creator": dataset.creator, "signatures": dict(signatures)},
            indent=2))
        return
    click.echo(_describe_creator(dataset.admin_metadata))
    for _, record in signatures:
        click.echo(_describe_signature(record))
    if not signatures:
        click.echo("Signature: none")


@identity.command(name="set")
@click.argument("uri")
@click.argument("identifier")
@click.option("--scheme",
              help="Kind of identity; not needed for an ORCID iD.")
def set_identity(uri, identifier, scheme):
    """Name IDENTIFIER, e.g. an ORCID iD, as creator of the dataset at URI.

    This is done while building a dataset: the creator is frozen with it
    and cannot be changed afterwards. Naming a creator is a claim; the
    creator backs it by signing the frozen dataset ('dtool identity sign').
    """
    scheme, identifier = normalise_identity(identifier, scheme)
    dataset = _load(uri)
    if not isinstance(dataset, dtoolcore.ProtoDataSet):
        raise click.ClickException(
            "The dataset has been frozen: its creator can no longer be "
            "named. Anyone can sign it with their identity "
            "('dtool identity sign').")
    try:
        dataset.put_creator(scheme, identifier)
    except Exception as e:  # storage brokers raise their own errors
        raise click.ClickException(str(e))
    click.echo("Creator of {} set to {}".format(dataset.name, identifier))


@identity.command()
@click.argument("uri")
@click.option("--keys", "keys_file", type=click.Path(exists=True),
              help="JSON Web Key Set with the public keys of the issuers, "
                   "instead of fetching them.")
def verify(uri, keys_file):
    """Verify the signatures of the dataset at URI.

    Checks each signature with the public key of its issuer, and that it
    was issued for the signer and for this dataset and its content. Fails
    if the dataset has no valid signature.
    """
    dataset = _load_frozen(uri)
    keys = None
    if keys_file:
        with open(keys_file) as fh:
            keys = json.load(fh)

    click.echo(_describe_creator(dataset.admin_metadata))
    creator_id = dataset.creator.get("creator_id")
    valid = []
    for name, record in _signatures(dataset):
        click.echo(_describe_signature(record))
        try:
            verified = dataset.verify_signature(name, keys=keys)
        except SignatureVerificationError as e:
            click.secho("  Not verified: {}".format(e), fg="red", err=True)
            continue
        valid.append(verified)
        click.secho("  Verified: signed {}; signature of {} is valid for "
                    "this dataset".format(
                        _when(verified["signed_at"]), verified["issuer"]),
                    fg="green")
        if verified["readme_changed"]:
            click.echo("  The README has changed since it was signed.")

    if not valid:
        click.secho("The dataset has no valid signature", fg="red", err=True)
        sys.exit(1)
    if creator_id is not None and not any(
            v["subject"] == creator_id and v["role"] == "creator"
            for v in valid):
        click.echo("The creator the dataset names has not signed it.")


@identity.command()
@click.argument("uri")
@click.option("--server-signed", is_flag=True,
              help="Let the dserver vouch for your login instead of asking "
                   "the identity provider for a signature.")
@click.option("--no-browser", is_flag=True,
              help="Do not open a web browser.")
def sign(uri, server_signed, no_browser):
    """Sign the dataset at URI as its creator.

    Needs a dserver you are logged in to: use a dserver:// URI. You sign
    with the identity you logged in with. With an identity provider that
    signs tokens (e.g. ORCID) you sign in a web browser, and the provider's
    signature is added to the dataset. Otherwise, or with --server-signed,
    the dserver signs that you did. Signing adds a signature to the
    dataset and changes nothing else.
    """
    dataset = _load_frozen(uri)
    request = getattr(dataset._storage_broker, "request_signature", None)
    if request is None:
        raise click.ClickException(
            "Signing needs a dserver the dataset is registered with: use "
            "its dserver:// URI")
    before = set(dataset.list_signature_names())

    try:
        answer = request(method="server" if server_signed else None)
    except Exception as e:
        raise click.ClickException(str(e))

    def new_signatures():
        current = dtoolcore.DataSet.from_uri(uri)
        return [
            current.get_signature(name)
            for name in current.list_signature_names() if name not in before
        ]

    url = answer.get("signing_url")
    if url:
        click.echo("Sign in a web browser: {}".format(url))
        if not no_browser:
            webbrowser.open(url)
        deadline = time.time() + SIGNING_TIMEOUT
        added = []
        while not added and time.time() < deadline:
            time.sleep(SIGNING_POLL_INTERVAL)
            added = new_signatures()
        if not added:
            raise click.ClickException(
                "The dataset has not been signed within {} minutes".format(
                    SIGNING_TIMEOUT // 60))
    else:
        added = [answer["signature"]] if answer.get("signature") \
            else new_signatures()

    if not added:
        raise click.ClickException("The dataset has not been signed")
    for record in added:
        click.echo("Signed by {} as {}, issued by {}".format(
            record["statement"]["subject"], record["statement"]["role"],
            record["issuer"]))
