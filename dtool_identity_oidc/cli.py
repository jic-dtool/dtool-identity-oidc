"""``dtool identity`` commands: the identity of the creator of a dataset.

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
from dtoolcore.identity import (
    IdentityVerificationError,
    has_claim,
    has_confirmation,
)

ORCID_ISSUER = "https://orcid.org"
_ORCID_ID = re.compile(r"^(\d{4}-){3}\d{3}[\dX]$")

CONFIRMATION_TIMEOUT = 300
CONFIRMATION_POLL_INTERVAL = 2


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


def _when(timestamp):
    return datetime.datetime.fromtimestamp(
        float(timestamp), datetime.timezone.utc).strftime("%Y-%m-%d %H:%M UTC")


def _describe(admin_metadata):
    """Return the lines describing the creator identity."""
    if not has_claim(admin_metadata):
        return ["No creator identity (creator_username: {})".format(
            admin_metadata.get("creator_username"))]
    lines = [
        "Creator:   {} ({})".format(
            admin_metadata["creator_id"], admin_metadata["creator_scheme"]),
        "Set:       {}".format(_when(admin_metadata["creator_set_at"])),
    ]
    if has_confirmation(admin_metadata):
        lines.append("Confirmed: {} by {}".format(
            _when(admin_metadata["creator_confirmed_at"]),
            admin_metadata["creator_confirmation_issuer"]))
    else:
        lines.append("Confirmed: no, this is a claim")
    return lines


@click.group()
def identity():
    """Identity of the creator of a dataset."""


@identity.command()
@click.argument("uri")
@click.option("--json", "as_json", is_flag=True,
              help="Print the creator keys of the administrative metadata.")
def show(uri, as_json):
    """Show who created the dataset at URI.

    A confirmed identity is shown as stored; use 'dtool identity verify' to
    check the signature of the confirmation.
    """
    dataset = _load(uri)
    if as_json:
        click.echo(json.dumps(dataset.creator, indent=2))
        return
    for line in _describe(dataset.admin_metadata):
        click.echo(line)


@identity.command(name="set")
@click.argument("uri")
@click.argument("identifier")
@click.option("--scheme",
              help="Kind of identity; not needed for an ORCID iD.")
@click.option("--replace-confirmed", is_flag=True,
              help="Replace an identity that has been confirmed.")
def set_identity(uri, identifier, scheme, replace_confirmed):
    """Set IDENTIFIER, e.g. an ORCID iD, as the creator of the dataset at URI.

    This is a claim; it works on frozen datasets, e.g. to add the identity
    to older datasets. 'dtool identity confirm' turns it into a confirmed
    identity.
    """
    scheme, identifier = normalise_identity(identifier, scheme)
    dataset = _load(uri)
    try:
        dataset.put_creator(
            scheme, identifier, replace_confirmed=replace_confirmed)
    except dtoolcore.DtoolCoreValueError as e:
        raise click.ClickException(
            "{}. Use --replace-confirmed to replace it.".format(e)
            if has_confirmation(dataset.admin_metadata) else str(e))
    except Exception as e:  # storage brokers raise their own errors
        raise click.ClickException(str(e))
    click.echo("Creator of {} set to {}".format(dataset.name, identifier))


@identity.command()
@click.argument("uri")
@click.option("--keys", "keys_file", type=click.Path(exists=True),
              help="JSON Web Key Set with the public keys of the issuer, "
                   "instead of fetching them.")
def verify(uri, keys_file):
    """Verify the confirmation of the creator of the dataset at URI.

    Checks the signature of the confirmation with the public key of its
    issuer, and that it was issued for the identity and for this dataset
    and its content.
    """
    dataset = _load(uri)
    if not isinstance(dataset, dtoolcore.DataSet):
        raise click.ClickException("The dataset has not been frozen")
    keys = None
    if keys_file:
        with open(keys_file) as fh:
            keys = json.load(fh)
    for line in _describe(dataset.admin_metadata):
        click.echo(line)
    try:
        claims = dataset.verify_creator(keys=keys)
    except IdentityVerificationError as e:
        click.secho("Not verified: {}".format(e), fg="red", err=True)
        sys.exit(1)
    click.secho("Verified:  signature of {} is valid for this dataset".format(
        claims["iss"]), fg="green")


@identity.command()
@click.argument("uri")
@click.option("--server-signed", is_flag=True,
              help="Let the dserver vouch for your login instead of asking "
                   "the identity provider for a signature.")
@click.option("--no-browser", is_flag=True,
              help="Do not open a web browser.")
def confirm(uri, server_signed, no_browser):
    """Confirm that you are the creator of the dataset at URI.

    Needs a dserver you are logged in to: use a dserver:// URI. With an
    identity provider that signs tokens (e.g. ORCID) you confirm in a web
    browser, and the provider's signature is stored in the dataset.
    Otherwise, or with --server-signed, the dserver signs.
    """
    dataset = _load(uri)
    if not isinstance(dataset, dtoolcore.DataSet):
        raise click.ClickException("The dataset has not been frozen")
    request = getattr(
        dataset._storage_broker, "request_creator_confirmation", None)
    if request is None:
        raise click.ClickException(
            "Confirming an identity needs a dserver the dataset is "
            "registered with: use its dserver:// URI")

    try:
        answer = request(method="server" if server_signed else None)
    except Exception as e:
        raise click.ClickException(str(e))

    url = answer.get("confirmation_url")
    if url:
        click.echo("Confirm in a web browser: {}".format(url))
        if not no_browser:
            webbrowser.open(url)
        deadline = time.time() + CONFIRMATION_TIMEOUT
        creator = {}
        while time.time() < deadline:
            time.sleep(CONFIRMATION_POLL_INTERVAL)
            creator = dtoolcore.DataSet.from_uri(uri).creator
            if has_confirmation(creator):
                break
        else:
            raise click.ClickException(
                "The identity has not been confirmed within {} "
                "minutes".format(CONFIRMATION_TIMEOUT // 60))
    else:
        creator = dtoolcore.DataSet.from_uri(uri).creator

    if not has_confirmation(creator):
        raise click.ClickException("The identity has not been confirmed")
    click.echo("Creator {} confirmed by {}".format(
        creator["creator_id"], creator["creator_confirmation_issuer"]))
