#!/usr/bin/env python3

import argparse
import base64
import hashlib
import json
import re
import shutil
import subprocess
import sys
import tempfile
import urllib.error
import urllib.request
from pathlib import Path


DEFAULT_METADATA = Path(__file__).resolve().parent.parent / "mds_metadata.json"
MAX_DOWNLOAD_BYTES = 8 * 1024 * 1024
MAX_CHAIN_DEPTH = 12


def normalize_identifier(value):
    if not isinstance(value, str):
        return ""
    return re.sub(r"[^0-9a-fA-F]", "", value).lower()


def entry_matches(entry, identifier):
    statement = entry.get("metadataStatement", {})
    values = [
        entry.get("aaguid"),
        statement.get("aaguid"),
        entry.get("attestationCertificateKeyIdentifiers"),
        statement.get("attestationCertificateKeyIdentifiers"),
        statement.get("authenticatorGetInfo", {}).get("aaguid"),
    ]
    for value in values:
        if isinstance(value, list):
            if identifier in {normalize_identifier(item) for item in value}:
                return True
        elif normalize_identifier(value) == identifier:
            return True
    return False


def find_entry(metadata, identifier):
    normalized = normalize_identifier(identifier)
    if not normalized:
        raise ValueError("AAGUID/key identifier must contain at least one hexadecimal character.")
    for entry in metadata.get("entries", []):
        if entry_matches(entry, normalized):
            return entry
    raise LookupError(f"No metadata entry found for identifier {identifier}")


def authenticator_name(entry):
    statement = entry.get("metadataStatement", {})
    friendly_names = statement.get("friendlyNames") or {}
    if isinstance(friendly_names, dict):
        for locale in ("en-US", "en"):
            if friendly_names.get(locale):
                return friendly_names[locale]
        if friendly_names:
            return next(iter(friendly_names.values()))
    return statement.get("description") or "<unnamed authenticator>"


def run_openssl(*args, input_bytes=None, check=True):
    try:
        completed = subprocess.run(
            ["openssl", *args],
            input=input_bytes,
            capture_output=True,
            check=False,
        )
    except FileNotFoundError as exc:
        raise RuntimeError("OpenSSL is required but was not found on PATH.") from exc
    if check and completed.returncode != 0:
        message = completed.stderr.decode("utf-8", "replace").strip()
        raise RuntimeError(message or f"openssl exited with status {completed.returncode}")
    return completed


def certificate_from_der(der, path):
    completed = run_openssl(
        "x509",
        "-inform",
        "DER",
        "-in",
        "/dev/stdin",
        "-out",
        str(path),
        input_bytes=der,
    )
    if completed.returncode != 0:
        return False
    return path.exists()


def certificate_from_pkcs7(data, path):
    try:
        completed = subprocess.run(
            [
                "openssl",
                "pkcs7",
                "-inform",
                "DER",
                "-in",
                "/dev/stdin",
                "-print_certs",
                "-out",
                str(path),
            ],
            input=data,
            capture_output=True,
            check=False,
        )
    except FileNotFoundError:
        return False
    return completed.returncode == 0 and path.exists()


def certificate_text(pem_path):
    return run_openssl("x509", "-in", str(pem_path), "-noout", "-text").stdout.decode(
        "utf-8", "replace"
    )


def certificate_field(pem_path, *fields):
    completed = run_openssl(
        "x509",
        "-in",
        str(pem_path),
        "-noout",
        *fields,
        check=False,
    )
    return completed.stdout.decode("utf-8", "replace").strip()


def certificate_subject(pem_path):
    return certificate_field(pem_path, "-subject", "-nameopt", "RFC2253").replace(
        "subject=", "", 1
    )


def certificate_issuer(pem_path):
    return certificate_field(pem_path, "-issuer", "-nameopt", "RFC2253").replace(
        "issuer=", "", 1
    )


def certificate_identity(pem_path):
    return {
        "subject": certificate_subject(pem_path),
        "issuer": certificate_issuer(pem_path),
    }


def certificate_sha256(pem_path):
    output = certificate_field(pem_path, "-fingerprint", "-sha256")
    return output.split("=", 1)[-1].strip() if "=" in output else output


def decode_der(base64_value, index):
    try:
        return base64.b64decode(base64_value, validate=True)
    except base64.binascii.Error:
        # Some metadata values use whitespace or a missing base64 pad.
        compact = "".join(base64_value.split())
        return base64.b64decode(compact + "=" * (-len(compact) % 4), validate=True)
    except Exception as exc:
        raise ValueError(f"Certificate {index} is not valid Base64 DER: {exc}") from exc


def extract_aia_urls(text):
    urls = []
    for match in re.findall(r"(?:CA Issuers|caIssuers)[^\n]*?URI:([^\s]+)", text):
        urls.append(match.strip())
    for match in re.findall(r"URI:(https?://[^\s]+)", text, flags=re.IGNORECASE):
        url = match.rstrip(",")
        if url not in urls:
            urls.append(url)
    return urls


def download_certificate(url):
    if not url.lower().startswith(("https://", "http://")):
        raise ValueError(f"Unsupported AIA URL: {url}")
    request = urllib.request.Request(
        url,
        headers={"Accept": "application/pkix-cert, application/pkcs7-mime, application/x-x509-ca-cert, application/pem-certificate-chain"},
    )
    with urllib.request.urlopen(request, timeout=15) as response:
        data = response.read(MAX_DOWNLOAD_BYTES + 1)
    if len(data) > MAX_DOWNLOAD_BYTES:
        raise ValueError(f"Downloaded certificate is larger than {MAX_DOWNLOAD_BYTES} bytes.")
    return data


def normalize_dn(value):
    return re.sub(r"\s+", "", value).strip().lower()


def discover_issuer_chain(initial_paths, workdir, allow_network):
    downloaded = []
    queue = list(initial_paths)
    seen_subjects = set()

    for _ in range(MAX_CHAIN_DEPTH):
        if not queue:
            break
        pem_path = queue.pop(0)
        identity = certificate_identity(pem_path)
        subject_key = normalize_dn(identity["subject"])
        if subject_key in seen_subjects:
            continue
        seen_subjects.add(subject_key)

        if normalize_dn(identity["subject"]) == normalize_dn(identity["issuer"]):
            continue

        existing_match = None
        for candidate in initial_paths + downloaded:
            candidate_identity = certificate_identity(candidate)
            if normalize_dn(candidate_identity["subject"]) == normalize_dn(identity["issuer"]):
                existing_match = candidate
                break
        if existing_match:
            queue.append(existing_match)
            continue

        if not allow_network:
            continue
        text = certificate_text(pem_path)
        aia_urls = extract_aia_urls(text)
        added = False
        for url in aia_urls:
            try:
                data = download_certificate(url)
                candidate_path = workdir / f"aia-{len(downloaded) + 1}.pem"
                if data.lstrip().startswith(b"-----BEGIN"):
                    candidate_path.write_bytes(data)
                else:
                    candidate_path.unlink(missing_ok=True)
                    if not certificate_from_pkcs7(data, candidate_path):
                        if not certificate_from_der(data, candidate_path):
                            continue
                candidate_identity = certificate_identity(candidate_path)
                if normalize_dn(candidate_identity["subject"]) == normalize_dn(identity["issuer"]):
                    downloaded.append(candidate_path)
                    queue.append(candidate_path)
                    added = True
                    break
            except (urllib.error.URLError, urllib.error.HTTPError, TimeoutError, OSError, ValueError, RuntimeError):
                continue
        if not added:
            continue
    return downloaded


def print_certificate_summary(index, pem_path):
    text = certificate_text(pem_path)
    identity = certificate_identity(pem_path)
    print(f"\nCertificate {index}:")
    print(f"  Subject:    {identity['subject']}")
    print(f"  Issuer:     {identity['issuer']}")
    print(f"  Serial:     {certificate_field(pem_path, '-serial').replace('serial=', '', 1)}")
    print(f"  Valid from: {certificate_field(pem_path, '-startdate').replace('notBefore=', '', 1)}")
    print(f"  Valid to:   {certificate_field(pem_path, '-enddate').replace('notAfter=', '', 1)}")
    print(f"  SHA-256:    {certificate_sha256(pem_path)}")

    public_key = re.search(r"Public-Key:\s*\(([^)]+)\)", text)
    signature = re.search(r"Signature Algorithm:\s*([^\n]+)", text)
    if public_key:
        print(f"  Public key: {public_key.group(1)}")
    if signature:
        print(f"  Signature:  {signature.group(1).strip()}")


def find_system_ca_file():
    candidates = (
        "/etc/ssl/cert.pem",
        "/etc/ssl/certs/ca-certificates.crt",
        "/usr/local/etc/openssl/cert.pem",
    )
    for candidate in candidates:
        path = Path(candidate)
        if path.is_file():
            return path
    return None


def verify_chain(pem_path, initial_paths, downloaded, workdir):
    untrusted_path = workdir / "untrusted.pem"
    untrusted_paths = [path for path in initial_paths + downloaded if path != pem_path]
    with untrusted_path.open("wb") as output:
        for path in untrusted_paths:
            output.write(path.read_bytes())
            output.write(b"\n")

    ca_file = workdir / "trusted.pem"
    system_ca = find_system_ca_file()
    if system_ca:
        ca_file.write_bytes(system_ca.read_bytes())
    else:
        ca_file.write_bytes(b"")
    with ca_file.open("ab") as output:
        for path in initial_paths + downloaded:
            identity = certificate_identity(path)
            if normalize_dn(identity["subject"]) == normalize_dn(identity["issuer"]):
                output.write(path.read_bytes())
                output.write(b"\n")

    args = [
        "verify",
        "-verbose",
        "-show_chain",
        "-trusted_first",
        "-purpose",
        "any",
        "-CAfile",
        str(ca_file),
        "-untrusted",
        str(untrusted_path),
        str(pem_path),
    ]
    completed = run_openssl(*args, check=False)
    return completed.returncode == 0, (completed.stdout + completed.stderr).decode(
        "utf-8", "replace"
    ).strip()


def main():
    parser = argparse.ArgumentParser(
        description="Find FIDO metadata by AAGUID/key identifier and inspect its attestation certificates."
    )
    parser.add_argument("identifier", help="AAGUID or attestation certificate key identifier")
    parser.add_argument(
        "--metadata",
        default=str(DEFAULT_METADATA),
        help=f"Metadata JSON path (default: {DEFAULT_METADATA})",
    )
    parser.add_argument(
        "--no-network",
        action="store_true",
        help="Do not download missing issuer certificates.",
    )
    args = parser.parse_args()

    if shutil.which("openssl") is None:
        parser.error("OpenSSL is required but was not found on PATH.")

    try:
        with open(args.metadata, "r", encoding="utf-8") as metadata_file:
            metadata = json.load(metadata_file)
        entry = find_entry(metadata, args.identifier)
    except (OSError, json.JSONDecodeError, LookupError, ValueError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    statement = entry.get("metadataStatement", {})
    print(f"Authenticator: {authenticator_name(entry)}")
    print(f"Identifier:    {args.identifier}")

    certificates = statement.get("attestationRootCertificates") or []
    if not certificates:
        print("Attestation root certificates: none")
        return 0

    overall_success = True
    with tempfile.TemporaryDirectory(prefix="fido-cert-chain-") as temp_dir:
        workdir = Path(temp_dir)
        initial_paths = []
        for index, base64_value in enumerate(certificates, start=1):
            try:
                der = decode_der(base64_value, index)
            except (ValueError, base64.binascii.Error) as exc:
                print(f"\nCertificate {index}:")
                print(f"  Error: {exc}")
                overall_success = False
                continue

            pem_path = workdir / f"attestation-{index}.pem"
            try:
                if not certificate_from_der(der, pem_path):
                    raise ValueError("OpenSSL could not decode the DER certificate.")
            except (RuntimeError, ValueError) as exc:
                print(f"\nCertificate {index}:")
                print(f"  Error: {exc}")
                overall_success = False
                continue

            initial_paths.append(pem_path)
            print_certificate_summary(index, pem_path)

        downloaded = discover_issuer_chain(
            initial_paths, workdir, allow_network=not args.no_network
        )
        if downloaded:
            print("\nDownloaded issuer certificates:")
            for index, path in enumerate(downloaded, start=1):
                identity = certificate_identity(path)
                print(f"  {index}. {identity['subject']}")

        for index, pem_path in enumerate(initial_paths, start=1):
            valid, verify_output = verify_chain(
                pem_path, initial_paths, downloaded, workdir
            )
            print(f"\nChain verification for certificate {index}:")
            print(verify_output)
            print(f"Result: {'VALID' if valid else 'INVALID'}")
            overall_success = overall_success and valid

    return 0 if overall_success else 1


if __name__ == "__main__":
    raise SystemExit(main())
