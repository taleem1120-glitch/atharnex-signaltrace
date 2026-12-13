"""Sign and verify scoped SignalTrace audit checkpoints with Ed25519."""
import argparse
import base64
import binascii
import getpass
from hashlib import sha256
import json
from pathlib import Path
import re
import sys

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from signaltrace import EvidenceError, _stable_evidence, canonical_json, load_json, verify_audit, verify_case_manifest, verify_case_files

SCHEMA = 'atharnex.signaltrace.signed-checkpoint.v1'
IDENTIFIER = re.compile(r'[A-Za-z0-9][A-Za-z0-9._:-]{0,119}\Z')
MAX_KEY_BYTES = 8192
MAX_TRUST_ENTRIES = 128


def _valid_id(value):
    return isinstance(value, str) and IDENTIFIER.fullmatch(value)


def _fingerprint(key):
    raw = key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return sha256(raw).hexdigest()


def _trusted_entry(registry, fingerprint, scope):
    if not isinstance(registry, list) or len(registry) > MAX_TRUST_ENTRIES:
        raise EvidenceError('Invalid trusted operator registry.')
    matches = [entry for entry in registry if isinstance(entry, dict)
               and entry.get('key_id') == fingerprint]
    if len(matches) != 1:
        raise EvidenceError('Key must have exactly one trusted registration.')
    entry = matches[0]
    scopes = entry.get('scopes')
    if (entry.get('status') != 'active' or entry.get('role') != 'checkpoint_signer'
            or not _valid_id(entry.get('operator_id')) or not isinstance(scopes, list)
            or scope not in scopes):
        raise EvidenceError('Operator key is revoked or unauthorized for this scope.')
    pem = entry.get('public_key_pem')
    if not isinstance(pem, str) or len(pem) > MAX_KEY_BYTES:
        raise EvidenceError('Invalid registered public key.')
    key = serialization.load_pem_public_key(pem.encode('ascii'))
    if not isinstance(key, Ed25519PublicKey) or _fingerprint(key) != fingerprint:
        raise EvidenceError('Registered public key does not match its fingerprint.')
    return entry, key


def _checkpoint_body(log, scope, operator, fingerprint):
    if not _valid_id(scope) or not verify_audit(log) or not log['entries']:
        raise EvidenceError('Checkpoint requires a valid scope and nonempty audit.')
    return {'schema': SCHEMA, 'scope': scope, 'operator_id': operator, 'key_id': fingerprint,
            'audit_head_sha256': log['head_sha256'], 'audit_count': len(log['entries'])}


def sign_checkpoint(log, scope, private_key, registry):
    if not isinstance(private_key, Ed25519PrivateKey):
        raise EvidenceError('An Ed25519 signing key is required.')
    fingerprint = _fingerprint(private_key.public_key())
    entry, _ = _trusted_entry(registry, fingerprint, scope)
    body = _checkpoint_body(log, scope, entry['operator_id'], fingerprint)
    return {**body, 'signature': base64.b64encode(private_key.sign(canonical_json(body))).decode('ascii')}


def verify_checkpoint(log, checkpoint, scope, registry, *, expected_head=None):
    if not isinstance(checkpoint, dict):
        raise EvidenceError('Invalid checkpoint.')
    fingerprint = checkpoint.get('key_id')
    entry, key = _trusted_entry(registry, fingerprint, scope)
    expected = _checkpoint_body(log, scope, entry['operator_id'], fingerprint)
    body = {name: value for name, value in checkpoint.items() if name != 'signature'}
    if canonical_json(body) != canonical_json(expected):
        raise EvidenceError('Checkpoint does not match the requested audit, scope and signer.')
    if expected_head is not None and not verify_audit(log, expected_head=expected_head):
        raise EvidenceError('Audit does not match the independently retained latest head.')
    encoded = checkpoint.get('signature')
    if not isinstance(encoded, str) or len(encoded) != 88:
        raise EvidenceError('Invalid Ed25519 signature encoding.')
    try:
        signature = base64.b64decode(encoded, validate=True)
        if base64.b64encode(signature).decode('ascii') != encoded:
            raise ValueError('Noncanonical signature encoding')
        key.verify(signature, canonical_json(expected))
    except (InvalidSignature, ValueError, binascii.Error) as error:
        raise EvidenceError('Checkpoint signature verification failed.') from error
    return expected


def review_handoff(log, checkpoint, scope, registry, manifest, directory, *, expected_head):
    """Verify the signed transfer event binds this exact case to its received files."""
    if expected_head is None:
        raise EvidenceError('An independently retained audit head is required.')
    signer = verify_checkpoint(log, checkpoint, scope, registry, expected_head=expected_head)
    if not verify_case_manifest(manifest):
        raise EvidenceError('Invalid case manifest.')
    event = log['entries'][-1]['event']
    if (event.get('action') != 'transfer'
            or event.get('case_manifest_sha256') != manifest['manifest_sha256']):
        raise EvidenceError('Signed transfer does not bind this case manifest.')
    verification = verify_case_files(manifest, directory)
    return {'verified': verification['files_verified'], 'checkpoint': signer,
            'case_manifest_sha256': manifest['manifest_sha256'], **verification}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest='command', required=True)
    signing = sub.add_parser('sign')
    signing.add_argument('audit')
    signing.add_argument('registry')
    signing.add_argument('scope')
    signing.add_argument('encrypted_private_key', type=Path)
    signing.add_argument('new_checkpoint', type=Path)
    verification = sub.add_parser('verify')
    verification.add_argument('audit')
    verification.add_argument('registry')
    verification.add_argument('scope')
    verification.add_argument('checkpoint')
    verification.add_argument('--expected-head')
    handoff = sub.add_parser('verify-handoff')
    for arg in ('audit', 'registry', 'scope', 'checkpoint', 'manifest', 'evidence_dir'):
        handoff.add_argument(arg)
    handoff.add_argument('--expected-head', required=True)
    args = parser.parse_args()
    try:
        log = load_json(args.audit)
        registry = load_json(args.registry)
        if args.command == 'sign':
            if not sys.stdin.isatty() or not sys.stderr.isatty():
                raise EvidenceError('Signing requires a private interactive terminal for the passphrase.')
            with _stable_evidence(args.encrypted_private_key) as (stream, _):
                pem = stream.read(MAX_KEY_BYTES + 1)
            if len(pem) > MAX_KEY_BYTES or not pem.startswith(b'-----BEGIN ENCRYPTED PRIVATE KEY-----'):
                raise EvidenceError('An encrypted PKCS#8 PEM key within the size limit is required.')
            password = getpass.getpass('Signing key passphrase: ').encode()
            key = serialization.load_pem_private_key(pem, password)
            document = sign_checkpoint(log, args.scope, key, registry)
            with args.new_checkpoint.open('x', encoding='utf-8') as output:
                json.dump(document, output, indent=2)
                output.write('\n')
        elif args.command == 'verify-handoff':
            result = review_handoff(log, load_json(args.checkpoint), args.scope, registry,
                                    load_json(args.manifest), args.evidence_dir,
                                    expected_head=args.expected_head)
            print(json.dumps(result, ensure_ascii=False, indent=2))
            if not result['verified']:
                raise SystemExit(1)
        else:
            result = verify_checkpoint(log, load_json(args.checkpoint), args.scope, registry,
                                       expected_head=args.expected_head)
            print(json.dumps({'signature_verified': True, **result}))
    except (OSError, TypeError, ValueError, UnicodeError):
        parser.exit(1, 'Checkpoint operation rejected. Check trusted scope, key, audit and input files.\n')


if __name__ == '__main__':
    main()
