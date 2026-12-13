"""Sign and verify scoped SignalTrace audit checkpoints with Ed25519."""
import argparse
import base64
import binascii
import getpass
from hashlib import sha256
from datetime import datetime, timezone
import json
from pathlib import Path
import re
import sys

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from signaltrace import MAX_EVIDENCE_BYTES, MAX_LOCAL_EVIDENCE_BYTES, EvidenceError, _stable_evidence, canonical_json, load_json, verify_audit, verify_case_manifest, verify_case_files

SCHEMA = 'atharnex.signaltrace.signed-checkpoint.v1'
IDENTIFIER = re.compile(r'[A-Za-z0-9][A-Za-z0-9._:-]{0,119}\Z')
MAX_KEY_BYTES = 8192
MAX_TRUST_ENTRIES = 128


def _valid_id(value):
    return isinstance(value, str) and IDENTIFIER.fullmatch(value)


def _fingerprint(key):
    raw = key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return sha256(raw).hexdigest()


def _parse_utc(value):
    if not isinstance(value, str) or not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z", value):
        raise EvidenceError('Use a canonical UTC timestamp with whole seconds.')
    return datetime.fromisoformat(value[:-1] + '+00:00')


def _active_for_observation(entry, observed):
    status = entry.get('status')
    if observed is None:
        return status == 'active'
    if status not in ('active', 'retired', 'revoked'):
        return False
    start = _parse_utc(entry.get('valid_from'))
    end = _parse_utc(entry.get('valid_until'))
    if not start <= observed < end:
        return False
    revocation = entry.get('revoked_at')
    if status == 'revoked':
        return observed < _parse_utc(revocation)
    return revocation is None


def _trusted_entry(registry, fingerprint, scope, *, role="checkpoint_signer", observed=None):
    if not isinstance(registry, list) or len(registry) > MAX_TRUST_ENTRIES:
        raise EvidenceError('Invalid trusted operator registry.')
    matches = [entry for entry in registry if isinstance(entry, dict)
               and entry.get('key_id') == fingerprint]
    if len(matches) != 1:
        raise EvidenceError('Key must have exactly one trusted registration.')
    entry = matches[0]
    scopes = entry.get('scopes')
    if (not _active_for_observation(entry, observed) or entry.get('role') != role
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
    return _verify_checkpoint_at(log, checkpoint, scope, registry, expected_head, None)


def _verify_checkpoint_at(log, checkpoint, scope, registry, expected_head, observed):
    if not isinstance(checkpoint, dict):
        raise EvidenceError('Invalid checkpoint.')
    fingerprint = checkpoint.get('key_id')
    entry, key = _trusted_entry(registry, fingerprint, scope, observed=observed)
    expected = _checkpoint_body(log, scope, entry['operator_id'], fingerprint)
    body = {name: value for name, value in checkpoint.items() if name != 'signature'}
    if canonical_json(body) != canonical_json(expected):
        raise EvidenceError('Checkpoint does not match the requested audit, scope and signer.')
    if expected_head is not None and not verify_audit(log, expected_head=expected_head):
        raise EvidenceError('Audit does not match the independently retained latest head.')
    _verify_signature(checkpoint, expected, key)
    return expected


def _verify_signature(document, expected, key):
    encoded = document.get('signature')
    if not isinstance(encoded, str) or len(encoded) != 88:
        raise EvidenceError('Invalid Ed25519 signature encoding.')
    try:
        signature = base64.b64decode(encoded, validate=True)
        if base64.b64encode(signature).decode('ascii') != encoded:
            raise ValueError('Noncanonical signature encoding')
        key.verify(signature, canonical_json(expected))
    except (InvalidSignature, ValueError, binascii.Error) as error:
        raise EvidenceError('Checkpoint signature verification failed.') from error


def _verify_transfer(log, checkpoint, scope, registry, manifest, expected_head, *, observed=None):
    if expected_head is None:
        raise EvidenceError('An independently retained audit head is required.')
    signer = _verify_checkpoint_at(log, checkpoint, scope, registry, expected_head, observed)
    if not verify_case_manifest(manifest):
        raise EvidenceError('Invalid case manifest.')
    event = log['entries'][-1]['event']
    if (event.get('action') != 'transfer'
            or event.get('case_manifest_sha256') != manifest['manifest_sha256']):
        raise EvidenceError('Signed transfer does not bind this case manifest.')
    return signer


def review_handoff(log, checkpoint, scope, registry, manifest, directory, *, expected_head, max_bytes=MAX_EVIDENCE_BYTES):
    """Verify the signed transfer event binds this exact case to its received files."""
    signer = _verify_transfer(log, checkpoint, scope, registry, manifest, expected_head)
    verification = verify_case_files(manifest, directory, max_bytes=max_bytes)
    return {'verified': verification['files_verified'], 'checkpoint': signer,
            'case_manifest_sha256': manifest['manifest_sha256'], **verification}


def _receipt_body(checkpoint, manifest, sender, receiver, key_id):
    if sender['key_id'] == key_id or sender['operator_id'] == receiver['operator_id']:
        raise EvidenceError('The sender and recipient must have distinct registered identities and keys.')
    return {
        'schema': 'atharnex.signaltrace.handoff-receipt.v1',
        'scope': sender['scope'],
        'transfer_checkpoint_sha256': sha256(canonical_json(checkpoint)).hexdigest(),
        'case_manifest_sha256': manifest['manifest_sha256'],
        'recipient_operator_id': receiver['operator_id'],
        'recipient_key_id': key_id,
    }


def accept_handoff(log, checkpoint, scope, registry, manifest, directory, private_key, *, expected_head, max_bytes=MAX_EVIDENCE_BYTES):
    if not isinstance(private_key, Ed25519PrivateKey):
        raise EvidenceError('An Ed25519 recipient key is required.')
    result = review_handoff(log, checkpoint, scope, registry, manifest, directory,
                            expected_head=expected_head, max_bytes=max_bytes)
    if not result['verified']:
        raise EvidenceError('Received evidence does not match the signed handoff.')
    fingerprint = _fingerprint(private_key.public_key())
    receiver, _ = _trusted_entry(registry, fingerprint, scope, role='receipt_signer')
    body = _receipt_body(checkpoint, manifest, result['checkpoint'], receiver, fingerprint)
    return {**body, 'signature': base64.b64encode(private_key.sign(canonical_json(body))).decode('ascii')}


def verify_receipt(log, checkpoint, scope, registry, manifest, receipt, *, expected_head):
    sender = _verify_transfer(log, checkpoint, scope, registry, manifest, expected_head)
    return _verify_bound_receipt(checkpoint, scope, registry, manifest, receipt, sender)


def _verify_bound_receipt(checkpoint, scope, registry, manifest, receipt, sender, *, observed=None):
    if not isinstance(receipt, dict):
        raise EvidenceError('Invalid receipt.')
    fingerprint = receipt.get('recipient_key_id')
    receiver, key = _trusted_entry(registry, fingerprint, scope, role='receipt_signer', observed=observed)
    expected = _receipt_body(checkpoint, manifest, sender, receiver, fingerprint)
    body = {name: value for name, value in receipt.items() if name != 'signature'}
    if canonical_json(body) != canonical_json(expected):
        raise EvidenceError('Receipt does not match the exact signed transfer.')
    _verify_signature(receipt, expected, key)
    return expected


def verify_handoff_chain(chain, scope, registry, manifest, *, expected_final_receipt,
                         expected_registry_sha256=None):
    """Verify a sequence of handoffs against the independently retained final receipt digest."""
    if not isinstance(expected_final_receipt, str) or not re.fullmatch(r'[0-9a-f]{64}', expected_final_receipt):
        raise EvidenceError('A retained final receipt SHA-256 is required.')
    if not isinstance(chain, list) or not 1 <= len(chain) <= MAX_TRUST_ENTRIES:
        raise EvidenceError('A chain must contain 1–128 handoffs.')

    previous_digest = None
    previous_recipient = None
    transfers = []
    historical = expected_registry_sha256 is not None
    required_fields = {'audit', 'checkpoint', 'receipt'}
    if historical:
        required_fields.add('observation')
    for link in chain:
        if not isinstance(link, dict) or set(link) != required_fields:
            raise EvidenceError('Invalid handoff chain entry.')
        log, checkpoint, receipt = link['audit'], link['checkpoint'], link['receipt']
        if not isinstance(log, dict) or not isinstance(log.get('head_sha256'), str):
            raise EvidenceError('Invalid handoff audit.')
        observation_time = None
        if historical:
            result = verify_historical_receipt(
                log, checkpoint, scope, registry, manifest, receipt, link['observation'],
                expected_head=log['head_sha256'], expected_registry_sha256=expected_registry_sha256)
            sender, recipient = result['checkpoint'], result['receipt']
            observation_time = result['observed_at']
        else:
            sender = _verify_transfer(log, checkpoint, scope, registry, manifest, log['head_sha256'])
            recipient = _verify_bound_receipt(checkpoint, scope, registry, manifest, receipt, sender)
        event = log['entries'][-1]['event']
        if event.get('previous_receipt_sha256') != previous_digest:
            raise EvidenceError('Transfer does not link to the previous receipt.')
        if previous_recipient is not None and sender['operator_id'] != previous_recipient:
            raise EvidenceError('Transfer sender must be the previous recipient.')
        previous_digest = sha256(canonical_json(receipt)).hexdigest()
        previous_recipient = recipient['recipient_operator_id']
        transfers.append({'sender': sender['operator_id'], 'recipient': previous_recipient,
                          'receipt_sha256': previous_digest})
        if observation_time is not None:
            transfers[-1]['observed_at'] = observation_time

    if previous_digest != expected_final_receipt:
        raise EvidenceError('Final receipt does not match the independently retained digest.')
    result = {'chain_verified': True, 'scope': scope, 'transfers': transfers,
              'final_receipt_sha256': previous_digest}
    if historical:
        result['historical_chain_verified'] = True
    return result


def _observation_body(checkpoint, scope, witness, key_id, observed_at, receipt=None):
    body = {
        'schema': 'atharnex.signaltrace.time-observation.v1',
        'scope': scope,
        'checkpoint_sha256': sha256(canonical_json(checkpoint)).hexdigest(),
        'witness_operator_id': witness['operator_id'],
        'witness_key_id': key_id,
        'observed_at': observed_at,
    }
    if receipt is not None:
        body['schema'] = 'atharnex.signaltrace.receipt-time-observation.v1'
        body['receipt_sha256'] = sha256(canonical_json(receipt)).hexdigest()
    return body


def _require_independent_witness(signer, witness, key_id):
    if signer['key_id'] == key_id or signer['operator_id'] == witness['operator_id']:
        raise EvidenceError('A separate trusted time witness is required.')


def attest_checkpoint(log, checkpoint, scope, registry, private_key, *, expected_head):
    if expected_head is None or not isinstance(private_key, Ed25519PrivateKey):
        raise EvidenceError('A retained audit head and Ed25519 witness key are required.')
    at = datetime.now(timezone.utc).replace(microsecond=0)
    signer = verify_checkpoint(log, checkpoint, scope, registry, expected_head=expected_head)
    _trusted_entry(registry, signer['key_id'], scope, observed=at)
    key_id = _fingerprint(private_key.public_key())
    witness, _ = _trusted_entry(registry, key_id, scope, role='time_witness')
    _trusted_entry(registry, key_id, scope, role='time_witness', observed=at)
    _require_independent_witness(signer, witness, key_id)
    body = _observation_body(checkpoint, scope, witness, key_id, at.strftime('%Y-%m-%dT%H:%M:%SZ'))
    return {**body, 'signature': base64.b64encode(private_key.sign(canonical_json(body))).decode('ascii')}


def verify_historical_checkpoint(log, checkpoint, scope, registry, observation, *,
                                 expected_head, expected_registry_sha256):
    at, witness, key_id = _verify_observation(checkpoint, scope, registry, observation,
                                             expected_head, expected_registry_sha256)
    signer = _verify_checkpoint_at(log, checkpoint, scope, registry, expected_head, at)
    _require_independent_witness(signer, witness, key_id)
    return {'historical_checkpoint_verified': True, 'observed_at': observation['observed_at'],
            'witness_operator_id': witness['operator_id'], 'checkpoint': signer}


def _verify_observation(checkpoint, scope, registry, observation, expected_head,
                        expected_registry_sha256, *, receipt=None):
    if expected_head is None or not isinstance(observation, dict):
        raise EvidenceError('A retained audit head and signed observation are required.')
    if sha256(canonical_json(registry)).hexdigest() != expected_registry_sha256:
        raise EvidenceError('Historical trust registry does not match its independently retained digest.')
    observed_at = observation.get('observed_at')
    at = _parse_utc(observed_at)
    if at > datetime.now(timezone.utc):
        raise EvidenceError('Future witness time is invalid.')
    key_id = observation.get('witness_key_id')
    witness, pub = _trusted_entry(registry, key_id, scope, role='time_witness')
    _trusted_entry(registry, key_id, scope, role='time_witness', observed=at)
    expected = _observation_body(checkpoint, scope, witness, key_id, observed_at, receipt)
    body = {name: value for name, value in observation.items() if name != 'signature'}
    if canonical_json(body) != canonical_json(expected):
        raise EvidenceError('Observation does not bind the exact signed checkpoint.')
    _verify_signature(observation, expected, pub)
    return at, witness, key_id


def attest_receipt(log, checkpoint, scope, registry, manifest, receipt, private_key, *, expected_head):
    if not isinstance(private_key, Ed25519PrivateKey):
        raise EvidenceError('An Ed25519 witness key is required.')
    at = datetime.now(timezone.utc).replace(microsecond=0)
    sender = _verify_transfer(log, checkpoint, scope, registry, manifest, expected_head)
    recipient = _verify_bound_receipt(checkpoint, scope, registry, manifest, receipt, sender)
    _trusted_entry(registry, sender['key_id'], scope, observed=at)
    _trusted_entry(registry, recipient['recipient_key_id'], scope, role='receipt_signer', observed=at)
    fingerprint = _fingerprint(private_key.public_key())
    witness, _ = _trusted_entry(registry, fingerprint, scope, role='time_witness')
    _trusted_entry(registry, fingerprint, scope, role='time_witness', observed=at)
    _require_independent_witness(sender, witness, fingerprint)
    _require_independent_witness({'key_id': recipient['recipient_key_id'],
                                  'operator_id': recipient['recipient_operator_id']}, witness, fingerprint)
    body = _observation_body(checkpoint, scope, witness, fingerprint, at.strftime('%Y-%m-%dT%H:%M:%SZ'), receipt)
    return {**body, 'signature': base64.b64encode(private_key.sign(canonical_json(body))).decode('ascii')}


def verify_historical_receipt(log, checkpoint, scope, registry, manifest, receipt, observation, *,
                              expected_head, expected_registry_sha256):
    if not isinstance(receipt, dict):
        raise EvidenceError('Invalid receipt.')
    at, witness, key_id = _verify_observation(checkpoint, scope, registry, observation,
                                             expected_head, expected_registry_sha256, receipt=receipt)
    sender = _verify_transfer(log, checkpoint, scope, registry, manifest, expected_head, observed=at)
    recipient = _verify_bound_receipt(checkpoint, scope, registry, manifest, receipt, sender, observed=at)
    _require_independent_witness(sender, witness, key_id)
    _require_independent_witness({'key_id': recipient['recipient_key_id'],
                                  'operator_id': recipient['recipient_operator_id']}, witness, key_id)
    return {'historical_receipt_verified': True, 'observed_at': observation['observed_at'],
            'witness_operator_id': witness['operator_id'], 'receipt': recipient, 'checkpoint': sender}


def _read_signing_key(path):
    if not sys.stdin.isatty() or not sys.stderr.isatty():
        raise EvidenceError('Signing requires a private interactive terminal for the passphrase.')
    with _stable_evidence(path) as (stream, _):
        pem = stream.read(MAX_KEY_BYTES + 1)
    if len(pem) > MAX_KEY_BYTES or not pem.startswith(b'-----BEGIN ENCRYPTED PRIVATE KEY-----'):
        raise EvidenceError('An encrypted PKCS#8 PEM key within the size limit is required.')
    return serialization.load_pem_private_key(pem, getpass.getpass('Signing key passphrase: ').encode())


def _save_signed(document, path):
    with path.open('x', encoding='utf-8') as output:
        json.dump(document, output, indent=2)
        output.write('\n')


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
    for action in ('verify-handoff', 'accept-handoff', 'verify-receipt'):
        command = sub.add_parser(action)
        for arg in ('audit', 'registry', 'scope', 'checkpoint', 'manifest'):
            command.add_argument(arg)
        command.add_argument('--expected-head', required=True)
        if action != 'verify-receipt':
            command.add_argument('evidence_dir')
            command.add_argument('--large-files', action='store_true', help='Allow local evidence files up to 1 GiB each')
        if action == 'accept-handoff':
            command.add_argument('encrypted_private_key', type=Path)
            command.add_argument('new_receipt', type=Path)
        elif action == 'verify-receipt':
            command.add_argument('receipt')
    for action in ('attest-checkpoint', 'verify-historical', 'attest-receipt', 'verify-historical-receipt'):
        command = sub.add_parser(action)
        for arg in ('audit', 'registry', 'scope', 'checkpoint'):
            command.add_argument(arg)
        command.add_argument('--expected-head', required=True)
        if action.endswith('receipt'):
            command.add_argument('manifest')
            command.add_argument('receipt')
        if action.startswith('attest-'):
            command.add_argument('encrypted_private_key', type=Path)
            command.add_argument('new_observation', type=Path)
        else:
            command.add_argument('observation')
            command.add_argument('--expected-registry-sha256', required=True)
    chain = sub.add_parser('verify-chain')
    for arg in ('chain', 'registry', 'scope', 'manifest'):
        chain.add_argument(arg)
    chain.add_argument('--expected-final-receipt', required=True)
    chain.add_argument('--expected-registry-sha256', help='Enable historical mode with a verified signed observation per link')
    args = parser.parse_args()
    max_bytes = MAX_LOCAL_EVIDENCE_BYTES if getattr(args, "large_files", False) else MAX_EVIDENCE_BYTES
    try:
        registry = load_json(args.registry)
        if args.command == 'verify-chain':
            result = verify_handoff_chain(load_json(args.chain), args.scope, registry,
                                          load_json(args.manifest), expected_final_receipt=args.expected_final_receipt,
                                          expected_registry_sha256=args.expected_registry_sha256)
            print(json.dumps(result))
            return
        log = load_json(args.audit)
        if args.command == 'sign':
            key = _read_signing_key(args.encrypted_private_key)
            _save_signed(sign_checkpoint(log, args.scope, key, registry), args.new_checkpoint)
        elif args.command == 'attest-checkpoint':
            key = _read_signing_key(args.encrypted_private_key)
            observation = attest_checkpoint(log, load_json(args.checkpoint), args.scope, registry,
                                            key, expected_head=args.expected_head)
            _save_signed(observation, args.new_observation)
        elif args.command == 'verify-historical':
            result = verify_historical_checkpoint(
                log, load_json(args.checkpoint), args.scope, registry, load_json(args.observation),
                expected_head=args.expected_head, expected_registry_sha256=args.expected_registry_sha256)
            print(json.dumps(result))
        elif args.command in ('attest-receipt', 'verify-historical-receipt'):
            common = (log, load_json(args.checkpoint), args.scope, registry,
                      load_json(args.manifest), load_json(args.receipt))
            if args.command == 'attest-receipt':
                observation = attest_receipt(*common, _read_signing_key(args.encrypted_private_key),
                                             expected_head=args.expected_head)
                _save_signed(observation, args.new_observation)
            else:
                result = verify_historical_receipt(
                    *common, load_json(args.observation), expected_head=args.expected_head,
                    expected_registry_sha256=args.expected_registry_sha256)
                print(json.dumps(result))
        elif args.command in ('verify-handoff', 'accept-handoff', 'verify-receipt'):
            checkpoint = load_json(args.checkpoint)
            manifest = load_json(args.manifest)
            if args.command == 'accept-handoff':
                key = _read_signing_key(args.encrypted_private_key)
                receipt = accept_handoff(log, checkpoint, args.scope, registry, manifest,
                                         args.evidence_dir, key, expected_head=args.expected_head,
                                         max_bytes=max_bytes)
                _save_signed(receipt, args.new_receipt)
            elif args.command == 'verify-receipt':
                result = verify_receipt(log, checkpoint, args.scope, registry, manifest,
                                        load_json(args.receipt), expected_head=args.expected_head)
                print(json.dumps({'receipt_verified': True, **result}))
            else:
                result = review_handoff(log, checkpoint, args.scope, registry, manifest,
                                        args.evidence_dir, expected_head=args.expected_head,
                                        max_bytes=max_bytes)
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
