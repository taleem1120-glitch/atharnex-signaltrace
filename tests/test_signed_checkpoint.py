from copy import deepcopy
from hashlib import sha256
import json
import sys

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from signed_checkpoint import main, sign_checkpoint, verify_checkpoint
from signaltrace import EvidenceError, build_audit


def provision(operator):
    key = Ed25519PrivateKey.generate()
    public = key.public_key()
    fingerprint = sha256(public.public_bytes(serialization.Encoding.Raw,
                                             serialization.PublicFormat.Raw)).hexdigest()
    return key, {'operator_id': operator, 'key_id': fingerprint, 'scopes': ['case-1'],
                 'status': 'active', 'role': 'checkpoint_signer',
                 'public_key_pem': public.public_bytes(
                     serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode()}


def test_signed_checkpoint_and_verified_operator(tmp_path, monkeypatch, capsys):
    key, entry = provision('examiner-a')
    log = build_audit([{'action': 'collect'}, {'action': 'review'}])
    checkpoint = sign_checkpoint(log, 'case-1', key, [entry])
    assert verify_checkpoint(log, checkpoint, 'case-1', [entry])['operator_id'] == 'examiner-a'
    for name, value in [('audit', log), ('trust', [entry]), ('checkpoint', checkpoint)]:
        (tmp_path / name).write_text(json.dumps(value), encoding='utf-8')
    monkeypatch.setattr(sys, 'argv', ['signed_checkpoint', 'verify', str(tmp_path / 'audit'),
                        str(tmp_path / 'trust'), 'case-1', str(tmp_path / 'checkpoint')])
    main()
    assert json.loads(capsys.readouterr().out)['signature_verified'] is True


def test_signed_checkpoint_closed_on_substitution_tampering_and_truncation():
    key, entry = provision('examiner-a')
    audit = build_audit([{'action': 'collect'}, {'action': 'review'}])
    signed = sign_checkpoint(audit, 'case-1', key, [entry])
    replaced = {**signed, 'operator_id': 'someone-else'}
    forged = {**signed, 'signature': 'A' * 86 + '=='}
    for log, checkpoint, scope, registry in [
        (audit, replaced, 'case-1', [entry]),
        (audit, forged, 'case-1', [entry]),
        (audit, signed, 'case-2', [entry]),
        (build_audit([{'action': 'collect'}]), signed, 'case-1', [entry]),
        (audit, signed, 'case-1', [provision('untrusted')[1]]),
    ]:
        with pytest.raises(EvidenceError):
            verify_checkpoint(log, checkpoint, scope, registry)
    with pytest.raises(EvidenceError, match='retained latest head'):
        verify_checkpoint(audit, signed, 'case-1', [entry], expected_head='a' * 64)


def test_registry_rotation_and_revocation():
    old, old_entry = provision('examiner-a')
    new, new_entry = provision('examiner-a')
    audit = build_audit([{'action': 'collect'}])
    first = sign_checkpoint(audit, 'case-1', old, [old_entry])
    registry = [{**deepcopy(old_entry), 'status': 'revoked'}, new_entry]
    with pytest.raises(EvidenceError, match='revoked'):
        verify_checkpoint(audit, first, 'case-1', registry)
    with pytest.raises(EvidenceError, match='revoked'):
        sign_checkpoint(audit, 'case-1', old, registry)
    next_checkpoint = sign_checkpoint(audit, 'case-1', new, registry)
    assert verify_checkpoint(audit, next_checkpoint, 'case-1', registry)['key_id'] == new_entry['key_id']


def test_sign_cli_uses_encrypted_key_and_preserves_existing_checkpoint(tmp_path, monkeypatch):
    key, entry = provision('examiner-a')
    password = b'synthetic signer test passphrase'
    log = build_audit([{'action': 'collect'}])
    audit = tmp_path / 'audit.json'
    registry = tmp_path / 'registry.json'
    key_path = tmp_path / 'key.pem'
    output = tmp_path / 'checkpoint.json'
    audit.write_text(json.dumps(log), encoding='utf-8')
    registry.write_text(json.dumps([entry]), encoding='utf-8')
    key_path.write_bytes(key.private_bytes(serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8, serialization.BestAvailableEncryption(password)))
    monkeypatch.setattr(sys.stdin, 'isatty', lambda: True)
    monkeypatch.setattr(sys.stderr, 'isatty', lambda: True)
    monkeypatch.setattr('getpass.getpass', lambda prompt: password.decode())
    monkeypatch.setattr(sys, 'argv', ['signed_checkpoint', 'sign', str(audit), str(registry),
                                     'case-1', str(key_path), str(output)])
    main()
    original = output.read_bytes()
    assert verify_checkpoint(log, json.loads(original), 'case-1', [entry])['operator_id'] == 'examiner-a'
    with pytest.raises(SystemExit) as failure:
        main()
    assert failure.value.code == 1
    assert output.read_bytes() == original


def test_handoff_binds_signed_transfer_to_case_and_received_bytes(tmp_path):
    from signaltrace import build_case_manifest, inspect_file
    from signed_checkpoint import review_handoff

    source = tmp_path / 'sample.bin'
    source.write_bytes(b'original bytes')
    record = inspect_file(source)
    manifest = build_case_manifest('case-1', [record])
    log = build_audit([{'action': 'collect'}, {'action': 'transfer',
                        'case_manifest_sha256': manifest['manifest_sha256']}])
    key, entry = provision('examiner-a')
    checkpoint = sign_checkpoint(log, 'case-1', key, [entry])
    def review(document):
        return review_handoff(log, checkpoint, 'case-1', [entry], document,
                              tmp_path, expected_head=log['head_sha256'])

    assert review(manifest)['verified']
    substitute = build_case_manifest('replaced-case', [record])
    with pytest.raises(EvidenceError, match='does not bind'):
        review(substitute)
    source.write_bytes(b'changed bytes')
    assert not review(manifest)['verified']
    source.unlink()
    assert review(manifest)['files'][0]['status'] == 'missing'


def test_recipient_receipt_binds_distinct_identity_and_exact_transfer(tmp_path):
    from signaltrace import build_case_manifest, inspect_file
    from signed_checkpoint import accept_handoff, verify_receipt

    original = tmp_path / 'sample.bin'
    original.write_bytes(b'original evidence')
    manifest = build_case_manifest('case-1', [inspect_file(original)])
    transfer = {'action': 'transfer', 'case_manifest_sha256': manifest['manifest_sha256']}
    audit = build_audit([transfer])
    sender, sender_entry = provision('sender')
    receiver, receiver_entry = provision('receiver')
    receiver_entry['role'] = 'receipt_signer'
    registry = [sender_entry, receiver_entry]
    checkpoint = sign_checkpoint(audit, 'case-1', sender, registry)
    head = audit['head_sha256']
    receipt = accept_handoff(audit, checkpoint, 'case-1', registry, manifest, tmp_path,
                             receiver, expected_head=head)
    result = verify_receipt(audit, checkpoint, 'case-1', registry, manifest, receipt, expected_head=head)
    assert result['recipient_operator_id'] == 'receiver'
    with pytest.raises(EvidenceError):
        verify_receipt(audit, checkpoint, 'case-1', registry, manifest,
                       {**receipt, 'signature': 'A' * 86 + '=='}, expected_head=head)
    with pytest.raises(EvidenceError):
        verify_receipt(audit, checkpoint, 'case-1',
                       [sender_entry, {**receiver_entry, 'status': 'revoked'}],
                       manifest, receipt, expected_head=head)
    with pytest.raises(EvidenceError):
        accept_handoff(audit, checkpoint, 'case-1', registry, manifest, tmp_path,
                       sender, expected_head=head)
    with pytest.raises(EvidenceError, match='distinct'):
        accept_handoff(audit, checkpoint, 'case-1',
                       [sender_entry, {**receiver_entry, 'operator_id': 'sender'}], manifest, tmp_path,
                       receiver, expected_head=head)
    later = build_audit([{'action': 'review'}, transfer])
    later_checkpoint = sign_checkpoint(later, 'case-1', sender, registry)
    with pytest.raises(EvidenceError, match='exact signed transfer'):
        verify_receipt(later, later_checkpoint, 'case-1', registry, manifest, receipt,
                       expected_head=later['head_sha256'])
    original.write_bytes(b'wrong evidence')
    with pytest.raises(EvidenceError, match='does not match'):
        accept_handoff(audit, checkpoint, 'case-1', registry, manifest, tmp_path,
                       receiver, expected_head=head)


def test_historical_checkpoint_requires_pinned_policy_and_independent_witness():
    from datetime import datetime, timezone
    from unittest.mock import patch
    from signaltrace import canonical_json
    from signed_checkpoint import attest_checkpoint, verify_historical_checkpoint

    class FixedTime(datetime):
        @classmethod
        def now(cls, tz=None):
            return cls(2026, 12, 13, 9, tzinfo=timezone.utc)

    sender, sender_entry = provision('sender')
    witness, witness_entry = provision('witness')
    dates = {'valid_from': '2026-12-01T00:00:00Z', 'valid_until': '2027-01-01T00:00:00Z'}
    sender_entry.update(dates)
    witness_entry.update(dates, role='time_witness')
    current = [sender_entry, witness_entry]
    audit = build_audit([{'action': 'transfer'}])
    head = audit['head_sha256']
    checkpoint = sign_checkpoint(audit, 'case-1', sender, current)
    with patch('signed_checkpoint.datetime', FixedTime):
        observation = attest_checkpoint(audit, checkpoint, 'case-1', current, witness,
                                        expected_head=head)
        with pytest.raises(EvidenceError, match='separate trusted'):
            attest_checkpoint(audit, checkpoint, 'case-1',
                              [sender_entry, {**witness_entry, 'operator_id': 'sender'}],
                              witness, expected_head=head)

    history = [{**sender_entry, 'status': 'revoked', 'revoked_at': '2026-12-14T00:00:00Z'},
               witness_entry]

    def check(registry=history, proof=observation, policy_digest=None):
        return verify_historical_checkpoint(
            audit, checkpoint, 'case-1', registry, proof, expected_head=head,
            expected_registry_sha256=policy_digest or sha256(canonical_json(registry)).hexdigest(),
        )

    with patch('signed_checkpoint.datetime', FixedTime):
        assert check()['historical_checkpoint_verified']
        with pytest.raises(EvidenceError, match='registry'):
            check(policy_digest='0' * 64)
        with pytest.raises(EvidenceError, match='signature'):
            check(proof={**observation, 'observed_at': '2026-12-12T00:00:00Z'})
        with pytest.raises(EvidenceError):
            check(registry=[{**history[0], 'revoked_at': '2026-12-12T00:00:00Z'}, witness_entry])
        with pytest.raises(EvidenceError):
            check(registry=[history[0], {**witness_entry, 'status': 'revoked'}])
        with pytest.raises(EvidenceError):
            verify_checkpoint(audit, checkpoint, 'case-1', history, expected_head=head)


def test_historical_receipt_checks_both_keys_at_independent_observation(tmp_path):
    from datetime import datetime, timezone
    from unittest.mock import patch
    from signaltrace import build_case_manifest, canonical_json, inspect_file
    from signed_checkpoint import accept_handoff, attest_receipt, verify_historical_receipt, verify_receipt

    class FixedTime(datetime):
        @classmethod
        def now(cls, tz=None):
            return cls(2026, 12, 13, 9, tzinfo=timezone.utc)

    original = tmp_path / 'original.bin'
    original.write_bytes(b'fixture')
    manifest = build_case_manifest('case-1', [inspect_file(original)])
    audit = build_audit([{'action': 'transfer', 'case_manifest_sha256': manifest['manifest_sha256']}])
    head = audit['head_sha256']
    sender, sender_entry = provision('sender')
    recipient, recipient_entry = provision('recipient')
    witness, witness_entry = provision('witness')
    recipient_entry['role'] = 'receipt_signer'
    witness_entry['role'] = 'time_witness'
    live = [sender_entry, recipient_entry, witness_entry]
    for entry in live:
        entry.update(valid_from='2026-12-01T00:00:00Z', valid_until='2027-01-01T00:00:00Z')
    checkpoint = sign_checkpoint(audit, 'case-1', sender, live)
    receipt = accept_handoff(audit, checkpoint, 'case-1', live, manifest, tmp_path, recipient,
                             expected_head=head)

    with patch('signed_checkpoint.datetime', FixedTime):
        proof = attest_receipt(audit, checkpoint, 'case-1', live, manifest, receipt, witness,
                               expected_head=head)
        history = [{**sender_entry, 'status': 'retired'},
                   {**recipient_entry, 'status': 'revoked', 'revoked_at': '2026-12-14T00:00:00Z'},
                   witness_entry]

        def check(registry=history, observed=proof, received=receipt):
            return verify_historical_receipt(
                audit, checkpoint, 'case-1', registry, manifest, received, observed,
                expected_head=head, expected_registry_sha256=sha256(canonical_json(registry)).hexdigest(),
            )

        assert check()['historical_receipt_verified']
        with pytest.raises(EvidenceError, match='exact signed'):
            check(received={**receipt, 'recipient_operator_id': 'altered'})
        with pytest.raises(EvidenceError):
            check(registry=[history[0], {**history[1], 'revoked_at': '2026-12-12T00:00:00Z'}, witness_entry])
        with pytest.raises(EvidenceError):
            check(registry=[{**history[0], 'valid_until': '2026-12-13T09:00:00Z'}, history[1], witness_entry])
        with pytest.raises(EvidenceError, match='separate trusted'):
            attest_receipt(audit, checkpoint, 'case-1',
                           [sender_entry, recipient_entry, {**witness_entry, 'operator_id': 'recipient'}],
                           manifest, receipt, witness, expected_head=head)
        with pytest.raises(EvidenceError):
            verify_receipt(audit, checkpoint, 'case-1', history, manifest, receipt, expected_head=head)


def test_handoff_chain_rejects_omission_reordering_and_wrong_sender(tmp_path):
    from signaltrace import build_case_manifest, canonical_json, inspect_file
    from signed_checkpoint import accept_handoff, verify_handoff_chain

    original = tmp_path / 'file.bin'
    original.write_bytes(b'case evidence')
    manifest = build_case_manifest('case-1', [inspect_file(original)])
    pairs = [provision(name) for name in ('collector', 'examiner', 'examiner', 'reviewer', 'outsider')]
    for i in (1, 3):
        pairs[i][1]['role'] = 'receipt_signer'
    registry = [entry for _, entry in pairs]

    def link(sender_index, receiver_index, previous=None):
        event = {'action': 'transfer', 'case_manifest_sha256': manifest['manifest_sha256']}
        if previous is not None:
            event['previous_receipt_sha256'] = sha256(canonical_json(previous['receipt'])).hexdigest()
        audit = build_audit([event])
        checkpoint = sign_checkpoint(audit, 'case-1', pairs[sender_index][0], registry)
        receipt = accept_handoff(audit, checkpoint, 'case-1', registry, manifest, tmp_path,
                                 pairs[receiver_index][0], expected_head=audit['head_sha256'])
        return {'audit': audit, 'checkpoint': checkpoint, 'receipt': receipt}

    first = link(0, 1)
    second = link(2, 3, first)
    expected = sha256(canonical_json(second['receipt'])).hexdigest()
    result = verify_handoff_chain([first, second], 'case-1', registry, manifest,
                                  expected_final_receipt=expected)
    assert [(t['sender'], t['recipient']) for t in result['transfers']] == [
        ('collector', 'examiner'), ('examiner', 'reviewer'),
    ]
    for invalid in ([second], [first], [second, first], [first, first, second]):
        with pytest.raises(EvidenceError):
            verify_handoff_chain(invalid, 'case-1', registry, manifest, expected_final_receipt=expected)
    wrong = link(4, 3, first)
    with pytest.raises(EvidenceError, match='previous recipient'):
        verify_handoff_chain([first, wrong], 'case-1', registry, manifest,
                             expected_final_receipt=sha256(canonical_json(wrong['receipt'])).hexdigest())


def test_historical_chain_checks_every_observation_and_final_receipt(tmp_path):
    from datetime import datetime, timezone
    from unittest.mock import patch
    from signaltrace import build_case_manifest, canonical_json, inspect_file
    from signed_checkpoint import accept_handoff, attest_receipt, verify_handoff_chain

    class FixedTime(datetime):
        @classmethod
        def now(cls, tz=None):
            return cls(2026, 12, 13, 9, tzinfo=timezone.utc)

    original = tmp_path / 'file.bin'
    original.write_bytes(b'evidence')
    manifest = build_case_manifest('case-1', [inspect_file(original)])
    pairs = [provision(name) for name in ('sender', 'examiner', 'examiner', 'reviewer', 'witness')]
    registry = [entry for _, entry in pairs]
    registry[1]['role'] = registry[3]['role'] = 'receipt_signer'
    registry[4]['role'] = 'time_witness'
    for entry in registry:
        entry.update(valid_from='2026-12-01T00:00:00Z', valid_until='2027-01-01T00:00:00Z')
    chain = []
    previous = None
    with patch('signed_checkpoint.datetime', FixedTime):
        for sender_idx, recipient_idx in ((0, 1), (2, 3)):
            event = {'action': 'transfer', 'case_manifest_sha256': manifest['manifest_sha256']}
            if previous:
                event['previous_receipt_sha256'] = previous
            audit = build_audit([event])
            head = audit['head_sha256']
            checkpoint = sign_checkpoint(audit, 'case-1', pairs[sender_idx][0], registry)
            receipt = accept_handoff(audit, checkpoint, 'case-1', registry, manifest, tmp_path,
                                     pairs[recipient_idx][0], expected_head=head)
            observation = attest_receipt(audit, checkpoint, 'case-1', registry, manifest, receipt,
                                         pairs[4][0], expected_head=head)
            chain.append(dict(audit=audit, checkpoint=checkpoint, receipt=receipt, observation=observation))
            previous = sha256(canonical_json(receipt)).hexdigest()

        historical = [{**entry, 'status': 'retired'} if i == 1 else entry
                      for i, entry in enumerate(registry)]
        policy = sha256(canonical_json(historical)).hexdigest()

        def verify(links=chain, digest=policy):
            return verify_handoff_chain(links, 'case-1', historical, manifest,
                                         expected_final_receipt=previous,
                                         expected_registry_sha256=digest)

        result = verify()
        assert result['historical_chain_verified']
        assert len(result['transfers']) == 2
        assert all(row['observed_at'] == '2026-12-13T09:00:00Z' for row in result['transfers'])
        with pytest.raises(EvidenceError):
            verify(digest='0' * 64)
        with pytest.raises(EvidenceError):
            verify(links=chain[1:])
        with pytest.raises(EvidenceError):
            verify(links=[{**chain[0], 'observation': chain[1]['observation']}, chain[1]])
