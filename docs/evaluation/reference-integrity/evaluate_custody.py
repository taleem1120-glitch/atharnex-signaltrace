"""Measure handoff integrity and an operator checkpoint on local evidence copies."""
import argparse
import base64
import json
from pathlib import Path
from shutil import copyfile
import subprocess
import tempfile
import time

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from signaltrace import EvidenceError, build_audit, canonical_json, sha256_file
from signed_checkpoint import _fingerprint, sign_checkpoint, verify_checkpoint


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('source', nargs='+', type=Path)
    parser.add_argument('--work-root', type=Path)
    args = parser.parse_args()
    rows = []
    with tempfile.TemporaryDirectory(dir=args.work_root) as work:
        destination = Path(work) / 'handoff.bin'
        for path in args.source:
            copyfile(path, destination)
            start = time.perf_counter()
            actual = sha256_file(destination)
            elapsed_ms = round((time.perf_counter() - start) * 1000, 3)
            expected = subprocess.check_output(['sha256sum', path], timeout=60).decode().split()[0]
            assert actual == expected
            rows.append(dict(extension=path.suffix, bytes=destination.stat().st_size,
                             sha256=actual, elapsed_ms=elapsed_ms))
        large = Path(work) / 'large.bin'
        with large.open('wb') as file:
            block = bytes(range(256)) * 4096
            for _ in range(256):
                file.write(block)
        start = time.perf_counter()
        fingerprint = sha256_file(large)
        elapsed_ms = round((time.perf_counter() - start) * 1000, 3)
        assert fingerprint == subprocess.check_output(['sha256sum', large], timeout=60).decode().split()[0]
        rows.append(dict(extension='.bin', bytes=large.stat().st_size,
                         sha256=fingerprint, elapsed_ms=elapsed_ms))

    actions = [dict(action='collect', evidence_sha256=row['sha256']) for row in rows]
    actions.append(dict(action='transfer', evidence_count=len(rows)))
    audit = build_audit(actions)
    key = Ed25519PrivateKey.generate()
    public = key.public_key()
    trust = [dict(key_id=_fingerprint(public), status='active', role='checkpoint_signer',
                  operator_id='lab-examiner', scopes=['lab'],
                  public_key_pem=public.public_bytes(serialization.Encoding.PEM,
                                                     serialization.PublicFormat.SubjectPublicKeyInfo).decode())]
    signed = sign_checkpoint(audit, 'lab', key, trust)
    head = audit['head_sha256']
    verified = verify_checkpoint(audit, signed, 'lab', trust, expected_head=head)
    assert verified['operator_id'] == 'lab-examiner'
    with tempfile.TemporaryDirectory(dir=args.work_root) as work:
        public_key = Path(work) / 'public.pem'
        message = Path(work) / 'message.json'
        signature = Path(work) / 'signature.bin'
        public_key.write_text(trust[0]['public_key_pem'], encoding='ascii')
        message.write_bytes(canonical_json(verified))
        signature.write_bytes(base64.b64decode(signed['signature'], validate=True))
        command = ['openssl', 'pkeyutl', '-verify', '-pubin', '-inkey', public_key,
                   '-rawin', '-in', message, '-sigfile', signature]
        subprocess.run(command, check=True, capture_output=True, timeout=15)
        message.write_bytes(canonical_json({**verified, 'operator_id': 'different-examiner'}))
        rejected = subprocess.run(command, capture_output=True, timeout=15)
        assert rejected.returncode == 1
    for invalid in (build_audit(actions[:-1]), build_audit([*reversed(actions)])):
        try:
            verify_checkpoint(invalid, signed, 'lab', trust, expected_head=head)
        except EvidenceError:
            continue
        raise AssertionError('Changed custody history was accepted')
    print(json.dumps(dict(files=rows, signature_verified=True, openssl_signature_verified=True,
                          openssl_rejected_modified_operator=True, rejected_modified_histories=2), indent=2))


if __name__ == '__main__':
    main()
