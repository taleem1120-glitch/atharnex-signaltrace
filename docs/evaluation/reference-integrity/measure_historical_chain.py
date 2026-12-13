"""Measure metadata verification for locally generated custody chains."""
from hashlib import sha256
import json
from pathlib import Path
from statistics import median
from tempfile import TemporaryDirectory
from time import perf_counter

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from signaltrace import build_audit, build_case_manifest, canonical_json, inspect_file
from signed_checkpoint import (
    _fingerprint, accept_handoff, attest_receipt, sign_checkpoint, verify_handoff_chain,
)


def main():
    with TemporaryDirectory() as folder:
        root = Path(folder)
        original = root / 'original.bin'
        original.write_bytes(b'controlled benchmark evidence')
        manifest = build_case_manifest('lab', [inspect_file(original)])
        keys = [Ed25519PrivateKey.generate() for _ in range(5)]
        registry = []
        for key, (operator, role) in zip(keys, [
            ('first', 'checkpoint_signer'), ('second', 'receipt_signer'),
            ('second', 'checkpoint_signer'), ('first', 'receipt_signer'),
            ('witness', 'time_witness'),
        ], strict=True):
            public = key.public_key()
            registry.append(dict(key_id=_fingerprint(public), operator_id=operator, role=role,
                                 status='active', scopes=['lab'], valid_from='2020-01-01T00:00:00Z',
                                 valid_until='2099-01-01T00:00:00Z',
                                 public_key_pem=public.public_bytes(
                                     serialization.Encoding.PEM,
                                     serialization.PublicFormat.SubjectPublicKeyInfo).decode()))
        policy = sha256(canonical_json(registry)).hexdigest()
        chain, results, previous = [], [], None
        for index in range(64):
            transfer = {'action': 'transfer', 'case_manifest_sha256': manifest['manifest_sha256']}
            if previous is not None:
                transfer['previous_receipt_sha256'] = previous
            audit = build_audit([transfer])
            head = audit['head_sha256']
            offset = (index % 2) * 2
            checkpoint = sign_checkpoint(audit, 'lab', keys[offset], registry)
            receipt = accept_handoff(audit, checkpoint, 'lab', registry, manifest, root,
                                     keys[offset + 1], expected_head=head)
            observation = attest_receipt(audit, checkpoint, 'lab', registry, manifest,
                                         receipt, keys[4], expected_head=head)
            chain.append(dict(audit=audit, checkpoint=checkpoint, receipt=receipt, observation=observation))
            previous = sha256(canonical_json(receipt)).hexdigest()
            if len(chain) in (1, 16, 64):
                samples = []
                for _ in range(5):
                    start = perf_counter()
                    result = verify_handoff_chain(chain, 'lab', registry, manifest,
                                                  expected_final_receipt=previous,
                                                  expected_registry_sha256=policy)
                    samples.append(round((perf_counter() - start) * 1000, 3))
                    assert result['historical_chain_verified']
                results.append(dict(handoffs=len(chain), median_ms=median(samples), samples_ms=samples))
        print(json.dumps(results, indent=2))


if __name__ == '__main__':
    main()
