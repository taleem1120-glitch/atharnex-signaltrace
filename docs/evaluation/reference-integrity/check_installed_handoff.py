"""Run a synthetic signed handoff through installed SignalTrace executables."""
import argparse
import json
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from signed_checkpoint import _fingerprint, sign_checkpoint


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('bin_dir', type=lambda p: Path(p).resolve())
    args = parser.parse_args()
    with TemporaryDirectory(prefix='signaltrace-installed-') as directory:
        root = Path(directory)
        originals = root / 'originals'
        originals.mkdir()
        original = originals / 'sample.bin'
        original.write_bytes(b'Synthetic evidence')

        def call(executable, *arguments, expected=0):
            result = subprocess.run([args.bin_dir / executable, *arguments], cwd=root,
                                    capture_output=True, text=True, timeout=20)
            if result.returncode != expected:
                raise RuntimeError(f'{executable}: expected {expected}, got {result.returncode}: {result.stderr}')
            return json.loads(result.stdout) if result.stdout else None

        def read(name):
            return json.loads((root / name).read_text(encoding='utf-8'))

        def write(name, value):
            (root / name).write_text(json.dumps(value), encoding='utf-8')

        call('signaltrace', 'inspect', original, '--output', 'record.json')
        write('records.json', [read('record.json')])
        call('signaltrace', 'build-case', 'lab-case', 'records.json', '--output', 'case.json')
        write('events.json', [{'action': 'transfer',
                               'case_manifest_sha256': read('case.json')['manifest_sha256']}])
        call('signaltrace', 'build-audit', 'events.json', '--output', 'audit.json')

        key = Ed25519PrivateKey.generate()
        pub = key.public_key()
        trust = [{'key_id': _fingerprint(pub), 'operator_id': 'lab-examiner',
                  'role': 'checkpoint_signer', 'status': 'active', 'scopes': ['lab'],
                  'public_key_pem': pub.public_bytes(serialization.Encoding.PEM,
                                                     serialization.PublicFormat.SubjectPublicKeyInfo).decode()}]
        audit = read('audit.json')
        checkpoint = sign_checkpoint(audit, 'lab', key, trust)
        write('trust.json', trust)
        write('checkpoint.json', checkpoint)

        def review(manifest='case.json', head=audit['head_sha256'], expected=0):
            return call('signaltrace-checkpoint', 'verify-handoff', 'audit.json', 'trust.json',
                        'lab', 'checkpoint.json', manifest, originals, '--expected-head', head,
                        expected=expected)

        assert review()['verified']
        review(head='0' * 64, expected=1)
        call('signaltrace', 'build-case', 'other-case', 'records.json', '--output', 'other.json')
        review(manifest='other.json', expected=1)
        original.write_bytes(b'Modified evidence')
        assert review(expected=1)['files'][0]['status'] == 'mismatch'
        original.unlink()
        assert review(expected=1)['files'][0]['status'] == 'missing'
        print('PASS: valid handoff accepted; wrong retained head, substitute manifest, altered and missing files rejected')


if __name__ == '__main__':
    main()
