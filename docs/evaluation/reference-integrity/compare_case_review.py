"""Measure local verification of the same generated handoff by three workflows."""
import hashlib
import json
from pathlib import Path
import statistics
import subprocess
import sys
import tempfile
import time

from signaltrace import build_case_manifest, inspect_file


def main():
    cli = Path(sys.argv[1]).resolve()
    with tempfile.TemporaryDirectory() as folder:
        root = Path(folder)
        originals = root / 'originals'
        originals.mkdir()
        files = [originals / f'item-{i:02}.bin' for i in range(20)]
        for i, path in enumerate(files):
            path.write_bytes(bytes([i]) * 262144)
        records = [inspect_file(path) for path in files]
        case = root / 'case.json'
        case.write_text(json.dumps(build_case_manifest('benchmark', records)))
        sums = root / 'SHA256SUMS'
        sums.write_text(''.join(f'{hashlib.sha256(p.read_bytes()).hexdigest()}  {p.name}\n' for p in files))
        baseline = [[sys.executable, cli, 'verify-case', case]]
        for i, (path, record) in enumerate(zip(files, records)):
            record_path = root / f'record-{i}.json'
            record_path.write_text(json.dumps(record))
            baseline.append([sys.executable, cli, 'verify', path, record_path])
        candidate = [[sys.executable, cli, 'verify-case', case, '--evidence-dir', originals]]
        gnu = [['sha256sum', '--check', sums]]
        result = {}
        for name, commands in [('previous_workflow', baseline), ('case_review', candidate), ('gnu_hashes_only', gnu)]:
            durations = []
            for _ in range(5):
                start = time.perf_counter()
                for command in commands:
                    subprocess.run(command, cwd=originals, check=True, capture_output=True, timeout=20)
                durations.append(round((time.perf_counter() - start) * 1000, 2))
            result[name] = dict(invocations=len(commands), samples_ms=durations, median_ms=statistics.median(durations))
        files[0].write_bytes(b'changed')
        files[1].unlink()
        (originals / 'unexpected.bin').touch()
        run = subprocess.run(candidate[0], capture_output=True, timeout=20)
        report = json.loads(run.stdout)
        assert run.returncode == 1
        assert [item['status'] for item in report['files'][:2]] == ['mismatch', 'missing']
        assert report['unexpected_entries'] == ['unexpected.bin']
        print(json.dumps(dict(files=20, bytes_per_file=262144,
                              timing=result, altered_handoff=report), indent=2))


if __name__ == '__main__':
    main()
