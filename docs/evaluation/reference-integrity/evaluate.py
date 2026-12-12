"""Compare the SignalTrace product's digest to GNU sha256sum on local files."""
import json
import os
from pathlib import Path
from statistics import median
import subprocess
import sys
from tempfile import TemporaryDirectory
from time import perf_counter


def timed(operation):
    samples = []
    for _ in range(3):
        start = perf_counter()
        value = operation()
        samples.append(round((perf_counter() - start) * 1000, 3))
    return value, median(samples)


def main():
    checkout = Path(sys.argv[1]).resolve()
    sys.path.insert(0, str(checkout))
    from signaltrace import sha256_file

    rows = []
    with TemporaryDirectory() as work:
        target = Path(work) / "reference.bin"
        for size in (0, 1, 1024 * 1024 - 1, 1024 * 1024 + 1, 128 * 1024**2):
            with target.open("wb") as source:
                source.truncate(size)
            for mutation in ([False, True] if size else [False]):
                if mutation:
                    with target.open("r+b") as source:
                        source.seek(-1, os.SEEK_END)
                        source.write(b"X")
                expected, external_ms = timed(lambda: subprocess.check_output(
                    ["sha256sum", target], timeout=30).decode().split()[0])
                actual, product_ms = timed(lambda: sha256_file(target))
                assert actual == expected
                if mutation:
                    assert actual != original
                else:
                    original = actual
                rows.append(dict(size=size, mutated=mutation, sha256=actual,
                                 product_ms=product_ms, sha256sum_ms=external_ms))
    print(json.dumps(dict(commit=subprocess.check_output(
        ["git", "-C", checkout, "rev-parse", "HEAD"]).decode().strip(),
        sha256sum=subprocess.check_output(["sha256sum", "--version"]).decode().splitlines()[0],
        results=rows), indent=2))


if __name__ == "__main__":
    main()
