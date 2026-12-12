# SignalTrace file integrity reference check

Tested implementation: `45e11adc50915879729f16598ea6da751cfb996e`.
Run `python docs/evaluation/reference-integrity/evaluate.py .` locally on Linux
with Python 3 and GNU coreutils. The script generates sparse zero-filled
files and mutates the final byte. It requires no dataset download. All nine
comparisons matched the GNU sha256sum oracle, and all four modifications
changed the digest. Sizes cover empty files, a one-byte file, an internal
read boundary, and 128 MiB.

Each duration in results.json is the median of three reads. On the unchanged
128 MiB file those medians were 106.284 ms and 111.614 ms for SignalTrace
and sha256sum. These are warm local reads of generated sparse inputs and do
not establish throughput on physical evidence drives. This check exercises
the production hash path. Filesystem races, signatures, custody attribution,
and evidence origin require separate verification.
