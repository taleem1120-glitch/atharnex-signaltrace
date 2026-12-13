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

## File handoff and signed custody

For the second run use `PYTHONPATH=. python docs/evaluation/reference-integrity/evaluate_custody.py FILE...`.
Pass local authorized fixtures. This run used two identical synthetic pilot MP4 copies
and a synthetic receiving log, plus the generated non-sparse 256 MiB file.
Four transferred files matched GNU sha256sum. The local Ed25519 checkpoint
verified against the pinned head, and reordered and truncated histories
were rejected. The operator and key were generated for this run only.
The 256 MiB digest took 231 ms on the Cloud overlay filesystem.
The optional work-root argument lets a reviewer repeat the check on another
mounted filesystem. Physical storage and institutional key custody were
outside the scope of this run.

The handoff evaluator also cross-checks the Ed25519 signature using OpenSSL
3.5.7. OpenSSL independently accepted the signed bytes and rejected the
same signature after changing the operator identity. This checks signature
interoperability. SignalTrace separately validates the audit chain and
trust registry. The run does not establish an institutional identity or
production key custody process.
