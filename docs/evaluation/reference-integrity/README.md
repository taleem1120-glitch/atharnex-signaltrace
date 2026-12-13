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

## Review a full case directory

Run `signaltrace verify-case case.json --evidence-dir ./originals`.
Provide a dedicated flat folder containing the originals under their
recorded filenames. The result includes each file's status and lists
unexpected entries. Retain a trusted case manifest from the sender.
An internal manifest checksum cannot authenticate a replacement manifest.

Reproduce the generated 20-file benchmark from the repository root with
`PYTHONPATH=. python docs/evaluation/reference-integrity/compare_case_review.py signaltrace.py`.
The previous separate inspection steps required 21 command invocations
and a median of 1,469.68 ms. The integrated review took one invocation
and 68.65 ms. GNU sha256sum took 10.55 ms for its narrower hash check.
The integrated report also surfaced the substituted, missing and extra
files in the differentiated test. This is a local process benchmark,
not a study of human effort or a production forensic certification.

## Installed signed handoff acceptance

With the 0.2.2 wheel and the signing extra installed in an isolated
environment, run `python docs/evaluation/reference-integrity/check_installed_handoff.py /path/to/venv/bin`
using that environment's Python. On Windows the executable directory is
`Scripts`; the recorded run used Linux. The script generates a synthetic
transfer and an ephemeral signer, then exercises the installed commands.
The valid handoff must pass. A wrong retained head, a substitute manifest,
changed bytes, and a missing original must be rejected. The signer and
recipient are simulated in this test.
