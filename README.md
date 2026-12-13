# ATHARNEX SignalTrace v0.2.11

**Evidence integrity and defensive digital-file triage — research prototype.** This is an improved release, **not** a validated forensic product, manipulation detector, or legal chain-of-custody certificate.

## Capabilities

- Chunked SHA-256 fingerprinting with within-read file change checks and a 256 MiB per-file cap.
- Limited binary header signature identification (JPEG, PNG, GIF, PDF, ZIP family, RIFF/WAV/AVI/WebP, ISO base media and EBML). A magic signature is **not proof of originality or manipulation**.
- Privacy-minded image metadata inspection, exporting dimensions and selected EXIF tag **names**, not EXIF values, when Pillow is installed.
- Structured JSON evidence records with canonical JSON SHA-256 checksums.
- Case manifests containing 1–1,000 validated evidence records.
- Reproducible hash-linked audit records, with sequencing, mutation, and truncation checks.
- Command-line inspection/verification plus an optional Streamlit interface.
- Automated tests for corruption and adversarial inputs.

## Critical limitations and privacy

- **If deployed publicly, uploads travel to the server. Do not upload confidential, classified, intimate, or legally protected evidence to a public Streamlit host.** Files are copied into temporary directories and explicitly disposed after processing, but server request infrastructure, logs, and backups remain outside this tool's control.
- A malicious actor able to rewrite a whole manifest or log can recompute all hashes. External signed anchoring and trusted acquisition practices are still required for authoritative custody claims.
- The app does not verify ownership, photo originality, document truth, malware safety, or manipulation. File-type mismatches are only triage indicators.
- It does not execute uploaded files, recover deleted data, identify people, or extract embedded metadata values. Image libraries can themselves have vulnerabilities; keep dependencies patched and inspect untrusted inputs in an isolated environment.
- Synthetic examples are for demonstration; not production, legal, or investigative conclusions.
- Previous v0.1 evidence JSON is deliberately **not silently accepted** by the v0.2 verifier. Retain legacy records and use a separately reviewed migration procedure.
- The file-size cap and JSON limits are application controls, not a replacement for reverse-proxy, network, process, and resource quotas.

## Install and run locally

Requires Python 3.10+. Build the CLI wheel from a local checkout using
`python -m pip wheel --no-build-isolation --no-deps . -w dist` with
setuptools 77 or later. Install the resulting wheel into a clean environment:

```bash
python -m pip install --no-index dist/atharnex_signaltrace-0.2.11-py3-none-any.whl
signaltrace inspect /path/to/evidence.bin --output record.json
signaltrace verify /path/to/evidence.bin record.json
```

Base CLI installation has no third-party runtime requirements. Install the
`signing` extra for `signaltrace-checkpoint` or the `images` extra for
image metadata. For offline installation of an extra, supply its wheels
from an approved local wheelhouse. The Streamlit UI uses the separate
setup below.

```bash
python -m pip install -r requirements.txt
python -m pytest -q
streamlit run app.py
```

For command-line inspection:

```bash
python signaltrace.py inspect examples/synthetic_sample.txt --output local-record.json
python signaltrace.py verify examples/synthetic_sample.txt local-record.json
```

Run on a copy of evidence in an isolated machine where possible. The CLI's nonzero exit code indicates an integrity mismatch or rejected input.

## Design / verification

- The **record hash** excludes only the `record_sha256` field; a manifest hash excludes only `manifest_sha256`.
- Evidence bytes are fingerprinted using SHA-256 in 1 MiB blocks. A changed file during the hash raises an error rather than producing a report marked stable.
- Audit event chains carry `sequence`, `previous_sha256`, and `entry_sha256`. Without external signed anchoring, the entire log remains rewritable.
- Case manifests validate each evidence record's own digest before inclusion.
- Metadata is descriptive, never a categorical tamper finding.

## Development quality gate

The release was validated with 29 unit tests and a CLI sample demonstration at packaging time. These are **not** independent security audits, fuzzing, penetration testing, legal validation, third-party benchmarks, or evidence-admissibility certifications. Do not call this the strongest available forensic suite without those studies.

## Commercial roadmap

Before any commercial or court-facing use: add signed provenance, externally anchored timestamps, a repeatable chain-of-custody workflow, independent verification, a formally scoped threat model, benchmark datasets with false-positive reporting, and access controls for sensitive evidence. Monetization pathways would be support, integrations, training, and hosted enterprise deployment; no revenue is currently demonstrated.

## License

MIT (see [LICENSE](LICENSE)).

### Verifying a retained audit checkpoint

Run `python signaltrace.py verify-audit AUDIT.json --expected-head SHA256` with the head supplied separately by the custodian or a trusted checkpoint store. This verifies the full chain and requires the final digest to match the supplied value. It detects a valid-looking rewritten or shortened chain when the trusted checkpoint is still available. Without the optional argument the audit check retains its original internal-consistency behavior. The checkpoint digest does not identify an operator or create a signature by itself.

### Signed audit checkpoints

Use `signed_checkpoint.py` for scoped Ed25519 signatures. Provision an operator key out of band and retain its encrypted PKCS#8 private PEM in the operator's protected storage. Prepare a trusted, separately delivered JSON registry. Each entry has an `operator_id`, the SHA-256 `key_id` of the raw 32-byte Ed25519 public key, `public_key_pem` as SPKI PEM, `scopes` as a list of case identifiers, role `checkpoint_signer` and status `active` or `revoked`.

- Sign on the private workstation using `python signed_checkpoint.py sign AUDIT.json TRUST.json CASE_ID ENCRYPTED_KEY.pem NEW_CHECKPOINT.json`. The CLI prompts locally for the passphrase, exclusively creates the checkpoint and derives the operator label from the provisioned key.
- Verify using `python signed_checkpoint.py verify AUDIT.json TRUST.json CASE_ID CHECKPOINT.json`. If an independent custodian has the latest head, add `--expected-head SHA256` to reject a valid but older checkpoint and log.
- Rotate by provisioning a new key entry and removing or marking the old entry revoked. Redistribute the updated registry through the independent trusted channel. Current-policy verification rejects signatures under a revoked key, including old checkpoints. Historical-time validation requires a separate trusted timestamp and policy.

The signed body binds scope, operator, key, entry count and current audit digest. It provides key-holder attribution under the supplied registry. It does not authenticate browser sessions or individual audit entries, auto-distribute registry updates or establish a trusted signing time. Only use an independently administered registry.


### Build an offline handoff

Collect case evidence records in a JSON array and custody events in a
separate JSON array, then run:

```sh
signaltrace build-case CASE-001 records.json --output case.json
signaltrace verify-case case.json
signaltrace build-audit events.json --output audit.json
signaltrace verify-audit audit.json --expected-head TRUSTED_HEAD_SHA256
```

Share the audit head through a trusted separate channel or sign the
checkpoint using the signing extra. Event authorship and acquisition facts
are supplied by the operator. Building an audit does not authenticate them.
The output commands refuse to overwrite files.

To prepare a signed handoff, run
`signaltrace build-audit events.json --case-manifest case.json --output audit.json`.
This validates the manifest and appends the transfer event with its digest.
Then sign the audit using `signaltrace-checkpoint sign`.
Retain the latest audit head and the trusted operator registry separately
from the transferred files. Then run:

```sh
signaltrace-checkpoint verify-handoff audit.json trust.json SCOPE checkpoint.json case.json originals/ --expected-head TRUSTED_HEAD_SHA256
```

The command verifies the signature, requires the retained head, matches
the final transfer event to the manifest, and checks every original.
The original files go in a dedicated flat directory.

The recipient can issue a separate signed acknowledgement after checking
all originals. Register their key with role `receipt_signer` for the same
scope in the independently distributed trust registry. The recipient's
operator ID and key must differ from the sender's.

```sh
signaltrace-checkpoint accept-handoff audit.json trust.json SCOPE checkpoint.json case.json originals/ recipient-encrypted.pem receipt.json --expected-head TRUSTED_HEAD_SHA256
signaltrace-checkpoint verify-receipt audit.json trust.json SCOPE checkpoint.json case.json receipt.json --expected-head TRUSTED_HEAD_SHA256
```

Verification of the receipt checks the two signatures and their binding
to the exact transfer. To check the current bytes again, use
`verify-handoff`. Registrations must be active at verification time.
This workflow has no trusted signing timestamp.

For larger evidence on a trusted local workstation, add `--large-files`
to `inspect`, `verify`, `verify-case --evidence-dir`, `verify-handoff`, or
`accept-handoff`. This opt-in allows up to 1 GiB per original using the
same streaming hash and before/after file identity checks. The default
including the web application remains 256 MiB. If interrupted, rerun
verification from the start of the file.

### Resume an interrupted local copy

Use a dedicated destination on storage you control. Keep the sender's
trusted evidence record separate, and run the same command again if the
copy is interrupted:

```sh
signaltrace resume-copy original.bin received.bin record.json --large-files
```

The command compares the existing prefix before appending, then checks
the complete destination against the evidence record. A failed run may
leave a partial file. Treat it as unverified until the command succeeds.
Use one writer per destination. This resumes copying but rereads bytes
to verify them. The evidence record must already be trusted.

### Review a historical checkpoint

A separately registered `time_witness` signs a time observation over the
exact already-signed checkpoint. Give the sender and witness registrations
canonical UTC `valid_from` and `valid_until` values such as
`2026-12-13T00:00:00Z`; their validity interval excludes the end.
The witness uses its own key and operator ID on a workstation with a
trusted clock.

```sh
signaltrace-checkpoint attest-checkpoint audit.json trust.json SCOPE checkpoint.json witness-encrypted.pem observation.json --expected-head RETAINED_HEAD
signaltrace-checkpoint verify-historical audit.json updated-trust.json SCOPE checkpoint.json observation.json --expected-head RETAINED_HEAD --expected-registry-sha256 RETAINED_POLICY_DIGEST
```

The verifier must obtain the updated registry and its canonical-JSON
SHA-256 through a trusted independent process. Its administrator can
mark the sender key retired or revoked, providing canonical UTC
`revoked_at` for a revoked key. The verifier requires the observation to
precede that revocation and requires an active witness. The observation
attests that the checkpoint existed by the observed time and evaluates
key policy at that time. It is not proof of the exact signing instant,
an RFC 3161 timestamp, or historical validation of a recipient receipt.
The ordinary current-trust verification path still rejects inactive keys.

### Review a historically witnessed recipient receipt

The witness can sign an observation of both signatures as one transaction
using an independent operator identity and key. Both registered signing
keys must be valid at the observation time.

```sh
signaltrace-checkpoint attest-receipt audit.json trust.json SCOPE checkpoint.json case.json receipt.json witness-encrypted.pem receipt-observation.json --expected-head RETAINED_HEAD
signaltrace-checkpoint verify-historical-receipt audit.json updated-trust.json SCOPE checkpoint.json case.json receipt.json receipt-observation.json --expected-head RETAINED_HEAD --expected-registry-sha256 RETAINED_POLICY_DIGEST
```

The observation binds the exact checkpoint and recipient receipt. It proves
they existed by the witness's stated time under the pinned trust policy.
It does not establish separate exact signing times or recheck current
evidence bytes. Preserve the original evidence for such a recheck.

### Verify consecutive custody transfers

For each transfer after the first, prepare the audit using
`signaltrace build-audit events.json --case-manifest case.json --previous-receipt previous.json --output audit.json`.
Then sign it and obtain the recipient's receipt as above.

Keep an ordered JSON array of objects with exactly the keys `audit`,
`checkpoint`, and `receipt`, each containing the corresponding document.
Use the independently retained canonical SHA-256 of the final signed
receipt to validate the full chain:

```sh
signaltrace-checkpoint verify-chain chain.json trust.json SCOPE case.json --expected-final-receipt RETAINED_FINAL_RECEIPT_SHA256
```

All links must use the same manifest and scope. The next transfer's
registered sender must be the prior recipient. Operators may use separate
keys for sending and receiving under the same registered identity.
This command checks current trust and signed continuity. Use the historical
commands for time-witnessed individual transfers, and recheck the evidence
separately when current file contents matter.

For a historical chain add the witness `observation` to every link, then
pass `--expected-registry-sha256 RETAINED_POLICY_DIGEST` to `verify-chain`.
The verifier applies the independently pinned policy at each witness time
and validates the same continuity and retained final receipt. This checks
historical signed metadata. Recheck evidence files separately for their
current integrity.

### Resume chunk verification on a trusted Linux workstation

Create the chunked record at intake, distribute it through the verified
case manifest, and retain a private key for local progress files:

```sh
signaltrace inspect original.bin --chunk-hashes --output record.json
signaltrace init-progress-key progress.key
signaltrace verify-resumable received.bin record.json progress.json progress.key
```

Re-run the last command after interruption. A progress file authenticates
the already verified prefix of chunks for the same file identity and Linux
boot. Keep the key and the state in a private directory, on trusted local
storage with reliable inode and change-time metadata. Use one verifier per
state file. After a reboot or any identity change, start with a fresh
state path and verify the whole file again. `--max-chunks` bounds a run for
testing or scheduling and exits 3 when more work remains. Verification
uses the trusted per-chunk hashes; use ordinary `verify` to recompute the
entire-file SHA-256 independently.
