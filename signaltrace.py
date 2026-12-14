"""ATHARNEX SignalTrace: defensive, read-only evidence integrity toolkit.

SHA-256 supports content equality; neither records nor hash chains authenticate provenance.
"""
from __future__ import annotations
import argparse
import hashlib
import hmac
import json
import math
import mimetypes
import os
import re
import stat
from contextlib import contextmanager
from copy import deepcopy
from datetime import datetime, timezone
from pathlib import Path
from tempfile import NamedTemporaryFile
from typing import Any

VERSION = '0.2.11'
CHUNK_SIZE = 1024 * 1024
MAX_EVIDENCE_BYTES = 256 * 1024 * 1024
MAX_LOCAL_EVIDENCE_BYTES = 1024 * 1024 * 1024
MAX_MANIFEST_ITEMS = 1000
MAX_REPORT_BYTES = 10 * 1024 * 1024
HEX64 = re.compile(r'^[0-9a-f]{64}$')

class EvidenceError(ValueError):
    """Input cannot be inspected or verified safely."""


def canonical_json(obj: Any) -> bytes:
    return json.dumps(obj, ensure_ascii=False, sort_keys=True,
                      separators=(',', ':'), allow_nan=False).encode('utf-8')


def digest_json(obj: Any) -> str:
    return hashlib.sha256(canonical_json(obj)).hexdigest()


def _regular_path(path: str | Path, *, max_bytes=MAX_EVIDENCE_BYTES) -> Path:
    if type(max_bytes) is not int or not 0 <= max_bytes <= MAX_LOCAL_EVIDENCE_BYTES:
        raise EvidenceError('Invalid local evidence size limit.')
    p = Path(path)
    if p.is_symlink():
        raise EvidenceError('Symlinks are not accepted (source could change).')
    info = p.stat()
    if not stat.S_ISREG(info.st_mode):
        raise EvidenceError('Only regular files are supported.')
    if info.st_size > max_bytes:
        raise EvidenceError(f'File exceeds {max_bytes} byte limit.')
    return p


def _file_identity(info):
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns


@contextmanager
def _stable_evidence(path: str | Path, *, max_bytes=MAX_EVIDENCE_BYTES):
    path = _regular_path(path, max_bytes=max_bytes)
    flags = (os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0)
             | getattr(os, 'O_NONBLOCK', 0) | getattr(os, 'O_BINARY', 0))
    with os.fdopen(os.open(path, flags), 'rb') as stream:
        opened = os.fstat(stream.fileno())
        if not stat.S_ISREG(opened.st_mode) or opened.st_size > max_bytes:
            raise EvidenceError('Opened object must be a regular file within the evidence size limit.')
        identity = _file_identity(opened)
        if identity != _file_identity(path.lstat()):
            raise EvidenceError('Evidence path changed before collection.')
        yield stream, opened
        if identity != _file_identity(os.fstat(stream.fileno())) or identity != _file_identity(path.lstat()):
            raise EvidenceError('Evidence changed during collection. Do not issue an integrity record.')


def _hash_stream(stream, expected_size: int, chunk_hashes=None) -> str:
    h = hashlib.sha256()
    count = 0
    for chunk in iter(lambda: stream.read(CHUNK_SIZE), b''):
        count += len(chunk)
        if count > expected_size:
            raise EvidenceError('Evidence grew during hashing.')
        h.update(chunk)
        if chunk_hashes is not None:
            chunk_hashes.append(hashlib.sha256(chunk).hexdigest())
    if count != expected_size:
        raise EvidenceError('Evidence size changed during hashing.')
    return h.hexdigest()


def sha256_file(path: str | Path) -> str:
    with _stable_evidence(path) as (stream, info):
        return _hash_stream(stream, info.st_size)


def detect_signature(path: Path) -> dict:
    """Detect limited container signatures; do not infer authenticity or tampering."""
    with _stable_evidence(path) as (stream, _):
        return _header_signature(stream.read(32), Path(path).name)


def _header_signature(head: bytes, filename: str) -> dict:
    kind = 'unknown'
    if head.startswith(b'\xff\xd8\xff'): kind = 'JPEG'
    elif head.startswith(b'\x89PNG\r\n\x1a\n'): kind = 'PNG'
    elif head.startswith((b'GIF87a', b'GIF89a')): kind = 'GIF'
    elif head.startswith(b'%PDF-'): kind = 'PDF'
    elif head.startswith(b'PK\x03\x04'): kind = 'ZIP-compatible container'
    elif head.startswith(b'RIFF') and head[8:12] in (b'WAVE', b'AVI ', b'WEBP'):
        kind = {b'WAVE':'WAV', b'AVI ':'AVI', b'WEBP':'WebP'}[head[8:12]]
    elif len(head) >= 12 and head[4:8] == b'ftyp': kind = 'ISO base media (MP4/HEIF family)'
    elif head.startswith(b'\x1a\x45\xdf\xa3'): kind = 'EBML (Matroska/WebM family)'
    ext_guess = mimetypes.guess_type(filename)[0]
    return {'detected_header_family': kind, 'extension_mime_guess': ext_guess,
            'limitations': 'Header signatures and extensions cannot establish authenticity, codec validity, or manipulation.'}


def _media_metadata(stream, filename: str) -> dict:
    stream.seek(0)
    metadata: dict[str, Any] = {'signature': _header_signature(stream.read(32), filename)}
    stream.seek(0)
    try:
        from PIL import Image, ExifTags
    except ImportError:
        metadata['image_inspection'] = 'Skipped: Pillow not installed.'
        return metadata
    try:
        with Image.open(stream) as im:
            metadata['image'] = {'format': im.format, 'width': im.width,
                                 'height': im.height, 'mode': im.mode,
                                 'frames_reported': getattr(im, 'n_frames', 1),
                                 'exif_values_exported': False}
            tags = im.getexif()
            blocked = {'GPSInfo', 'BodySerialNumber', 'CameraSerialNumber', 'OwnerName', 'Artist', 'UserComment', 'MakerNote'}
            metadata['image']['exif_tag_names_present'] = sorted(str(ExifTags.TAGS.get(k,k)) for k in tags if str(ExifTags.TAGS.get(k,k)) not in blocked)
    except (OSError, ValueError, SyntaxError, TypeError, Image.DecompressionBombError):
        metadata['image_inspection'] = 'No recognizable image metadata.'
    return metadata


def inspect_file(path: str | Path, *, evidence_label: str | None = None,
                 acquisition_note: str = 'Not provided', acquired_at_utc: str | None = None,
                 max_bytes=MAX_EVIDENCE_BYTES, include_chunks=False) -> dict:
    p = Path(path)
    with _stable_evidence(p, max_bytes=max_bytes) as (stream, info):
        chunk_hashes = [] if include_chunks else None
        fingerprint = _hash_stream(stream, info.st_size, chunk_hashes)
        metadata = _media_metadata(stream, p.name)
    label = evidence_label if evidence_label is not None else p.name
    if len(label) > 300 or len(acquisition_note) > 4000:
        raise EvidenceError('Label or note exceeds length limit.')
    data = {'schema': 'atharnex.signaltrace.evidence.v0.2', 'tool_version': VERSION,
            'evidence_label': label, 'original_filename': p.name,
            'size_bytes': info.st_size, 'sha256': fingerprint,
            'filesystem_mtime_utc': datetime.fromtimestamp(info.st_mtime, tz=timezone.utc).isoformat(),
            'filesystem_mtime_is_untrusted': True,
            'acquisition': {'note': acquisition_note, 'acquired_at_utc_user_supplied': acquired_at_utc},
            'metadata': metadata,
            'limitations': ['Content hashes verify equality, not authenticity or origin.',
                            'Untrusted file timestamps and self-reported acquisition data are not independently verified.',
                            'Header signatures cannot establish manipulation.',
                            'Record hashes and audit chains are not digital signatures or chain-of-custody certificates.']}
    if include_chunks:
        data['chunk_size'] = CHUNK_SIZE
        data['chunk_sha256'] = chunk_hashes
    data['record_sha256'] = digest_json(data)
    return data


def _validate_record(record: Any) -> dict:
    if not isinstance(record, dict): raise EvidenceError('Record must be a JSON object.')
    if record.get('schema') != 'atharnex.signaltrace.evidence.v0.2':
        raise EvidenceError('Unsupported record schema; migrate explicitly, never silently.')
    if not isinstance(record.get('size_bytes'), int) or record['size_bytes'] < 0:
        raise EvidenceError('Invalid recorded size.')
    if not isinstance(record.get('sha256'), str) or not HEX64.fullmatch(record['sha256']):
        raise EvidenceError('Invalid SHA-256 digest format.')
    if not isinstance(record.get('record_sha256'), str) or not HEX64.fullmatch(record['record_sha256']):
        raise EvidenceError('Invalid record digest format.')
    return record


def verify_record(path: str | Path, record: dict, *, max_bytes=MAX_EVIDENCE_BYTES) -> dict:
    record = _validate_record(record)
    record_core = {k:v for k,v in record.items() if k != 'record_sha256'}
    intact = digest_json(record_core) == record['record_sha256']
    with _stable_evidence(path, max_bytes=max_bytes) as (stream, info):
        actual = _hash_stream(stream, info.st_size)
        size_ok = info.st_size == record['size_bytes']
    return {'record_integrity_matches': intact,
            'file_sha256_matches': actual == record['sha256'],
            'file_size_matches': size_ok,
            'actual_file_sha256': actual,
            'verified': intact and size_ok and actual == record['sha256'],
            'limitations': 'Matching hashes do not establish origin, custody or authenticity.'}


def build_audit(events: list[dict]) -> dict:
    if not isinstance(events, list) or len(events) > MAX_MANIFEST_ITEMS or any(not isinstance(e, dict) for e in events):
        raise EvidenceError('Audit must contain up to 1000 JSON-object events.')
    prev = '0' * 64
    entries = []
    for i, event in enumerate(events, 1):
        body = {'sequence': i, 'previous_sha256': prev, 'event': deepcopy(event)}
        prev = digest_json(body)
        entries.append({**body, 'entry_sha256': prev})
    return {'schema': 'atharnex.signaltrace.audit.v0.2', 'entries': entries, 'head_sha256': prev,
            'limitations': 'Not tamper-proof without an independently trusted signed or externally anchored head.'}


def verify_audit(log: Any, *, expected_head: str | None = None) -> bool:
    """Check the chain and, when supplied, its independently retained digest."""
    if expected_head is not None and (
        not isinstance(expected_head, str) or not HEX64.fullmatch(expected_head)
    ):
        return False
    if not isinstance(log, dict) or log.get('schema') != 'atharnex.signaltrace.audit.v0.2': return False
    entries = log.get('entries')
    if not isinstance(entries, list) or len(entries) > MAX_MANIFEST_ITEMS: return False
    prev = '0' * 64
    try:
        for i, entry in enumerate(entries, 1):
            if not isinstance(entry, dict) or set(entry) != {'sequence','previous_sha256','event','entry_sha256'}: return False
            if entry['sequence'] != i or type(entry['sequence']) is not int or entry['previous_sha256'] != prev or not isinstance(entry['event'], dict): return False
            prev = digest_json({'sequence':i, 'previous_sha256':prev, 'event':entry['event']})
            if entry['entry_sha256'] != prev: return False
    except (TypeError, ValueError): return False
    return prev == log.get('head_sha256') and (expected_head is None or prev == expected_head)


def build_case_manifest(case_id: str, records: list[dict], *, note: str = '') -> dict:
    if not isinstance(case_id, str) or not 1 <= len(case_id) <= 120 or not isinstance(note, str) or len(note) > 4000:
        raise EvidenceError('Invalid case identifier or note.')
    if not isinstance(records, list) or not 1 <= len(records) <= MAX_MANIFEST_ITEMS:
        raise EvidenceError('Case requires 1–1000 records.')
    records = deepcopy(records)
    for r in records:
        _validate_record(r)
        if digest_json({k:v for k,v in r.items() if k != 'record_sha256'}) != r['record_sha256']:
            raise EvidenceError('Cannot include a modified or corrupt evidence record.')
    manifest = {'schema':'atharnex.signaltrace.case.v0.2', 'case_id':case_id,
                'note':note, 'evidence_count':len(records),
                'evidence_records': records,
                'limitations':'Case manifest hash is an internal integrity checksum, not an external signature.'}
    manifest['manifest_sha256'] = digest_json(manifest)
    return manifest


def verify_case_manifest(manifest: Any) -> bool:
    if not isinstance(manifest, dict) or manifest.get('schema') != 'atharnex.signaltrace.case.v0.2': return False
    records = manifest.get('evidence_records')
    if not isinstance(records, list) or not 1 <= len(records) <= MAX_MANIFEST_ITEMS or manifest.get('evidence_count') != len(records): return False
    try:
        for r in records:
            _validate_record(r)
            if digest_json({k:v for k,v in r.items() if k != 'record_sha256'}) != r['record_sha256']: return False
        return manifest.get('manifest_sha256') == digest_json({k:v for k,v in manifest.items() if k != 'manifest_sha256'})
    except (EvidenceError, ValueError, TypeError): return False


def verify_case_files(manifest, directory, *, max_bytes=MAX_EVIDENCE_BYTES):
    """Verify each original in a dedicated flat evidence directory."""
    if not verify_case_manifest(manifest):
        raise EvidenceError('Case manifest checksum or records are invalid.')
    root = Path(directory)
    try:
        root_metadata = root.lstat()
    except FileNotFoundError:
        raise EvidenceError('Evidence directory must be a local directory, not a symlink.') from None
    if not stat.S_ISDIR(root_metadata.st_mode):
        raise EvidenceError('Evidence directory must be a local directory, not a symlink.')
    directory_identity = _file_identity(root_metadata)
    names = {}
    for record in manifest['evidence_records']:
        name = record.get('original_filename')
        if (not isinstance(name, str) or not name or name in ('.', '..')
                or any(char in name for char in ('/', chr(92), ':', chr(0)))
                or name != name.rstrip(' .') or name.casefold() in names):
            raise EvidenceError('Manifest contains an unsafe or ambiguous filename.')
        names[name.casefold()] = name

    expected = set(names.values())
    unexpected = []
    for entry in root.iterdir():
        if entry.name not in expected:
            unexpected.append(entry.name)
            if len(unexpected) >= MAX_MANIFEST_ITEMS:
                raise EvidenceError('Evidence directory exceeds the unexpected-entry limit.')

    files = []
    for record in manifest['evidence_records']:
        name = record['original_filename']
        try:
            checked = verify_record(root / name, record, max_bytes=max_bytes)
            status = 'match' if checked['verified'] else 'mismatch'
        except FileNotFoundError:
            status = 'missing'
        except (EvidenceError, OSError):
            status = 'missing' if not (root / name).exists() and not (root / name).is_symlink() else 'unreadable'
        files.append({'filename': name, 'status': status})
    try:
        final_identity = _file_identity(root.lstat())
    except FileNotFoundError:
        final_identity = None
    if final_identity != directory_identity:
        raise EvidenceError('Evidence directory changed during verification.')
    return {'manifest_verified': True, 'files_verified': not unexpected and all(
        item['status'] == 'match' for item in files), 'files': files,
        'unexpected_entries': sorted(unexpected)}


def _unique_json_fields(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise EvidenceError('Duplicate JSON field in report.')
        result[key] = value
    return result


def _reject_json_constant(value):
    raise EvidenceError(f'Invalid JSON constant: {value}')


def _finite_json_float(value):
    number = float(value)
    if not math.isfinite(number):
        raise EvidenceError('Non-finite JSON number in report.')
    return number


def load_json(path: str | Path) -> Any:
    p = _regular_path(path)
    flags = (os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0)
             | getattr(os, 'O_NONBLOCK', 0) | getattr(os, 'O_BINARY', 0))
    with os.fdopen(os.open(p, flags), 'rb') as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_size > MAX_REPORT_BYTES:
            raise EvidenceError('Expected a regular JSON report within the byte limit.')
        data = stream.read(MAX_REPORT_BYTES + 1)
    if len(data) > MAX_REPORT_BYTES:
        raise EvidenceError('JSON report exceeds limit.')
    try:
        return json.loads(data.decode('utf-8'), object_pairs_hook=_unique_json_fields,
                          parse_constant=_reject_json_constant, parse_float=_finite_json_float)
    except RecursionError as exc:
        raise EvidenceError('JSON report nesting exceeds the parser limit.') from exc


def resume_evidence_copy(source, destination, record, *, max_bytes=MAX_EVIDENCE_BYTES):
    """Resume an explicitly designated local copy and verify it against a trusted record."""
    record = _validate_record(record)
    if digest_json({k: v for k, v in record.items() if k != 'record_sha256'}) != record['record_sha256']:
        raise EvidenceError('Invalid evidence record checksum.')
    destination = Path(destination)
    if destination.is_symlink():
        raise EvidenceError('Copy destination cannot be a symlink.')
    with _stable_evidence(source, max_bytes=max_bytes) as (original, metadata):
        if metadata.st_size != record['size_bytes']:
            raise EvidenceError('Source size does not match the evidence record.')
        flags = os.O_RDWR | os.O_CREAT | getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_NONBLOCK', 0) | getattr(os, 'O_BINARY', 0)
        with os.fdopen(os.open(destination, flags, 0o600), 'r+b') as copy:
            opened = os.fstat(copy.fileno())
            if (not stat.S_ISREG(opened.st_mode) or opened.st_nlink != 1
                    or os.path.samestat(opened, metadata)
                    or _file_identity(opened) != _file_identity(destination.lstat())
                    or opened.st_size > metadata.st_size):
                raise EvidenceError('Invalid partial copy destination.')
            resumed = opened.st_size
            remaining = resumed
            digest = hashlib.sha256()
            while remaining:
                expected = original.read(min(CHUNK_SIZE, remaining))
                if not expected or copy.read(len(expected)) != expected:
                    raise EvidenceError('Partial copy does not match the source prefix.')
                digest.update(expected)
                remaining -= len(expected)
            if _file_identity(opened) != _file_identity(os.fstat(copy.fileno())):
                raise EvidenceError('Partial copy changed during prefix verification.')
            committed_size = resumed
            while committed_size < metadata.st_size:
                chunk = original.read(min(CHUNK_SIZE, metadata.st_size - committed_size))
                if not chunk:
                    raise EvidenceError('Source shortened while copying.')
                copy.write(chunk)
                committed_size += len(chunk)
                digest.update(chunk)
            copy.flush()
            os.fsync(copy.fileno())
            if digest.hexdigest() != record['sha256']:
                raise EvidenceError('Source SHA-256 does not match the evidence record.')
    result = verify_record(destination, record, max_bytes=max_bytes)
    if not result['verified']:
        raise EvidenceError('Completed copy did not verify.')
    return {'verified': True, 'resumed_bytes': resumed,
            'copied_bytes': metadata.st_size - resumed, 'sha256': result['actual_file_sha256']}


def _progress_mac(body, key):
    return hmac.new(key, canonical_json(body), hashlib.sha256).hexdigest()


def _save_progress(path, body, key):
    document = canonical_json({'progress': body, 'mac': _progress_mac(body, key)})
    temp = None
    try:
        with NamedTemporaryFile(dir=path.parent, prefix='.signaltrace-progress-', delete=False) as stream:
            temp = Path(stream.name)
            stream.write(document)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temp, path)
    finally:
        if temp is not None:
            temp.unlink(missing_ok=True)


def verify_with_progress(path, record, state_path, key, *, max_bytes=MAX_EVIDENCE_BYTES, max_chunks=None):
    """Verify a trusted chunk record, keeping authenticated progress on the same Linux boot."""
    if not isinstance(key, bytes) or len(key) != 32:
        raise EvidenceError('A private 32-byte state key is required.')
    if max_chunks is not None and (type(max_chunks) is not int or max_chunks < 1):
        raise EvidenceError('Chunk budget must be a positive integer.')
    record = _validate_record(record)
    if digest_json({k: v for k, v in record.items() if k != 'record_sha256'}) != record['record_sha256']:
        raise EvidenceError('Invalid evidence record checksum.')
    hashes = record.get('chunk_sha256')
    if (record.get('chunk_size') != CHUNK_SIZE or not isinstance(hashes, list)
            or len(hashes) != (record['size_bytes'] + CHUNK_SIZE - 1) // CHUNK_SIZE
            or any(not isinstance(digest, str) or not HEX64.fullmatch(digest) for digest in hashes)):
        raise EvidenceError('A valid chunked evidence record is required.')
    boot = Path('/proc/sys/kernel/random/boot_id')
    if not boot.is_file():
        raise EvidenceError('Resumable verification requires a Linux boot identity.')
    state_path = Path(state_path)
    if state_path.resolve() == Path(path).resolve() or state_path.is_symlink():
        raise EvidenceError('State path must be separate from evidence and cannot be a symlink.')

    with _stable_evidence(path, max_bytes=max_bytes) as (stream, metadata):
        if metadata.st_size != record['size_bytes']:
            raise EvidenceError('Evidence size does not match the record.')
        binding = {'schema': 'atharnex.signaltrace.verify-progress.v1', 'boot': boot.read_text().strip(),
                   'file': str(Path(path).resolve()), 'identity': list(_file_identity(metadata)),
                   'record_sha256': record['record_sha256']}
        first = 0
        if state_path.exists():
            saved = load_json(state_path)
            progress = saved.get('progress') if isinstance(saved, dict) else None
            mac = saved.get('mac') if isinstance(saved, dict) else None
            if not isinstance(progress, dict) or not isinstance(mac, str) or not hmac.compare_digest(
                    _progress_mac(progress, key), mac):
                raise EvidenceError('Verification progress authentication failed.')
            first = progress.get('next_chunk')
            if type(first) is not int or not 0 <= first <= len(hashes) or progress != {**binding, 'next_chunk': first}:
                raise EvidenceError('File, record or Linux boot identity changed; use a fresh state file.')
        end = len(hashes) if max_chunks is None else min(first + max_chunks, len(hashes))
        stream.seek(first * CHUNK_SIZE)
        for index in range(first, end):
            chunk = stream.read(min(CHUNK_SIZE, metadata.st_size - index * CHUNK_SIZE))
            if hashlib.sha256(chunk).hexdigest() != hashes[index]:
                raise EvidenceError(f'Evidence chunk {index} does not match the trusted record.')
            if (index + 1) % 16 == 0 and index + 1 != end:
                if _file_identity(os.fstat(stream.fileno())) != _file_identity(metadata):
                    raise EvidenceError('Evidence changed during verification.')
                _save_progress(state_path, {**binding, 'next_chunk': index + 1}, key)
    _save_progress(state_path, {**binding, 'next_chunk': end}, key)
    return {'verified': end == len(hashes), 'resumed_chunks': first,
            'newly_verified_chunks': end - first, 'total_chunks': len(hashes),
            'method': 'trusted per-chunk SHA-256'}


def _write_report(report, output):
    encoded = (json.dumps(report, indent=2, ensure_ascii=False, allow_nan=False) + '\n').encode('utf-8')
    if len(encoded) > MAX_REPORT_BYTES:
        raise EvidenceError('Output exceeds the report size limit.')
    if output:
        with Path(output).open('xb') as stream:
            stream.write(encoded)
    else:
        print(encoded.decode('utf-8'), end='')


def main() -> None:
    parser = argparse.ArgumentParser(description='ATHARNEX SignalTrace — read-only evidence inspection')
    sub = parser.add_subparsers(dest='command', required=True)
    a = sub.add_parser('inspect'); a.add_argument('file'); a.add_argument('--output'); a.add_argument('--label'); a.add_argument('--note',default='Not provided')
    b = sub.add_parser('verify'); b.add_argument('file'); b.add_argument('record')
    c = sub.add_parser('verify-case'); c.add_argument('manifest')
    c.add_argument('--evidence-dir', help='Verify all original files in a dedicated flat directory')
    d = sub.add_parser('verify-audit'); d.add_argument('audit')
    audit = sub.add_parser('build-audit', help='Build a hash-linked audit from a JSON event array')
    audit.add_argument('events')
    audit.add_argument('--output', required=True)
    audit.add_argument('--previous-receipt', help='Link the new transfer to a prior receipt file')
    audit.add_argument('--case-manifest', help='Append a transfer event bound to a verified case manifest')
    manifest = sub.add_parser('build-case', help='Bundle a JSON array of evidence records')
    manifest.add_argument('case_id')
    manifest.add_argument('records')
    manifest.add_argument('--output', required=True)
    d.add_argument('--expected-head', metavar='SHA256', help='Independently retained audit head')
    resume = sub.add_parser('resume-copy', help='Complete and verify a dedicated partial evidence copy')
    for argument in ('source', 'destination', 'record'):
        resume.add_argument(argument)
    a.add_argument('--chunk-hashes', action='store_true', help='Include chunk hashes for resumable verification')
    keygen = sub.add_parser('init-progress-key')
    keygen.add_argument('output', type=Path)
    progress = sub.add_parser('verify-resumable')
    for argument in ('file', 'record', 'state', 'key'):
        progress.add_argument(argument, type=Path)
    progress.add_argument('--max-chunks', type=int)
    for command in (a, b, c, resume, progress):
        command.add_argument('--large-files', action='store_true',
                             help='Allow local evidence files up to 1 GiB each')
    args = parser.parse_args()
    max_bytes = MAX_LOCAL_EVIDENCE_BYTES if getattr(args, 'large_files', False) else MAX_EVIDENCE_BYTES
    try:
        if args.command == 'inspect':
            result = inspect_file(args.file, evidence_label=args.label, acquisition_note=args.note, max_bytes=max_bytes, include_chunks=args.chunk_hashes)
            _write_report(result, args.output)
        elif args.command == 'init-progress-key':
            with os.fdopen(os.open(args.output, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), 'wb') as stream:
                stream.write(os.urandom(32))
        elif args.command == 'verify-resumable':
            if args.state.resolve() in {args.record.resolve(), args.key.resolve()}:
                raise EvidenceError('State must be separate from the record and state key.')
            with _stable_evidence(args.key, max_bytes=32) as (stream, metadata):
                if metadata.st_mode & 0o077:
                    raise EvidenceError('State key must be private to the operator.')
                key = stream.read(33)
            result = verify_with_progress(args.file, load_json(args.record), args.state, key,
                                           max_bytes=max_bytes, max_chunks=args.max_chunks)
            _write_report(result, None)
            if not result['verified']:
                raise SystemExit(3)
        elif args.command == 'resume-copy':
            _write_report(resume_evidence_copy(args.source, args.destination, load_json(args.record),
                                               max_bytes=max_bytes), None)
        elif args.command == 'build-audit':
            events = load_json(args.events)
            if args.previous_receipt and args.case_manifest is None:
                raise EvidenceError('A previous receipt requires a case manifest.')
            if args.case_manifest is not None:
                case = load_json(args.case_manifest)
                if not verify_case_manifest(case):
                    raise EvidenceError('Cannot bind an invalid case manifest.')
                if not isinstance(events, list):
                    raise EvidenceError('Audit events must be a JSON array.')
                transfer = {'action': 'transfer', 'case_manifest_sha256': case['manifest_sha256']}
                if args.previous_receipt:
                    previous = load_json(args.previous_receipt)
                    if (not isinstance(previous, dict)
                            or previous.get('schema') != 'atharnex.signaltrace.handoff-receipt.v1'
                            or previous.get('case_manifest_sha256') != case['manifest_sha256']):
                        raise EvidenceError('Previous receipt does not identify this case manifest.')
                    transfer['previous_receipt_sha256'] = digest_json(previous)
                events = [*events, transfer]
            _write_report(build_audit(events), args.output)
        elif args.command == 'build-case':
            _write_report(build_case_manifest(args.case_id, load_json(args.records)), args.output)
        elif args.command == 'verify':
            verdict = verify_record(args.file, load_json(args.record), max_bytes=max_bytes); print(json.dumps(verdict,indent=2))
            if not verdict['verified']: raise SystemExit(1)
        elif args.command == 'verify-case':
            document = load_json(args.manifest)
            if args.evidence_dir is None:
                ok = verify_case_manifest(document)
                print(json.dumps({'manifest_verified': ok}))
            else:
                result = verify_case_files(document, args.evidence_dir, max_bytes=max_bytes)
                ok = result['files_verified']
                print(json.dumps(result, indent=2, ensure_ascii=False))
            if not ok: raise SystemExit(1)
        else:
            ok = verify_audit(load_json(args.audit), expected_head=args.expected_head)
            result = {'audit_verified': ok}
            if args.expected_head is not None:
                result['trusted_head_matches'] = ok
            print(json.dumps(result))
            if not ok: raise SystemExit(1)
    except (EvidenceError, FileNotFoundError, OSError, ValueError, TypeError) as exc:
        parser.exit(2, f'Inspection error: {exc}\n')

if __name__ == '__main__': main()
