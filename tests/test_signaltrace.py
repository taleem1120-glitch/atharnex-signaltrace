import copy
import hashlib
import json
import os
import pytest
from pathlib import Path
from signaltrace import (inspect_file, verify_record, sha256_file, EvidenceError,
                         build_audit, verify_audit, build_case_manifest,
                         verify_case_manifest, detect_signature, canonical_json,
                         load_json, digest_json)

@pytest.fixture
def sample(tmp_path):
    p=tmp_path/'photo.png'; p.write_bytes(b'\x89PNG\r\n\x1a\nsynthetic')
    return p

def test_sha256_known_value(tmp_path):
    p=tmp_path/'test';p.write_bytes(b'test')
    assert sha256_file(p)=='9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08'

def test_record_verifies(sample): assert verify_record(sample,inspect_file(sample))['verified']
def test_modified_evidence_fails(sample):
    r=inspect_file(sample);sample.write_bytes(b'changed')
    assert not verify_record(sample,r)['verified']
def test_modified_record_fails(sample):
    r=inspect_file(sample);r['evidence_label']='tampered'
    assert not verify_record(sample,r)['record_integrity_matches']
def test_invalid_record_schema_rejected(sample):
    r=inspect_file(sample);r['schema']='other'
    with pytest.raises(EvidenceError):verify_record(sample,r)
def test_invalid_digest_rejected(sample):
    r=inspect_file(sample);r['sha256']='xyz'
    with pytest.raises(EvidenceError): verify_record(sample,r)
def test_wrong_size_rejected_even_if_hash_matches(sample):
    r=inspect_file(sample);r['size_bytes']+=1;r['record_sha256']=digest_json({k:v for k,v in r.items() if k!='record_sha256'})
    assert not verify_record(sample,r)['verified']
def test_magic_png(sample): assert detect_signature(sample)['detected_header_family']=='PNG'
def test_extension_spoof_detected(tmp_path):
    p=tmp_path/'photo.jpg';p.write_bytes(b'%PDF-1.7\n')
    assert detect_signature(p)['detected_header_family']=='PDF'
def test_empty_file(tmp_path):
    p=tmp_path/'empty';p.write_bytes(b'')
    assert verify_record(p,inspect_file(p))['verified']
def test_symlink_rejected(sample,tmp_path):
    link = tmp_path / 'link'
    try:
        link.symlink_to(sample)
    except PermissionError:
        pytest.skip('The OS denies creating symlinks for this runner.')
    with pytest.raises(EvidenceError):inspect_file(link)
def test_directory_rejected(tmp_path):
    with pytest.raises(EvidenceError):sha256_file(tmp_path)
def test_length_note_rejected(sample):
    with pytest.raises(EvidenceError):inspect_file(sample,acquisition_note='x'*4001)
def test_audit_valid_and_mutation_fails():
    audit=build_audit([{'action':'intake'},{'action':'inspect'}])
    assert verify_audit(audit)
    audit['entries'][0]['event']['action']='altered'
    assert not verify_audit(audit)
def test_audit_reordered_fails():
    audit=build_audit([{'a':1},{'a':2}]);audit['entries'].reverse()
    assert not verify_audit(audit)
def test_audit_truncation_fails():
    audit=build_audit([{'a':1},{'a':2}]);audit['entries'].pop()
    assert not verify_audit(audit)
def test_audit_empty_valid(): assert verify_audit(build_audit([]))
def test_invalid_audit_types_fail():
    for x in (None,[],{}, {'schema':'atharnex.signaltrace.audit.v0.2','entries':'bad'}): assert not verify_audit(x)
def test_manifest_valid(sample):
    case=build_case_manifest('CASE-A',[inspect_file(sample)])
    assert verify_case_manifest(case)


def test_case_verification_rejects_directory_changes_during_read(sample, monkeypatch):
    import signaltrace

    manifest = build_case_manifest("CASE-STABLE", [inspect_file(sample)])
    original_verify = signaltrace.verify_record

    def verify_then_change(path, record, **kwargs):
        result = original_verify(path, record, **kwargs)
        sample.with_name("late-file.txt").write_text("synthetic addition")
        return result

    monkeypatch.setattr(signaltrace, "verify_record", verify_then_change)
    with pytest.raises(EvidenceError, match="directory changed"):
        signaltrace.verify_case_files(manifest, sample.parent)
def test_manifest_tamper_fails(sample):
    case=build_case_manifest('CASE-A',[inspect_file(sample)])
    case['evidence_records'][0]['sha256']='0'*64
    assert not verify_case_manifest(case)
def test_manifest_delete_fails(sample):
    case=build_case_manifest('CASE-A',[inspect_file(sample)])
    case['evidence_records'].clear()
    assert not verify_case_manifest(case)
def test_manifest_refuses_tampered_record(sample):
    rec=inspect_file(sample);rec['evidence_label']='altered'
    with pytest.raises(EvidenceError):build_case_manifest('CASE-A',[rec])
def test_two_evidence_files(sample,tmp_path):
    q=tmp_path/'b.txt';q.write_text('more')
    m=build_case_manifest('CASE-2',[inspect_file(sample),inspect_file(q)])
    assert m['evidence_count']==2 and verify_case_manifest(m)
def test_audit_determinism(): assert build_audit([{'z':2,'a':1}])==build_audit([{'a':1,'z':2}])
def test_nonfinite_json_rejected():
    with pytest.raises(ValueError):canonical_json({'x':float('nan')})
def test_bad_json_rejected(tmp_path):
    p=tmp_path/'bad.json';p.write_text('{bad')
    with pytest.raises(json.JSONDecodeError):load_json(p)
def test_json_infinity_rejected(tmp_path):
    p=tmp_path/'bad.json';p.write_text('{"x":NaN}')
    with pytest.raises(EvidenceError):load_json(p)
def test_case_id_length_limit(sample):
    with pytest.raises(EvidenceError):build_case_manifest('X'*121,[inspect_file(sample)])
def test_record_serialization_is_stable(sample):
    r=inspect_file(sample)
    assert digest_json({k:v for k,v in r.items() if k!='record_sha256'})==r['record_sha256']


def test_duplicate_json_fields_rejected(tmp_path):
    path = tmp_path / 'ambiguous.json'
    path.write_text('{"outer":{"digest":"one","digest":"two"}}')
    with pytest.raises(EvidenceError, match='Duplicate JSON field'):
        load_json(path)


def test_reports_reject_path_changes_during_read(tmp_path, monkeypatch):
    path = tmp_path / 'report.json'
    replacement = tmp_path / 'replacement.json'
    path.write_text('{"report": 1}')
    replacement.write_text('{"report": 2}')
    lstat = Path.lstat
    inspected = iter((lstat(path), lstat(path), lstat(replacement)))

    def changing_lstat(entry):
        return next(inspected) if entry == path else lstat(entry)

    monkeypatch.setattr(Path, 'lstat', changing_lstat)
    with pytest.raises(EvidenceError, match='changed during collection'):
        load_json(path)


def test_cli_will_not_overwrite_evidence_or_existing_reports(sample, tmp_path, monkeypatch):
    from signaltrace import main

    original = sample.read_bytes()
    report = tmp_path / 'report.json'
    monkeypatch.setattr('sys.argv', ['signaltrace', 'inspect', str(sample), '--output', str(report)])
    main()
    assert verify_record(sample, load_json(report))['verified']
    existing = report.read_bytes()
    for target in (sample, report):
        monkeypatch.setattr('sys.argv', ['signaltrace', 'inspect', str(sample), '--output', str(target)])
        with pytest.raises(SystemExit) as error:
            main()
        assert error.value.code == 2
    assert sample.read_bytes() == original
    assert report.read_bytes() == existing


def test_path_replacement_during_metadata_rejects_integrity_record(sample, tmp_path, monkeypatch):
    import signaltrace

    original_metadata = signaltrace._media_metadata
    replacement = tmp_path / 'replacement.png'
    replacement.write_bytes(b'\x89PNG\r\n\x1a\nreplacement')

    def swap(stream, filename):
        try:
            replacement.replace(sample)
        except PermissionError:
            pytest.skip('The OS denies replacing an open evidence path.')
        assert stream.read(1) == b''
        return original_metadata(stream, filename)

    monkeypatch.setattr(signaltrace, '_media_metadata', swap)
    with pytest.raises(EvidenceError, match='changed during collection'):
        inspect_file(sample)


def test_in_place_change_during_metadata_rejects_integrity_record(sample, monkeypatch):
    import signaltrace

    def mutate(stream, filename):
        with sample.open('ab') as outfile:
            outfile.write(b'changed')
        return {}

    monkeypatch.setattr(signaltrace, '_media_metadata', mutate)
    with pytest.raises(EvidenceError, match='changed during collection'):
        inspect_file(sample)


def test_pinned_audit_head_rejects_rebuilt_or_truncated_chains():
    events = [{'action': 'collected'}, {'action': 'examined'}]
    original = build_audit(events)
    head = original['head_sha256']
    assert verify_audit(original, expected_head=head)
    for rewritten in (build_audit(events[:1]), build_audit([{'action': 'replaced'}, events[1]])):
        assert verify_audit(rewritten)
        assert not verify_audit(rewritten, expected_head=head)
    assert not verify_audit(original, expected_head='invalid')


def test_cli_pinned_head_reports_success_and_rejects_wrong_head(tmp_path, monkeypatch, capsys):
    from signaltrace import main

    audit = build_audit([{'action': 'collected'}])
    path = tmp_path / 'audit.json'
    path.write_text(json.dumps(audit), encoding='utf-8')
    args = ['signaltrace', 'verify-audit', str(path), '--expected-head']
    monkeypatch.setattr('sys.argv', [*args, audit['head_sha256']])
    main()
    assert json.loads(capsys.readouterr().out) == {'audit_verified': True, 'trusted_head_matches': True}
    monkeypatch.setattr('sys.argv', [*args, '0' * 64])
    with pytest.raises(SystemExit) as error:
        main()
    assert error.value.code == 1
    assert json.loads(capsys.readouterr().out)['trusted_head_matches'] is False


def test_audit_does_not_share_nested_caller_state():
    event = {'action': 'collect', 'details': {'labels': ['original']}}
    audit = build_audit([event])
    event['details']['labels'].append('later edit')
    assert verify_audit(audit)
    assert audit['entries'][0]['event']['details']['labels'] == ['original']


def test_case_manifest_does_not_share_caller_records(tmp_path):
    evidence = tmp_path / 'evidence.bin'
    evidence.write_bytes(b'sample')
    record = inspect_file(evidence)
    manifest = build_case_manifest('case-1', [record])
    record['sha256'] = '0' * 64
    assert verify_case_manifest(manifest)


def test_case_files_reports_matches_missing_changes_and_extras(tmp_path):
    from signaltrace import verify_case_files

    for name in ('first.bin', 'second.bin', 'third.bin'):
        (tmp_path / name).write_bytes(name.encode())
    manifest = build_case_manifest('case', [inspect_file(path) for path in sorted(tmp_path.iterdir())])
    assert verify_case_files(manifest, tmp_path)['files_verified']
    (tmp_path / 'first.bin').write_bytes(b'changed')
    (tmp_path / 'second.bin').unlink()
    (tmp_path / 'extra.bin').touch()
    result = verify_case_files(manifest, tmp_path)
    assert not result['files_verified']
    assert [row['status'] for row in result['files']] == ['mismatch', 'missing', 'match']
    assert result['unexpected_entries'] == ['extra.bin']


def test_explicit_file_limit_is_enforced_at_ingest_and_review(tmp_path):
    from signaltrace import MAX_LOCAL_EVIDENCE_BYTES, verify_case_files

    evidence = tmp_path / 'large.bin'
    evidence.write_bytes(b'0123456789')
    with pytest.raises(EvidenceError, match='byte limit'):
        inspect_file(evidence, max_bytes=9)
    record = inspect_file(evidence, max_bytes=10)
    with pytest.raises(EvidenceError, match='byte limit'):
        verify_record(evidence, record, max_bytes=9)
    with pytest.raises(EvidenceError, match='Invalid local evidence size limit'):
        inspect_file(evidence, max_bytes=MAX_LOCAL_EVIDENCE_BYTES + 1)
    manifest = build_case_manifest('case', [record])
    assert not verify_case_files(manifest, tmp_path, max_bytes=9)['files_verified']
    assert verify_case_files(manifest, tmp_path, max_bytes=10)['files_verified']


def test_copy_resumes_and_checks_prefix_and_final_digest(tmp_path):
    from signaltrace import resume_evidence_copy

    source = tmp_path / 'source.bin'
    destination = tmp_path / 'receiver.bin'
    source.write_bytes(b'abcdefghijk')
    record = inspect_file(source)
    destination.write_bytes(b'abcd')
    result = resume_evidence_copy(source, destination, record)
    assert result['resumed_bytes'] == 4
    assert result['copied_bytes'] == 7
    assert destination.read_bytes() == source.read_bytes()
    assert resume_evidence_copy(source, destination, record)['copied_bytes'] == 0
    destination.write_bytes(b'bad')
    with pytest.raises(EvidenceError, match='source prefix'):
        resume_evidence_copy(source, destination, record)
    assert destination.read_bytes() == b'bad'
    with pytest.raises(EvidenceError, match='Invalid partial copy'):
        resume_evidence_copy(source, source, record)


@pytest.mark.skipif(not Path('/proc/sys/kernel/random/boot_id').is_file(), reason='Linux boot identity required')
def test_resumable_verification_rejects_changed_file_and_forged_progress(tmp_path):
    from signaltrace import CHUNK_SIZE, verify_with_progress

    source = tmp_path / 'original.bin'
    source.write_bytes(b'x' * CHUNK_SIZE + b'final chunk')
    record = inspect_file(source, include_chunks=True)
    state = tmp_path / 'progress.json'
    key = b'k' * 32
    partial = verify_with_progress(source, record, state, key, max_chunks=1)
    assert partial['verified'] is False
    assert partial['newly_verified_chunks'] == 1
    genuine = state.read_bytes()
    document = json.loads(genuine)
    document['progress']['next_chunk'] = 2
    state.write_text(json.dumps(document))
    with pytest.raises(EvidenceError, match='authentication failed'):
        verify_with_progress(source, record, state, key)
    state.write_bytes(genuine)
    with pytest.raises(EvidenceError, match='authentication failed'):
        verify_with_progress(source, record, state, b'q' * 32)
    final = verify_with_progress(source, record, state, key)
    assert final['verified'] and final['resumed_chunks'] == 1 and final['newly_verified_chunks'] == 1
    with source.open('r+b') as evidence:
        evidence.write(b'y')
    with pytest.raises(EvidenceError, match='identity changed'):
        verify_with_progress(source, record, state, key)
    with pytest.raises(EvidenceError, match='chunk 0'):
        verify_with_progress(source, record, tmp_path / 'fresh.json', key)
