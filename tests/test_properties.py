"""Generated checks for report-number boundaries and committed audit heads."""
import json
from pathlib import Path
from tempfile import TemporaryDirectory

from hypothesis import given, settings, strategies as st
import pytest

from signaltrace import EvidenceError, build_audit, load_json, verify_audit


@settings(max_examples=80, derandomize=True, database=None)
@given(negative=st.booleans(), exponent=st.integers(min_value=309, max_value=10_000))
def test_reject_nested_out_of_range_json_number(negative, exponent):
    sign = "-" if negative else ""
    with TemporaryDirectory() as dir_name:
        report = Path(dir_name) / "evidence.json"
        report.write_text(f'{{"metadata": [{{"value": {sign}1e{exponent}}}]}}', encoding="utf-8")
        with pytest.raises(EvidenceError, match="Non-finite JSON number"):
            load_json(report)


@settings(max_examples=80, derandomize=True, database=None)
@given(st.floats(allow_nan=False, allow_infinity=False))
def test_finite_report_numbers_remain_readable(value):
    report_json = json.dumps({"metadata": [value]}, allow_nan=False)
    with TemporaryDirectory() as dir_name:
        report = Path(dir_name) / "evidence.json"
        report.write_text(report_json, encoding="utf-8")
        assert load_json(report) == {"metadata": [value]}


@settings(max_examples=80, derandomize=True, database=None)
@given(st.lists(st.integers(), min_size=1, max_size=20))
def test_pinned_audit_head_rejects_every_truncated_prefix(values):
    events = [{"value": value} for value in values]
    original = build_audit(events)
    head = original["head_sha256"]
    assert verify_audit(original, expected_head=head)
    for size in range(len(events)):
        prefix = build_audit(events[:size])
        assert verify_audit(prefix)
        assert not verify_audit(prefix, expected_head=head)
