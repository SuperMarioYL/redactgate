"""Tests for the m2 redaction core: redactor + audit + proxy surfaces.

Pins the contract the demo relies on:

- a planted 身份证 / 手机号 in a code snippet is masked field-level,
- the surrounding business logic survives byte-for-byte,
- a checksum *failure* (a plain 18-digit number) is left alone,
- an audit entry is emitted per masked field — and never carries the raw value,
- both proxy surfaces (stdin filter, HTTP body redaction) go through the same
  masking so behaviour is identical.

Every PII string here is synthetic (fabricated by running the checksum forward),
matching the fixtures in ``test_checksum.py``.
"""

from __future__ import annotations

import codecs
import contextlib
import gzip
import http.client
import io
import json
import socket
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest.mock import patch

import pytest
from click.testing import CliRunner

from redactgate.audit import (
    AUDIT_SCHEMA_VERSION,
    AuditEntry,
    AuditLog,
    build_entry,
    read_entries,
)
from redactgate.cli import cli
from redactgate.detectors import detect
from redactgate.detectors.cn_pii import _CHECKSUM_VALIDATORS
from redactgate.proxy import (
    ProxyConfig,
    RedactingProxyServer,
    UpstreamResponse,
    _httpx_forward,
    make_handler,
    redact_chunk,
    redact_json_payload,
    run_stdin_filter,
)
from redactgate.redactor import (
    RedactResult,
    mask_value,
    redact_text,
)
from redactgate.rules import (
    CHECKSUM_LABELS,
    MaskingStyle,
    MaskStyleName,
    Policy,
    RulesError,
    load_default_ruleset,
    load_ruleset,
)

# --------------------------------------------------------------------------- #
# A realistic code snippet: business logic + planted PII.
# --------------------------------------------------------------------------- #

ID_CARD = "110101199003078515"   # GB 11643 valid
PHONE = "13800138000"            # number plan
BANK_CARD = "6222021000112230"   # Luhn valid
BAD_ID = "110101199003078500"    # 18 digits, bad check digit -> must NOT mask

SNIPPET = (
    "def settle(amount):\n"
    "    fee = amount * 60 // 10000\n"
    f'    customer = {{"id_card": "{ID_CARD}", "phone": "{PHONE}"}}\n'
    f'    order_id = "{BAD_ID}"  # plain counter, not PII\n'
    "    return amount - fee\n"
)


# --------------------------------------------------------------------------- #
# mask_value — shape-preserving partial / full / label
# --------------------------------------------------------------------------- #


def test_partial_mask_preserves_length_and_shape() -> None:
    style = MaskingStyle()  # partial, keep 4/4
    masked = mask_value(ID_CARD, "id_card", style)
    assert masked == "1101**********8515"
    assert len(masked) == len(ID_CARD)
    assert masked[:4] == ID_CARD[:4]
    assert masked[-4:] == ID_CARD[-4:]


def test_partial_mask_keeps_grouping_separators() -> None:
    style = MaskingStyle()
    grouped = "6222 0210 0011 2230"
    masked = mask_value(grouped, "bank_card", style)
    # spaces survive so the field still reads as a card; digits in the middle go.
    assert len(masked) == len(grouped)
    assert masked[:4] == "6222"
    assert masked[-4:] == "2230"
    assert " " in masked


def test_full_mask_replaces_all_non_separators() -> None:
    style = MaskingStyle(style=MaskStyleName.FULL)
    masked = mask_value(PHONE, "phone", style)
    assert masked == "*" * len(PHONE)


def test_label_mask_uses_typed_tag() -> None:
    style = MaskingStyle(
        style=MaskStyleName.LABEL, labels={"id_card": "[身份证-已脱敏]"}
    )
    assert mask_value(ID_CARD, "id_card", style) == "[身份证-已脱敏]"


def test_partial_mask_short_value_still_masks_one_char() -> None:
    style = MaskingStyle(keep_prefix=4, keep_suffix=4)
    masked = mask_value("12345", "phone", style)
    assert masked != "12345"  # at least one char masked
    assert len(masked) == 5


# --------------------------------------------------------------------------- #
# redact_text — field-level masking, logic preserved, near-misses survive
# --------------------------------------------------------------------------- #


def test_redact_masks_planted_pii_field_level() -> None:
    result = redact_text(SNIPPET)
    # the planted id card + phone are gone from the output...
    assert ID_CARD not in result.text
    assert PHONE not in result.text
    # ...replaced by shape-preserving masks.
    assert "1101**********8515" in result.text
    # business logic survives byte-for-byte.
    assert "def settle(amount):" in result.text
    assert "fee = amount * 60 // 10000" in result.text
    assert "return amount - fee" in result.text


def test_redact_leaves_checksum_failures_untouched() -> None:
    result = redact_text(SNIPPET)
    # a plain 18-digit counter (bad check digit) is NOT a real id card -> survives.
    assert BAD_ID in result.text
    assert all(r.detection.raw != BAD_ID for r in result.redactions)


def test_redact_reports_each_redaction_in_order() -> None:
    result = redact_text(SNIPPET)
    types = [r.type for r in result.redactions]
    assert "id_card" in types
    assert "phone" in types
    # redactions are in document order (ascending start offset).
    starts = [r.detection.start for r in result.redactions]
    assert starts == sorted(starts)


def test_redact_counts_by_type() -> None:
    result = redact_text(SNIPPET)
    counts = result.counts_by_type()
    assert counts.get("id_card") == 1
    assert counts.get("phone") == 1


def test_redact_empty_text_is_noop() -> None:
    result = redact_text("just some logic, no pii here\n")
    assert result.changed is False
    assert result.count == 0
    assert result.text == "just some logic, no pii here\n"


def test_block_policy_sets_blocked_flag() -> None:
    # A ruleset whose default policy is block should flag the result.
    import redactgate.rules as rules_mod

    base = load_default_ruleset()
    blocking = rules_mod.Ruleset(
        version=base.version,
        default_policy=Policy.BLOCK,
        min_confidence=base.min_confidence,
        masking=base.masking,
        detectors=base.detectors,
        allowlist=base.allowlist,
        custom_patterns=base.custom_patterns,
    )
    result = redact_text(SNIPPET, blocking)
    assert result.blocked is True
    assert all(r.policy is Policy.BLOCK for r in result.redactions)


# --------------------------------------------------------------------------- #
# v0.7 — overlapping spans + grouped phone (regression for the two v0.7 fixes)
# --------------------------------------------------------------------------- #


def test_overlap_id_card_x_masked_once_not_twice() -> None:
    # A 身份证 ending in the 'X' check digit whose 17-digit prefix also passes
    # Luhn is matched by BOTH id_card (18 chars) and bank_card (17-digit prefix)
    # on overlapping-but-not-identical spans. It must be masked + audited
    # exactly once (as id_card), not double-counted as a bank_card.
    card = "11010119900300206X"  # GB 11643 valid; 17-digit prefix Luhn-valid
    result = redact_text(f"id={card}")
    assert card not in result.text
    assert result.count == 1
    assert [r.type for r in result.redactions] == ["id_card"]


def test_grouped_phone_with_separators_is_detected_and_masked() -> None:
    # A Chinese mobile written with space/dash separators (138-0013-8000 /
    # 138 0013 8000 — the common display form in code/diffs) is detected like a
    # grouped bank card, not leaked byte-for-byte.
    for formatted in ("138-0013-8000", "138 0013 8000"):
        text = f"call {formatted}"
        result = redact_text(text)
        assert formatted not in result.text
        assert result.count == 1
        assert result.redactions[0].type == "phone"
        assert result.text.startswith("call ")


# --------------------------------------------------------------------------- #
# audit — entry per masked field, masked preview only (never raw), roundtrip
# --------------------------------------------------------------------------- #


def test_audit_entry_never_contains_raw_value() -> None:
    result = redact_text(SNIPPET)
    id_redaction = next(r for r in result.redactions if r.type == "id_card")
    entry = build_entry(id_redaction, file="leaky.py")
    blob = entry.to_json()
    assert ID_CARD not in blob               # raw PII must not be in the log
    assert entry.masked_preview == id_redaction.masked
    assert entry.schema == AUDIT_SCHEMA_VERSION
    assert entry.type == "id_card"
    assert entry.action == "mask"
    assert entry.checksum_valid is True
    assert entry.rule_id == "id_card"


def test_audit_log_appends_jsonl_and_reads_back(tmp_path) -> None:
    audit_file = tmp_path / "audit.jsonl"
    result = redact_text(SNIPPET)
    with AuditLog(audit_file) as log:
        written = log.append_redactions(result.redactions, file="leaky.py")
    assert written == result.count

    # one JSON object per line.
    lines = audit_file.read_text(encoding="utf-8").splitlines()
    assert len(lines) == result.count
    for line in lines:
        obj = json.loads(line)
        assert obj["schema"] == AUDIT_SCHEMA_VERSION
        assert obj["file"] == "leaky.py"

    entries = list(read_entries(audit_file))
    assert len(entries) == result.count
    assert {e.type for e in entries} >= {"id_card", "phone"}


def test_audit_entry_roundtrip_dict() -> None:
    entry = AuditEntry(
        schema=AUDIT_SCHEMA_VERSION,
        ts="2026-01-01T00:00:00+00:00",
        type="phone",
        action="mask",
        checksum_valid=False,
        file="x.py",
        rule_id="phone",
        masked_preview="138****8000",
        line=3,
        col=7,
    )
    again = AuditEntry.from_dict(json.loads(entry.to_json()))
    assert again == entry


# --------------------------------------------------------------------------- #
# proxy — stdin filter + JSON body redaction share the masking core
# --------------------------------------------------------------------------- #


def test_stdin_filter_masks_and_audits(tmp_path) -> None:
    audit_file = tmp_path / "audit.jsonl"
    with AuditLog(audit_file) as log:
        config = ProxyConfig.build(audit=log)
        stdin = io.StringIO(SNIPPET)
        stdout = io.StringIO()
        result = run_stdin_filter(config, stdin=stdin, stdout=stdout)

    out = stdout.getvalue()
    assert ID_CARD not in out
    assert PHONE not in out
    assert "def settle(amount):" in out
    assert result.count >= 2
    # audit captured the same number of fields.
    assert len(audit_file.read_text(encoding="utf-8").splitlines()) == result.count


def test_redact_json_payload_preserves_structure() -> None:
    config = ProxyConfig.build()
    payload = {
        "model": "demo",
        "messages": [
            {"role": "user", "content": f'fix this: id_card = "{ID_CARD}"'},
            {"role": "system", "content": "no pii here"},
        ],
        "max_tokens": 256,
    }
    masked = redact_json_payload(payload, config, source="<test>")
    # redact_json_payload now returns a JsonRedaction (payload + blocked flag);
    # structure is identical and the blocked flag is False under the default
    # (mask) policy.
    assert masked.blocked is False
    out = masked.payload
    # structure identical, scalars untouched.
    assert out["model"] == "demo"
    assert out["max_tokens"] == 256
    assert isinstance(out["messages"], list)
    # PII inside a string leaf is gone; surrounding text preserved.
    user_content = out["messages"][0]["content"]
    assert ID_CARD not in user_content
    assert "fix this:" in user_content
    assert out["messages"][1]["content"] == "no pii here"


def test_redact_chunk_is_shared_choke_point() -> None:
    config = ProxyConfig.build()
    result = redact_chunk(SNIPPET, config, source="<unit>")
    assert isinstance(result, RedactResult)
    assert ID_CARD not in result.text


def test_http_handler_redacts_json_body_before_forwarding() -> None:
    # Capture what the proxy forwards upstream via a fake forward() — no socket.
    forwarded: dict[str, object] = {}

    def fake_forward(method, url, headers, body, timeout):
        forwarded["body"] = body
        return UpstreamResponse(
            status_code=200,
            headers={"Content-Type": "application/json"},
            content=b'{"ok": true}',
        )

    config = ProxyConfig.build()
    handler_cls = make_handler(config, fake_forward)

    body = json.dumps(
        {"messages": [{"role": "user", "content": f"see {ID_CARD}"}]}
    ).encode("utf-8")

    # Drive the handler's body-redaction path directly (no real HTTP needed).
    fake = handler_cls.__new__(handler_cls)
    fake.command = "POST"
    fake.path = "https://api.example.com/v1/chat"
    redacted = handler_cls._redact_body(fake, body, "application/json")

    decoded = json.loads(redacted.body.decode("utf-8"))
    content = decoded["messages"][0]["content"]
    assert ID_CARD not in content
    assert content.startswith("see ")


# --------------------------------------------------------------------------- #
# End-to-end on the shipped demo file.
# --------------------------------------------------------------------------- #


def test_demo_file_masks_all_planted_pii() -> None:
    from pathlib import Path

    repo_root = Path(__file__).resolve().parents[1]
    demo = repo_root / "examples" / "demo-repo" / "leaky.py"
    text = demo.read_text(encoding="utf-8")
    result = redact_text(text)

    # all planted checksum-valid PII is masked...
    assert "110101199003078515" not in result.text   # id_card
    assert "13800138000" not in result.text           # phone
    assert "6222021000112230" not in result.text      # bank_card
    assert "91110108MA01ABCD1E" not in result.text    # uscc
    # ...the bad-check-digit counter survives (not real PII)...
    assert "110101199003078500" in result.text
    # ...and the business logic is untouched.
    assert "def settle_order(amount_cents: int" in result.text
    assert "fee = (amount_cents * fee_bps) // 10_000" in result.text

    types = result.counts_by_type()
    assert types.get("id_card", 0) >= 1
    assert types.get("phone", 0) >= 2          # two planted phones
    assert types.get("bank_card", 0) >= 1
    assert types.get("uscc", 0) >= 1
    assert types.get("intranet_domain", 0) >= 1


# --------------------------------------------------------------------------- #
# v0.2 m2 — thread-safe audit log + robust read_entries (bug-hunter bh2/bh3)
# --------------------------------------------------------------------------- #


def test_audit_log_concurrent_appends_stay_clean(tmp_path) -> None:
    audit_file = tmp_path / "audit.jsonl"
    redactions = redact_text(SNIPPET).redactions  # id_card + phone
    assert len(redactions) >= 2

    log = AuditLog(audit_file)
    n_threads, k = 8, 100

    def worker() -> None:
        for _ in range(k):
            for r in redactions:
                log.append(build_entry(r, file="leaky.py"))

    threads = [threading.Thread(target=worker) for _ in range(n_threads)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    log.close()

    expected = n_threads * k * len(redactions)
    lines = audit_file.read_text(encoding="utf-8").splitlines()
    assert len(lines) == expected  # no lost / merged lines
    for line in lines:
        json.loads(line)  # every line is a clean JSON object (no interleaving)
    assert log.count == expected


def test_read_entries_skips_malformed_lines(tmp_path) -> None:
    audit_file = tmp_path / "audit.jsonl"
    good = build_entry(
        next(r for r in redact_text(SNIPPET).redactions if r.type == "id_card"),
        file="leaky.py",
    ).to_json()
    # 3 good lines + 1 garbage + 1 blank line.
    audit_file.write_text(
        f"{good}\nNOT JSON HERE\n{good}\n   \n{good}\n", encoding="utf-8"
    )
    entries = list(read_entries(audit_file))
    assert len(entries) == 3
    assert all(e.type == "id_card" for e in entries)


# --------------------------------------------------------------------------- #
# v0.2 m3 — `redactgate mask` + `scan` stdin/multi-path (feature)
# --------------------------------------------------------------------------- #


def test_mask_command_masks_stdin() -> None:
    runner = CliRunner()
    result = runner.invoke(cli, ["mask"], input=SNIPPET)
    assert result.exit_code == 0
    assert ID_CARD not in result.output
    assert PHONE not in result.output
    assert "def settle(amount):" in result.output  # business logic survives


def test_mask_command_report_and_style() -> None:
    runner = CliRunner()
    result = runner.invoke(cli, ["mask", "--report", "--style", "full"], input=SNIPPET)
    assert result.exit_code == 0
    assert ID_CARD not in result.output
    assert "id_card" in result.output  # per-type summary table on stderr


def test_scan_reads_stdin() -> None:
    runner = CliRunner()
    result = runner.invoke(cli, ["scan", "-"], input=SNIPPET)
    assert result.exit_code == 1  # PII found -> non-zero (CI gate)
    assert "id_card" in result.output


def test_scan_aggregates_multiple_files(tmp_path) -> None:
    a = tmp_path / "a.py"
    a.write_text(f'id = "{ID_CARD}"\n', encoding="utf-8")
    b = tmp_path / "b.py"
    b.write_text(f'phone = "{PHONE}"\n', encoding="utf-8")
    runner = CliRunner()
    result = runner.invoke(cli, ["scan", str(a), str(b)])
    assert result.exit_code == 1
    # one id_card (a.py) + one phone (b.py) aggregated across both files.
    assert "2 hit(s)" in result.output


def test_scan_clean_file_exits_zero(tmp_path) -> None:
    clean = tmp_path / "clean.py"
    clean.write_text("def add(a, b):\n    return a + b\n", encoding="utf-8")
    runner = CliRunner()
    result = runner.invoke(cli, ["scan", str(clean)])
    assert result.exit_code == 0
    assert "no CN-PII" in result.output


def test_scan_clean_status_line_is_wrap_proof(tmp_path, monkeypatch) -> None:
    """Regression (v0.9.0 fix-cli-status-soft-wrap): the one-line scan status
    must survive any console width unsplit.

    On shipped v0.8.0 the status print went through rich with the default
    ``soft_wrap=False``, so in a non-TTY (default width 80) a long file path
    made rich word-wrap the line mid-phrase. In CI the wrap landed inside
    "no CN-PII" (``'...clean.py: no \\nCN-PII detected.'``), failing
    ``test_scan_clean_file_exits_zero`` on both matrix legs and leaving the
    ``ci`` workflow red on main since 2026-09-08. Whether the old test passed
    was pure tmp-path-length luck. Force a narrow width so pre-fix source
    deterministically wraps, then require the status to stay one line.
    """
    clean = tmp_path / "clean.py"
    clean.write_text("def add(a, b):\n    return a + b\n", encoding="utf-8")
    # Narrower than any real tmp path, so pre-fix source must wrap the status.
    monkeypatch.setenv("COLUMNS", "20")
    runner = CliRunner()
    result = runner.invoke(cli, ["scan", str(clean)])
    assert result.exit_code == 0
    assert "no CN-PII" in result.output
    assert result.output.count("\n") == 1, f"status line wrapped: {result.output!r}"


# --------------------------------------------------------------------------- #
# v0.3.0 — PII/redaction-correctness fixes.
#
# Three fail-open / leak bugs folded as type:fix milestones:
#   fix-block-policy-fail-open  — Policy.BLOCK now actually stops egress
#   fix-numeric-json-pii-leak   — numeric JSON leaves are masked, not leaked
#   fix-https-proxy-no-connect  — HTTPS surface via an --upstream gateway mode
#
# Each regression test below FAILS without its fix (verified by revert).
# --------------------------------------------------------------------------- #


def _blocking_ruleset():
    """The bundled default ruleset with default_policy overridden to BLOCK."""
    import redactgate.rules as rules_mod

    base = load_default_ruleset()
    return rules_mod.Ruleset(
        version=base.version,
        default_policy=Policy.BLOCK,
        min_confidence=base.min_confidence,
        masking=base.masking,
        detectors=base.detectors,
        allowlist=base.allowlist,
        custom_patterns=base.custom_patterns,
    )


class _FakeHeaders:
    """Minimal stand-in for ``BaseHTTPRequestHandler.headers``."""

    def __init__(self, pairs):
        self._pairs = list(pairs)

    def get(self, key, default=None):
        for k, v in self._pairs:
            if k.lower() == key.lower():
                return v
        return default

    def items(self):
        return list(self._pairs)


class _FakeRFile:
    def __init__(self, data: bytes):
        self._data = data

    def read(self, n: int = -1) -> bytes:
        if n < 0 or n >= len(self._data):
            d, self._data = self._data, b""
        else:
            d, self._data = self._data[:n], self._data[n:]
        return d

    def readline(self, size: int = -1) -> bytes:
        idx = self._data.find(b"\n")
        end = len(self._data) if idx == -1 else idx + 1
        if size >= 0:
            end = min(end, size)
        line, self._data = self._data[:end], self._data[end:]
        return line


class _FakeWFile:
    def __init__(self):
        self.written = b""

    def write(self, data: bytes) -> None:
        self.written += data

    def flush(self) -> None:  # no-op for the in-memory harness
        return


def _drive_handle(handler_cls, *, command, path, body=b"", headers=()):
    """Drive ``_handle()`` with fake I/O (no socket).

    Returns ``(status, wfile_bytes, sent)`` where ``sent`` is the ordered list
    of ``(tag, *args)`` the handler emitted via send_response / send_header /
    end_headers — so header-level regressions (dropped/forwarded headers,
    chunked vs. content-length) can be asserted directly.
    """
    fake = handler_cls.__new__(handler_cls)
    fake.command = command
    fake.path = path
    fake.headers = _FakeHeaders(headers)
    fake.rfile = _FakeRFile(body)
    wfile = _FakeWFile()
    fake.wfile = wfile
    sent = []

    fake.send_response = lambda code: sent.append(("status", code))
    fake.send_header = lambda k, v: sent.append(("hdr", k, v))
    fake.end_headers = lambda: sent.append(("end",))
    handler_cls._handle(fake)
    status = next((c for tag, c in sent if tag == "status"), None)
    return status, wfile.written, sent


def _sent_headers(sent):
    """Lower-cased (key, value) pairs the handler emitted via send_header."""
    return [(t[1].lower(), t[2]) for t in sent if t[0] == "hdr"]


# --- fix-block-policy-fail-open: every egress surface honours Policy.BLOCK --- #


def test_block_policy_proxy_returns_403_and_does_not_forward() -> None:
    """HTTP surface: a BLOCK hit must 403 WITHOUT calling forward (no egress)."""
    forwarded: dict[str, object] = {}

    def fake_forward(method, url, headers, body, timeout):
        forwarded["called"] = True
        forwarded["url"] = url
        forwarded["body"] = body
        return UpstreamResponse(
            200, {"Content-Type": "application/json"}, b'{"ok": true}'
        )

    config = ProxyConfig.build(ruleset=_blocking_ruleset())
    handler_cls = make_handler(config, fake_forward)

    body = json.dumps(
        {"messages": [{"role": "user", "content": f"see {ID_CARD}"}]}
    ).encode("utf-8")
    status, wfile, _sent = _drive_handle(
        handler_cls,
        command="POST",
        path="/v1/messages",
        body=body,
        headers=[
            ("Content-Type", "application/json"),
            ("Content-Length", str(len(body))),
        ],
    )

    assert status == 403  # block response, not the 200 from upstream
    assert "called" not in forwarded  # forward() never invoked -> no PII egress
    assert ID_CARD not in wfile.decode("utf-8", "replace")


def test_block_policy_stdin_filter_writes_nothing() -> None:
    """stdin surface: a BLOCK hit must write nothing to stdout."""
    config = ProxyConfig.build(ruleset=_blocking_ruleset())
    stdin = io.StringIO(SNIPPET)
    stdout = io.StringIO()
    result = run_stdin_filter(config, stdin=stdin, stdout=stdout)

    assert result.blocked is True
    assert stdout.getvalue() == ""  # neither raw nor masked bytes egressed
    assert ID_CARD not in stdout.getvalue()


def test_block_policy_mask_command_exits_nonzero_no_stdout(tmp_path) -> None:
    """`redactgate mask` under a block policy exits non-zero with clean stdout."""
    block_rules = tmp_path / "block.yaml"
    block_rules.write_text("default_policy: block\n", encoding="utf-8")

    runner = CliRunner()
    result = runner.invoke(cli, ["mask", "--rules", str(block_rules)], input=SNIPPET)

    assert result.exit_code == 1  # non-zero on block (was 0 before the fix)
    assert ID_CARD not in result.output  # no raw PII egress
    # not even the masked rendering egressed — stdout stays clean on block
    assert "1101**********8515" not in result.output


# --- fix-numeric-json-pii-leak: numeric JSON leaves are masked --------------- #


def test_redact_json_payload_masks_numeric_pii() -> None:
    """A numeric id_card leaf is redacted, not leaked byte-for-byte."""
    config = ProxyConfig.build()
    payload = {"id_card": 110101199003078515, "max_tokens": 256, "flag": True}
    jr = redact_json_payload(payload, config, source="<test>")

    serialized = json.dumps(jr.payload, ensure_ascii=False)
    assert "110101199003078515" not in serialized  # raw numeric PII did not leak
    assert "1101**********8515" in serialized  # masked rendering present
    assert jr.payload["id_card"] != 110101199003078515  # value changed (masked)
    # non-PII numeric leaf: type + value preserved
    assert jr.payload["max_tokens"] == 256
    assert isinstance(jr.payload["max_tokens"], int)
    # bool leaf left untouched (not coerced by the int branch)
    assert jr.payload["flag"] is True
    assert jr.blocked is False  # default policy is mask, not block


# --- fix-https-proxy-no-connect: --upstream gateway routes HTTPS requests --- #


def test_upstream_gateway_joins_path_and_routes_request() -> None:
    """Gateway mode joins self.path to the --upstream base and forwards over HTTPS."""
    forwarded: dict[str, object] = {}

    def fake_forward(method, url, headers, body, timeout):
        forwarded["method"] = method
        forwarded["url"] = url
        forwarded["body"] = body
        forwarded["headers"] = headers
        return UpstreamResponse(
            200, {"Content-Type": "application/json"}, b'{"ok": true}'
        )

    config = ProxyConfig.build(upstream="https://api.anthropic.com")
    handler_cls = make_handler(config, fake_forward)

    body = json.dumps({"messages": [{"role": "user", "content": "hi"}]}).encode("utf-8")
    status, wfile, sent = _drive_handle(
        handler_cls,
        command="POST",
        path="/v1/messages",
        body=body,
        headers=[
            ("Content-Type", "application/json"),
            ("Content-Length", str(len(body))),
            ("Host", "127.0.0.1:8888"),  # the client's local base-url Host
        ],
    )

    assert status == 200
    # the relative path was joined to the upstream base -> routed over HTTPS
    assert forwarded["url"] == "https://api.anthropic.com/v1/messages"
    assert forwarded["method"] == "POST"
    assert b'{"ok": true}' in wfile  # upstream response streamed straight back
    # fix-gateway-forwarded-host-header: the client's 127.0.0.1:8888 Host must NOT
    # be forwarded to the upstream (httpx derives Host from the upstream URL).
    fwd = forwarded["headers"]
    assert "host" not in {k.lower() for k in fwd}
    assert all(v != "127.0.0.1:8888" for v in fwd.values())


# --------------------------------------------------------------------------- #
# v0.4.0 — gateway-mode correctness fixes.
#
# Three type:fix milestones on the gateway _httpx_forward / _handle path:
#   fix-gateway-forwarded-host-header     — drop client Host before forwarding
#   fix-gateway-gzip-content-encoding...  — drop content-encoding (httpx decompressed)
#   fix-gateway-buffers-streaming-resp.   — stream SSE instead of buffering
#
# Each regression test below FAILS without its fix (verified by revert).
# --------------------------------------------------------------------------- #


# --- shared local upstream servers (real httpx transport, no MITM) -------- #


class _SilentHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *_args):
        return

    def _drain_request(self):
        length = int(self.headers.get("Content-Length", "0") or "0")
        if length:
            self.rfile.read(length)


@contextlib.contextmanager
def _local_server(handler_cls):
    """Spin a threaded local HTTP upstream on a free port; yield its base URL."""
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
    port = httpd.server_address[1]
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{port}"
    finally:
        httpd.shutdown()
        httpd.server_close()
        thread.join(timeout=5)


def _decode_chunked(data: bytes) -> bytes:
    """Parse an HTTP/1.1 chunked body (as emitted by _handle) back to bytes."""
    out = bytearray()
    i = 0
    while i < len(data):
        crlf = data.find(b"\r\n", i)
        if crlf == -1:
            break
        size = int(data[i:crlf].split(b";")[0].strip(), 16)
        if size == 0:
            break  # terminating chunk
        i = crlf + 2
        out += data[i : i + size]
        i += size + 2  # skip chunk data + trailing CRLF
    return bytes(out)


SSE_EVENTS = (
    b'data: {"choices":[{"delta":{"content":"hel"}}]}\n\n'
    b'data: {"choices":[{"delta":{"content":"lo"}}]}\n\n'
    b'data: [DONE]\n\n'
)

GZIP_PAYLOAD = b'{"ok": true, "msg": "hello"}'


class _SSEUpstream(_SilentHandler):
    def do_POST(self):
        self._drain_request()
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Cache-Control", "no-cache")
        self.send_header("Connection", "close")
        self.close_connection = True
        self.end_headers()
        for event in SSE_EVENTS.split(b"\n\n"):
            if event:
                self.wfile.write(event + b"\n\n")
                self.wfile.flush()


class _GzipUpstream(_SilentHandler):
    def do_POST(self):
        self._drain_request()
        body = gzip.compress(GZIP_PAYLOAD)
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Encoding", "gzip")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.close_connection = True
        self.end_headers()
        self.wfile.write(body)
        self.wfile.flush()


# --- fix-gateway-forwarded-host-header -------------------------------------- #


def test_gateway_does_not_forward_client_host_header() -> None:
    """Dedicated red->green: the client's local Host never reaches the upstream."""
    forwarded: dict[str, object] = {}

    def fake_forward(method, url, headers, body, timeout):
        forwarded["headers"] = headers
        return UpstreamResponse(200, {"Content-Type": "text/plain"}, b"ok")

    config = ProxyConfig.build(upstream="https://api.anthropic.com")
    handler_cls = make_handler(config, fake_forward)

    body = b'{"messages":[]}'
    status, _wfile, _sent = _drive_handle(
        handler_cls,
        command="POST",
        path="/v1/messages",
        body=body,
        headers=[
            ("Content-Type", "application/json"),
            ("Content-Length", str(len(body))),
            ("Host", "127.0.0.1:8888"),
            ("X-Trace", "keep-me"),
        ],
    )
    assert status == 200
    fwd = forwarded["headers"]
    keys = {k.lower() for k in fwd}
    assert "host" not in keys        # client Host dropped -> httpx derives it
    assert "x-trace" in keys          # other headers still forwarded


# --- fix-gateway-gzip-content-encoding-corrupts-response -------------------- #


def test_gateway_drops_content_encoding_on_decompressed_body() -> None:
    """httpx already decompressed; advertising content-encoding would corrupt it."""
    decompressed = b'{"ok": true}'

    def fake_forward(method, url, headers, body, timeout):
        # httpx auto-decompresses: content is plain but headers still advertise gzip.
        return UpstreamResponse(
            200,
            {
                "Content-Type": "application/json",
                "Content-Encoding": "gzip",
                "Content-Length": "42",
            },
            content=decompressed,
        )

    config = ProxyConfig.build(upstream="https://api.anthropic.com")
    handler_cls = make_handler(config, fake_forward)

    body = b'{"messages":[]}'
    status, wfile, sent = _drive_handle(
        handler_cls,
        command="POST",
        path="/v1/messages",
        body=body,
        headers=[
            ("Content-Type", "application/json"),
            ("Content-Length", str(len(body))),
        ],
    )
    assert status == 200
    hdrs = dict(_sent_headers(sent))
    assert "content-encoding" not in hdrs                       # gzip NOT re-advertised
    assert hdrs["content-length"] == str(len(decompressed))    # recomputed to identity len
    assert wfile == decompressed                                  # identity body verbatim


def test_gateway_gzip_response_decodable_end_to_end() -> None:
    """Real gzipped upstream + real httpx: client receives identity (decodable) JSON."""
    with _local_server(_GzipUpstream) as base:
        config = ProxyConfig.build(upstream=base)
        handler_cls = make_handler(config, _httpx_forward)
        body = json.dumps({"messages": [{"role": "user", "content": "hi"}]}).encode("utf-8")
        status, wfile, sent = _drive_handle(
            handler_cls,
            command="POST",
            path="/v1/messages",
            body=body,
            headers=[
                ("Content-Type", "application/json"),
                ("Content-Length", str(len(body))),
                ("Accept-Encoding", "gzip"),
            ],
        )
    assert status == 200
    hdrs = dict(_sent_headers(sent))
    assert "content-encoding" not in hdrs
    assert hdrs["content-length"] == str(len(GZIP_PAYLOAD))
    # the body is the decompressed JSON — a client can json.loads it directly.
    assert json.loads(wfile.decode("utf-8")) == json.loads(GZIP_PAYLOAD.decode("utf-8"))


# --- fix-gateway-buffers-streaming-response -------------------------------- #


def test_gateway_streams_sse_response_chunked() -> None:
    """A streaming upstream body is forwarded under Transfer-Encoding: chunked."""
    chunks = [
        b'data: {"delta":"hel"}\n\n',
        b'data: {"delta":"lo"}\n\n',
        b'data: [DONE]\n\n',
    ]

    def fake_forward(method, url, headers, body, timeout):
        return UpstreamResponse(
            200,
            {
                "Content-Type": "text/event-stream",
                "Content-Encoding": "gzip",  # must be dropped even on the stream path
            },
            stream=iter(chunks),
        )

    config = ProxyConfig.build(upstream="https://api.anthropic.com")
    handler_cls = make_handler(config, fake_forward)

    body = b'{"messages":[]}'
    status, wfile, sent = _drive_handle(
        handler_cls,
        command="POST",
        path="/v1/messages",
        body=body,
        headers=[
            ("Content-Type", "application/json"),
            ("Content-Length", str(len(body))),
        ],
    )
    assert status == 200
    hdrs = dict(_sent_headers(sent))
    assert hdrs.get("transfer-encoding") == "chunked"
    assert "content-length" not in hdrs        # streamed -> no Content-Length
    assert "content-encoding" not in hdrs        # content-encoding dropped on stream path too
    assert wfile.endswith(b"0\r\n\r\n")          # terminating chunk
    assert wfile.startswith(("%x\r\n" % len(chunks[0])).encode("ascii"))
    assert _decode_chunked(wfile) == b"".join(chunks)  # body reconstructs from chunks


def test_httpx_forward_streams_sse_without_buffering() -> None:
    """_httpx_forward returns a stream (not buffered content) for text/event-stream."""
    with _local_server(_SSEUpstream) as base:
        resp = _httpx_forward(
            "POST",
            base + "/v1/messages",
            {"Content-Type": "application/json"},
            b'{"m":1}',
            10.0,
        )
        assert resp.stream is not None
        assert resp.content == b""  # body was NOT buffered
        received = b"".join(resp.stream)  # consuming closes the httpx client
    assert SSE_EVENTS in received


def test_gateway_streams_sse_response_end_to_end() -> None:
    """Real SSE upstream + real httpx: tokens stream back chunked to the client."""
    with _local_server(_SSEUpstream) as base:
        config = ProxyConfig.build(upstream=base)
        handler_cls = make_handler(config, _httpx_forward)
        body = json.dumps(
            {"messages": [{"role": "user", "content": "hi"}], "stream": True}
        ).encode("utf-8")
        status, wfile, sent = _drive_handle(
            handler_cls,
            command="POST",
            path="/v1/messages",
            body=body,
            headers=[
                ("Content-Type", "application/json"),
                ("Content-Length", str(len(body))),
            ],
        )
    assert status == 200
    hdrs = dict(_sent_headers(sent))
    assert hdrs.get("transfer-encoding") == "chunked"
    assert "content-length" not in hdrs
    assert "content-encoding" not in hdrs
    assert wfile.endswith(b"0\r\n\r\n")
    assert _decode_chunked(wfile) == SSE_EVENTS  # every SSE event reached the client


# --------------------------------------------------------------------------- #
# v0.5.0 — gateway-mode resource-leak fix + httpx-client reuse.
#
#   fix-gateway-stream-leak-on-header-send  (type:fix)
#       close the upstream SSE stream even when end_headers() raises on a
#       mid-SSE client disconnect (was leaked: try/finally started AFTER the
#       header send, so BrokenPipeError skipped the finally).
#   reuse-httpx-client-in-gateway-forward  (quality)
#       one long-lived httpx.Client across gateway requests (amortized TLS,
#       keepalive) instead of a fresh handshake per request; closed on shutdown.
#
# Each regression test below FAILS without its source change (verified by
# revert / mutation).
# --------------------------------------------------------------------------- #


# --- fix-gateway-stream-leak-on-header-send ------------------------------- #


def test_gateway_closes_upstream_stream_when_header_send_fails() -> None:
    """A client disconnect during response-header send must still close the
    real httpx streaming Response even when iteration never began.

    end_headers() flushes the header buffer to self.wfile, so a client that
    disconnected before the first chunk (the coding-agent cancel-mid-SSE
    pattern) makes it raise BrokenPipeError. The v0.5.0 fix relocated the
    try/finally so the finally still calls upstream_resp.stream.close(). But
    on the REAL httpx path upstream_resp.stream was _httpx_forward's _stream()
    generator, and the for-loop that would start it sits AFTER end_headers() —
    so when end_headers() raises the generator is still in the CREATED state,
    and gen.close() on a never-started generator is a no-op that does NOT run
    _stream()'s finally, so response.close() was never called and the httpx
    streaming Response (+owned Client) leaked. The v0.5.0 regression test
    passed only because its fake stream was a class with a plain .close(), not
    a generator — it never exercised the real path.

    v0.6.0 replaces _stream() with _UpstreamStream, a non-generator iterator
    whose .close() unconditionally calls response.close() (+client.close() when
    owned). This test uses a REAL SSE upstream + _httpx_forward and a fake
    end_headers() that raises before the first next(), then spies on
    httpx.Response.close / httpx.Client.close to assert both were actually
    called despite iteration never beginning — the path the v0.5.0 fake missed.
    """
    import httpx

    resp_closed = {"n": 0}
    client_closed = {"n": 0}
    real_resp_close = httpx.Response.close
    real_client_close = httpx.Client.close

    def spy_resp_close(self_):
        resp_closed["n"] += 1
        return real_resp_close(self_)

    def spy_client_close(self_):
        client_closed["n"] += 1
        return real_client_close(self_)

    with _local_server(_SSEUpstream) as base:
        config = ProxyConfig.build(upstream=base)
        # _httpx_forward with no client= owns a per-call Client, so closing the
        # stream closes both the httpx Response AND the owned Client.
        with patch.object(httpx.Response, "close", spy_resp_close), patch.object(
            httpx.Client, "close", spy_client_close
        ):
            handler_cls = make_handler(config, _httpx_forward)
            body = json.dumps({"messages": [], "stream": True}).encode("utf-8")
            fake = handler_cls.__new__(handler_cls)
            fake.command = "POST"
            fake.path = "/v1/messages"
            fake.headers = _FakeHeaders(
                [
                    ("Content-Type", "application/json"),
                    ("Content-Length", str(len(body))),
                ]
            )
            fake.rfile = _FakeRFile(body)
            wfile = _FakeWFile()
            # The client is gone: a terminating-chunk write would also raise.
            # The finally must swallow this so it does not mask the original
            # header error.
            wfile.write = lambda _data: (_ for _ in ()).throw(
                BrokenPipeError("terminating-chunk-write-failed")
            )
            fake.wfile = wfile
            sent = []
            fake.send_response = lambda code: sent.append(("status", code))
            fake.send_header = lambda k, v: sent.append(("hdr", k, v))

            def _end_headers():
                sent.append(("end",))
                raise BrokenPipeError("header-send-failed")

            fake.end_headers = _end_headers

            # The header-send error propagates (it is the original); the finally
            # must have run first, closing the upstream stream.
            propagated = None
            try:
                handler_cls._handle(fake)
            except BrokenPipeError as exc:
                propagated = exc

    # The httpx streaming Response (and the owned Client) were released by the
    # handler's finally even though end_headers() raised before iteration began.
    # With the old bare-generator _stream(), gen.close() on a never-started
    # generator was a no-op and these stayed 0 (the leak).
    assert resp_closed["n"] == 1
    assert client_closed["n"] == 1
    # The original header-send error propagated, NOT masked by the
    # terminating-chunk write error (the guard swallowed the second one).
    assert propagated is not None
    assert "header-send-failed" in str(propagated)


# --- reuse-httpx-client-in-gateway-forward --------------------------------- #


def test_httpx_forward_reuses_shared_client_without_closing_it() -> None:
    """A shared httpx.Client passed into _httpx_forward is reused, not closed.

    Only the per-request streaming Response is closed (in the generator's
    finally); the shared Client stays open across requests so the gateway can
    amortize the TLS handshake and keep connections alive. This is the unit
    contract the server-level reuse leans on.
    """
    import httpx

    with _local_server(_SSEUpstream) as base:
        shared = httpx.Client(timeout=10.0, follow_redirects=False)
        try:
            for _ in range(2):
                resp = _httpx_forward(
                    "POST",
                    base + "/v1/messages",
                    {"Content-Type": "application/json"},
                    b'{"m":1}',
                    10.0,
                    client=shared,
                )
                assert resp.stream is not None
                received = b"".join(resp.stream)  # consume -> closes Response, not Client
                assert SSE_EVENTS in received
            # the shared client is still open and reusable (Responses closed,
            # not the Client)
            assert shared.is_closed is False
        finally:
            shared.close()
    assert shared.is_closed is True


def test_gateway_reuses_one_httpx_client_across_requests() -> None:
    """RedactingProxyServer owns a single httpx.Client reused across requests.

    Before the fix _httpx_forward constructed+closed a fresh httpx.Client per
    gateway request, so every request did a full TLS handshake with no
    keepalive. Now the server owns one long-lived, thread-safe Client (closed
    on shutdown); only individual Responses are closed per request. Asserts
    exactly one httpx.Client is constructed for N requests (was N before).
    """
    import httpx

    instances: list[httpx.Client] = []
    real_cls = httpx.Client

    class _SpyClient(real_cls):
        def __init__(self, *args, **kwargs):
            instances.append(self)
            super().__init__(*args, **kwargs)

    with _local_server(_SSEUpstream) as base:
        config = ProxyConfig.build(upstream=base)
        with patch("httpx.Client", _SpyClient):
            server = RedactingProxyServer(config, port=0)
            handler_cls = server._httpd.RequestHandlerClass
            shared = server._owned_client
            assert shared is not None  # server owns a long-lived client
            body = json.dumps(
                {"messages": [{"role": "user", "content": "hi"}], "stream": True}
            ).encode("utf-8")
            for _ in range(3):
                status, wfile, sent = _drive_handle(
                    handler_cls,
                    command="POST",
                    path="/v1/messages",
                    body=body,
                    headers=[
                        ("Content-Type", "application/json"),
                        ("Content-Length", str(len(body))),
                    ],
                )
                assert status == 200
                # streaming semantics preserved on the shared-client path
                assert dict(_sent_headers(sent)).get("transfer-encoding") == "chunked"
                assert _decode_chunked(wfile) == SSE_EVENTS
            # the shared Client is still alive — Responses were closed, not it
            assert shared.is_closed is False
            server.server_close()
            assert shared.is_closed is True  # closed on shutdown
        # exactly ONE httpx.Client for all 3 requests (was 3 before the fix)
        assert len(instances) == 1


# --------------------------------------------------------------------------- #
# v0.10.0 — fix-overlap-cluster-leaves-bytes-unmasked.
#
# _dedupe_spans used to keep only the highest-confidence detection of an
# overlap cluster and drop the rest, including the bytes the winner does not
# cover. A custom pattern (the documented extensibility surface) that overlaps a
# built-in on a narrower span at >= the built-in's confidence therefore left
# most of a checksum-valid 身份证 in the clear while the run reported success.
# One redaction per cluster is still right; the span must be the CLUSTER's, not
# the winner's.
# --------------------------------------------------------------------------- #


def test_overlap_cluster_masks_every_flagged_byte_not_just_the_winner(
    tmp_path,
) -> None:
    rules = tmp_path / "nested.yaml"
    rules.write_text(
        "custom_patterns:\n"
        "  - type: employee_id\n"
        '    pattern: "110101"\n'
        "    confidence: 0.99\n",
        encoding="utf-8",
    )
    ruleset = load_ruleset(rules)
    card = "110101199003078515"  # GB 11643 valid 身份证
    result = redact_text(f"id={card}", ruleset)

    # On v0.9.0 this read "id=1101*1199003078515": only the 6-char custom span
    # was masked and 12 of the 18 身份证 digits egressed in the clear.
    assert card not in result.text
    assert result.text == "id=1101**********8515"
    assert result.count == 1  # one value -> one redaction / audit entry


# --------------------------------------------------------------------------- #
# v0.10.0 — fix-phone-country-code-and-443-grouping.
#
# _PHONE_RE matched only the contiguous 11 digits and the 3-4-4 grouped form, so
# a mobile written with a +86 country code glued to the number, or grouped
# 4-4-3 (1380 0138 000), was not detected and egressed byte-for-byte.
# --------------------------------------------------------------------------- #


def test_phone_forms_with_country_code_and_443_grouping_are_detected() -> None:
    for form in (
        "+8613800138000",
        "tel:+8613800138000",
        "+86 13800138000",
        "86 13800138000",
        "1380 0138 000",
        "1380-0138-000",
    ):
        result = redact_text(f"call {form}")
        digits = "".join(ch for ch in result.text if ch.isdigit())
        assert "13800138000" not in digits, f"{form} leaked: {result.text!r}"
        assert result.count == 1, form
        assert result.redactions[0].type == "phone", form


def test_phone_country_code_never_matches_inside_a_longer_digit_run() -> None:
    for text in ("86138001380001", "18613800138000", "138001380001"):
        assert [h for h in detect(text) if h.type == "phone"] == [], text


# --------------------------------------------------------------------------- #
# v0.10.0 — fix-ruleset-errors-dump-traceback.
#
# A malformed --rules file is operator input: it must produce the documented
# RulesError and a one-line CLI error with the usage exit code, not a Python
# traceback with the internal source tree in it.
# --------------------------------------------------------------------------- #


def test_bad_ruleset_yields_clean_cli_error_not_traceback(tmp_path) -> None:
    bad = tmp_path / "bad-policy.yaml"
    bad.write_text("detectors:\n  id_card:\n    policy: blockk\n", encoding="utf-8")
    runner = CliRunner()
    result = runner.invoke(cli, ["mask", "--rules", str(bad)], input=SNIPPET)

    assert result.exit_code == 2, result.output
    assert "Traceback" not in result.output
    assert "error:" in result.output
    assert "blockk" in result.output


def test_malformed_rulesets_raise_rules_error(tmp_path) -> None:
    cases = {
        "bad-policy.yaml": "detectors:\n  id_card:\n    policy: blockk\n",
        "bad-version.yaml": "version: notanint\n",
        "bad-shape.yaml": "- a\n- b\n",
        "bad-regex.yaml": 'custom_patterns:\n  - type: x\n    pattern: "("\n',
    }
    for name, body in cases.items():
        path = tmp_path / name
        path.write_text(body, encoding="utf-8")
        try:
            load_ruleset(path)
        except RulesError:
            continue
        raise AssertionError(f"{name} did not raise RulesError")


# --------------------------------------------------------------------------- #
# v0.11.0 — fix-overlap-cluster-loses-block-policy.
#
# redact_detections resolved the egress action from the post-dedupe cluster's
# DOMINANT type only. A detection whose type is configured `policy: block` was
# then downgraded to mask whenever another detection overlapped it, so the
# masked value egressed while the audit log said nothing about a block.
# --------------------------------------------------------------------------- #


def _write_rules(tmp_path, name: str, body: str):
    path = tmp_path / name
    path.write_text(body, encoding="utf-8")
    return path


def test_overlap_cluster_keeps_block_policy_from_absorbed_member(tmp_path) -> None:
    """An identical-span id_card/bank_card cluster must block when bank_card does."""
    rules = _write_rules(
        tmp_path, "bank-block.yaml", "detectors:\n  bank_card:\n    policy: block\n"
    )
    audit_file = tmp_path / "audit.jsonl"
    runner = CliRunner()
    result = runner.invoke(
        cli,
        ["mask", "--rules", str(rules), "--audit", str(audit_file)],
        input="622202100011200008",  # GB 11643 valid AND Luhn valid
    )

    assert result.exit_code == 1
    assert result.stdout == ""  # masked bytes must not egress under BLOCK
    entries = list(read_entries(audit_file))
    assert len(entries) == 1
    assert entries[0].action == "block"


def test_overlap_cluster_keeps_block_policy_on_nested_span(tmp_path) -> None:
    """bank_card's 17-digit prefix inside an 身份证-X must still block."""
    rules = _write_rules(
        tmp_path, "bank-block.yaml", "detectors:\n  bank_card:\n    policy: block\n"
    )
    audit_file = tmp_path / "audit.jsonl"
    runner = CliRunner()
    result = runner.invoke(
        cli,
        ["mask", "--rules", str(rules), "--audit", str(audit_file)],
        input="c id 11010119900300206X d",
    )

    assert result.exit_code == 1
    assert result.stdout == ""
    entries = list(read_entries(audit_file))
    assert len(entries) == 1
    assert entries[0].action == "block"


def test_overlap_cluster_keeps_block_policy_under_custom_pattern(tmp_path) -> None:
    """A higher-confidence custom pattern must not mask away a block-policy hit."""
    rules = _write_rules(
        tmp_path,
        "card-prefix-block.yaml",
        "default_policy: mask\n"
        "detectors:\n"
        "  bank_card:\n"
        "    policy: block\n"
        "custom_patterns:\n"
        "  - type: card_prefix\n"
        "    pattern: '\\d{6}'\n"
        "    confidence: 0.99\n",
    )
    audit_file = tmp_path / "audit.jsonl"
    runner = CliRunner()
    result = runner.invoke(
        cli,
        ["mask", "--rules", str(rules), "--audit", str(audit_file)],
        input="pay with 6222021000112230 now",
    )

    assert result.exit_code == 1
    assert result.stdout == ""
    entries = list(read_entries(audit_file))
    assert len(entries) == 1
    assert entries[0].action == "block"


def test_overlap_cluster_keeps_block_policy_in_reverse_direction(tmp_path) -> None:
    """id_card BLOCK + a full-width custom pattern the other way round also blocks."""
    rules = _write_rules(
        tmp_path,
        "id-block.yaml",
        "detectors:\n"
        "  id_card:\n"
        "    policy: block\n"
        "custom_patterns:\n"
        "  - type: account\n"
        "    pattern: '^\\d{18}$'\n"
        "    confidence: 1.0\n",
    )
    audit_file = tmp_path / "audit.jsonl"
    runner = CliRunner()
    result = runner.invoke(
        cli,
        ["mask", "--rules", str(rules), "--audit", str(audit_file)],
        input="110101199003078515",
    )

    assert result.exit_code == 1
    assert result.stdout == ""
    entries = list(read_entries(audit_file))
    assert len(entries) == 1
    assert entries[0].action == "block"


def test_block_policy_gateway_refuses_overlap_cluster_without_forwarding(
    tmp_path,
) -> None:
    """Gateway: a BLOCK absorbed in an overlap cluster yields 403, never forward()."""
    forwarded: dict[str, object] = {}

    def fake_forward(method, url, headers, body, timeout):
        forwarded["called"] = True
        return UpstreamResponse(200, {"Content-Type": "application/json"}, b"{}")

    ruleset = load_ruleset(
        _write_rules(
            tmp_path, "bank-block.yaml", "detectors:\n  bank_card:\n    policy: block\n"
        )
    )
    audit_file = tmp_path / "audit.jsonl"
    with AuditLog(audit_file) as log:
        handler_cls = make_handler(
            ProxyConfig.build(ruleset=ruleset, audit=log, upstream="https://x.test"),
            fake_forward,
        )
        body = json.dumps(
            {"messages": [{"role": "user", "content": "622202100011200008"}]}
        ).encode("utf-8")
        status, wfile, _sent = _drive_handle(
            handler_cls,
            command="POST",
            path="/v1/messages",
            body=body,
            headers=[
                ("Content-Type", "application/json"),
                ("Content-Length", str(len(body))),
            ],
        )

    assert status == 403
    assert "called" not in forwarded
    assert b"622202100011200008" not in wfile
    entries = list(read_entries(audit_file))
    assert len(entries) == 1
    assert entries[0].action == "block"


def test_mask_only_overlap_still_yields_one_masked_redaction(tmp_path) -> None:
    """Control: with no block policy the cluster is masked whole, once, exit 0."""
    runner = CliRunner()
    result = runner.invoke(cli, ["mask"], input="id=11010119900300206X")
    assert result.exit_code == 0
    assert result.stdout == "id=1101**********206X"
    assert "masked 1 field(s)" in result.stderr


def test_block_policy_does_not_fire_on_non_pii_numbers(tmp_path) -> None:
    """Control: a plain 18-digit counter is not a hit, so BLOCK does not fire."""
    rules = _write_rules(
        tmp_path, "bank-block.yaml", "detectors:\n  bank_card:\n    policy: block\n"
    )
    audit_file = tmp_path / "audit.jsonl"
    runner = CliRunner()
    result = runner.invoke(
        cli,
        ["mask", "--rules", str(rules), "--audit", str(audit_file)],
        input="counter=110101199003078500",  # bad checksum, not PII
    )
    assert result.exit_code == 0
    assert result.stdout == "counter=110101199003078500"
    assert list(read_entries(audit_file)) == []  # no redaction -> no audit entry


def test_block_policy_fires_on_plain_bank_card(tmp_path) -> None:
    """Control: the block ruleset itself still stops a lone bank-card hit."""
    rules = _write_rules(
        tmp_path, "bank-block.yaml", "detectors:\n  bank_card:\n    policy: block\n"
    )
    runner = CliRunner()
    result = runner.invoke(cli, ["mask", "--rules", str(rules)], input="6222021000112230")
    assert result.exit_code == 1
    assert result.stdout == ""


# --------------------------------------------------------------------------- #
# v0.11.0 — fix-gateway-chunked-request-body-dropped.
#
# _handle framed the request body from Content-Length only. A chunked body (no
# Content-Length) therefore read as b"": unredacted, unaudited and never
# delivered, while the client still saw the upstream's 200.
# --------------------------------------------------------------------------- #


def _chunked_body(payload: bytes, chunk_size: int = 7) -> bytes:
    framed = bytearray()
    for start in range(0, len(payload), chunk_size):
        part = payload[start : start + chunk_size]
        framed += ("%x\r\n" % len(part)).encode("ascii") + part + b"\r\n"
    return bytes(framed) + b"0\r\n\r\n"


def test_gateway_decodes_chunked_request_body_before_redacting(tmp_path) -> None:
    forwarded: dict[str, object] = {}

    def fake_forward(method, url, headers, body, timeout):
        forwarded["body"] = body
        forwarded["headers"] = headers
        return UpstreamResponse(200, {"Content-Type": "application/json"}, b"{}")

    audit_file = tmp_path / "audit.jsonl"
    payload = json.dumps({"messages": [{"content": f"id={ID_CARD}"}]}).encode("utf-8")
    with AuditLog(audit_file) as log:
        handler_cls = make_handler(
            ProxyConfig.build(audit=log, upstream="https://x.test"), fake_forward
        )
        status, _wfile, _sent = _drive_handle(
            handler_cls,
            command="POST",
            path="/v1/messages",
            body=_chunked_body(payload, 5),
            headers=[
                ("Content-Type", "application/json"),
                ("Transfer-Encoding", "chunked"),
            ],
        )

    assert status == 200
    decoded = json.loads(forwarded["body"].decode("utf-8"))
    content = decoded["messages"][0]["content"]
    assert ID_CARD not in content
    assert "1101**********8515" in content
    # the client's chunked framing must not be replayed upstream.
    assert "transfer-encoding" not in {k.lower() for k in forwarded["headers"]}
    entries = list(read_entries(audit_file))
    assert len(entries) == 1
    assert entries[0].type == "id_card"


@pytest.mark.parametrize(
    "framed",
    [
        b"nothex\r\nbody\r\n0\r\n\r\n",       # invalid chunk-size line
        b"5\r\nhello\r\n",                     # missing terminating chunk
        b"5\r\nhelloXX0\r\n\r\n",              # missing chunk terminator
    ],
)
def test_gateway_rejects_malformed_chunked_body(tmp_path, framed) -> None:
    forwarded: dict[str, object] = {}

    def fake_forward(method, url, headers, body, timeout):
        forwarded["called"] = True
        return UpstreamResponse(200, {"Content-Type": "application/json"}, b"{}")

    audit_file = tmp_path / "audit.jsonl"
    with AuditLog(audit_file) as log:
        handler_cls = make_handler(ProxyConfig.build(audit=log), fake_forward)
        status, _wfile, _sent = _drive_handle(
            handler_cls,
            command="POST",
            path="/v1/messages",
            body=framed,
            headers=[
                ("Content-Type", "application/json"),
                ("Transfer-Encoding", "chunked"),
            ],
        )

    assert status == 400
    assert "called" not in forwarded
    assert list(read_entries(audit_file)) == []


def test_gateway_rejects_unsupported_transfer_coding(tmp_path) -> None:
    forwarded: dict[str, object] = {}

    def fake_forward(method, url, headers, body, timeout):
        forwarded["called"] = True
        return UpstreamResponse(200, {"Content-Type": "application/json"}, b"{}")

    audit_file = tmp_path / "audit.jsonl"
    with AuditLog(audit_file) as log:
        handler_cls = make_handler(ProxyConfig.build(audit=log), fake_forward)
        status, _wfile, _sent = _drive_handle(
            handler_cls,
            command="POST",
            path="/v1/messages",
            body=b"anything",
            headers=[
                ("Content-Type", "application/json"),
                ("Transfer-Encoding", "gzip"),
            ],
        )

    assert status == 501
    assert "called" not in forwarded
    assert list(read_entries(audit_file)) == []


class _CaptureUpstream(_SilentHandler):
    """Upstream that records the request body framing it actually received."""

    received: dict[str, object] = {}

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0") or "0")
        body = self.rfile.read(length) if length else b""
        _CaptureUpstream.received = {
            "body": body,
            "content_length": length,
            "transfer_encoding": self.headers.get("Transfer-Encoding"),
        }
        payload = b'{"ok": true}'
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.close_connection = True
        self.end_headers()
        self.wfile.write(payload)


@contextlib.contextmanager
def _running_proxy(config: ProxyConfig):
    """Start a real RedactingProxyServer on a free port; yield its address."""
    server = RedactingProxyServer(config, port=0)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server.address
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def test_gateway_chunked_request_reaches_upstream_masked_end_to_end() -> None:
    """A real chunked client POST is decoded, masked, re-framed and delivered."""
    import httpx

    payload = json.dumps(
        {"messages": [{"content": f"id={ID_CARD}"}]}
    ).encode("utf-8")
    with _local_server(_CaptureUpstream) as base:
        with _running_proxy(ProxyConfig.build(upstream=base)) as (host, port):
            response = httpx.post(
                f"http://{host}:{port}/v1/messages",
                content=iter([payload]),  # httpx frames this as chunked
                headers={"Content-Type": "application/json"},
                timeout=10.0,
            )
        received = _CaptureUpstream.received

    assert response.status_code == 200
    assert response.json() == {"ok": True}
    # the upstream received the masked body, re-framed with a Content-Length.
    assert received["transfer_encoding"] is None
    assert received["content_length"] == len(received["body"])
    assert ID_CARD.encode() not in received["body"]
    assert b"1101**********8515" in received["body"]


# --------------------------------------------------------------------------- #
# v0.11.0 — fix-audit-torn-tail-merges-next-record.
#
# AuditLog opened in append mode without inspecting the tail and wrote the body
# and its "\n" as two calls. A torn tail fused the next record onto the previous
# line, and read_entries dropped the whole line — destroying both records.
# --------------------------------------------------------------------------- #


class _RecordingStream:
    """In-memory write recorder for the audit single-write contract."""

    def __init__(self) -> None:
        self.parts: list[str] = []

    def write(self, data: str) -> int:
        self.parts.append(data)
        return len(data)

    def flush(self) -> None:
        return


def _audit_entry(detector_type: str = "id_card") -> AuditEntry:
    redaction = next(
        r for r in redact_text(SNIPPET).redactions if r.type == detector_type
    )
    return build_entry(redaction, file="leaky.py")


def test_audit_log_repairs_torn_tail_before_appending(tmp_path) -> None:
    audit_file = tmp_path / "audit.jsonl"
    first = _audit_entry("id_card")
    audit_file.write_text(first.to_json(), encoding="utf-8")  # no trailing newline
    assert not audit_file.read_text(encoding="utf-8").endswith("\n")

    with AuditLog(audit_file) as log:
        log.append(_audit_entry("phone"))

    lines = audit_file.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 2
    parsed = [json.loads(line) for line in lines]  # no fused "Extra data" line
    assert [obj["type"] for obj in parsed] == ["id_card", "phone"]
    assert len(list(read_entries(audit_file))) == 2

    runner = CliRunner()
    report = runner.invoke(cli, ["report", "--audit", str(audit_file)])
    assert report.exit_code == 0
    assert "2 field(s) redacted across 1 source(s)" in report.stdout


def test_audit_log_keeps_new_record_separate_from_truncated_fragment(tmp_path) -> None:
    audit_file = tmp_path / "audit.jsonl"
    audit_file.write_text('{"schema":1,"ts":"2026-01-01T00:00:0', encoding="utf-8")
    with AuditLog(audit_file) as log:
        log.append(_audit_entry())
    lines = audit_file.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 2
    with pytest.raises(json.JSONDecodeError):
        json.loads(lines[0])
    assert json.loads(lines[1])["type"] == "id_card"
    entries = list(read_entries(audit_file))
    assert len(entries) == 1  # the new record survives, the fragment is not fused


def test_audit_log_newline_terminated_file_control_unchanged(tmp_path) -> None:
    audit_file = tmp_path / "audit.jsonl"
    audit_file.write_text(_audit_entry("id_card").to_json() + "\n", encoding="utf-8")
    with AuditLog(audit_file) as log:
        log.append(_audit_entry("phone"))
    assert len(audit_file.read_text(encoding="utf-8").splitlines()) == 2
    assert len(list(read_entries(audit_file))) == 2


def test_audit_append_writes_record_and_terminator_in_one_call() -> None:
    stream = _RecordingStream()
    log = AuditLog(stream=stream)
    entry = _audit_entry()
    log.append(entry)
    log.append(entry)
    assert len(stream.parts) == 2
    for part in stream.parts:
        assert part == entry.to_json() + "\n"  # body + terminator, never split
        assert part.count("\n") == 1


# --------------------------------------------------------------------------- #
# v0.11.0 — fix-sse-upstream-failure-reported-complete.
#
# The streaming path's finally unconditionally wrote the chunked terminator, so
# a truncated upstream SSE body was delivered as a framing-complete 200.
# --------------------------------------------------------------------------- #


def _raw_post(host: str, port: int, path: str, body: bytes) -> bytes:
    """Send one HTTP/1.1 POST and read the raw response wire until EOF."""
    request = (
        f"POST {path} HTTP/1.1\r\n"
        f"Host: {host}:{port}\r\n"
        "Content-Type: application/json\r\n"
        f"Content-Length: {len(body)}\r\n"
        "Connection: close\r\n\r\n"
    ).encode("ascii") + body
    with socket.create_connection((host, port), timeout=10.0) as sock:
        sock.sendall(request)
        wire = bytearray()
        while True:
            data = sock.recv(65536)
            if not data:
                break
            wire += data
    return bytes(wire)


class _StallingSSEUpstream(_SilentHandler):
    """Writes one partial SSE event, then stalls past the proxy timeout."""

    def do_POST(self):
        self._drain_request()
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Connection", "close")
        self.close_connection = True
        self.end_headers()
        self.wfile.write(b'data: {"delta":"par"}\n\n')
        self.wfile.flush()
        time.sleep(1.2)


class _TruncatedChunkedSSEUpstream(_SilentHandler):
    """Announces chunked framing, then closes without a chunk or terminator."""

    def do_POST(self):
        self._drain_request()
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Transfer-Encoding", "chunked")
        self.send_header("Connection", "close")
        self.close_connection = True
        self.end_headers()


class _SlowHeadersUpstream(_SilentHandler):
    def do_POST(self):
        self._drain_request()
        time.sleep(0.8)
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", "2")
        self.end_headers()
        self.wfile.write(b"{}")


def test_gateway_does_not_terminate_a_stalled_sse_stream() -> None:
    body = json.dumps({"stream": True}).encode("utf-8")
    with _local_server(_StallingSSEUpstream) as base:
        with _running_proxy(
            ProxyConfig.build(upstream=base, upstream_timeout=0.25)
        ) as (host, port):
            wire = _raw_post(host, port, "/v1/messages", body)

    head, _, streamed = wire.partition(b"\r\n\r\n")
    assert head.startswith(b"HTTP/1.1 200")
    assert b'"delta":"par"' in streamed  # the partial event did reach the client
    assert not streamed.endswith(b"0\r\n\r\n")  # but the message is incomplete


def test_gateway_truncated_sse_read_raises_incomplete_read() -> None:
    body = json.dumps({"stream": True}).encode("utf-8")
    with _local_server(_StallingSSEUpstream) as base:
        with _running_proxy(
            ProxyConfig.build(upstream=base, upstream_timeout=0.25)
        ) as (host, port):
            conn = http.client.HTTPConnection(host, port, timeout=10.0)
            try:
                conn.request(
                    "POST",
                    "/v1/messages",
                    body=body,
                    headers={"Content-Type": "application/json"},
                )
                response = conn.getresponse()
                assert response.status == 200
                with pytest.raises(http.client.IncompleteRead):
                    response.read()
            finally:
                conn.close()


def test_gateway_does_not_terminate_a_closed_empty_sse_stream() -> None:
    body = json.dumps({"stream": True}).encode("utf-8")
    with _local_server(_TruncatedChunkedSSEUpstream) as base:
        with _running_proxy(
            ProxyConfig.build(upstream=base, upstream_timeout=1.0)
        ) as (host, port):
            wire = _raw_post(host, port, "/v1/messages", body)

    head, _, streamed = wire.partition(b"\r\n\r\n")
    assert head.startswith(b"HTTP/1.1 200")
    assert streamed == b"" or not streamed.endswith(b"0\r\n\r\n")


def test_gateway_complete_sse_still_terminates_normally() -> None:
    """Positive control: a complete upstream stream ends with 0\\r\\n\\r\\n."""
    body = json.dumps({"stream": True}).encode("utf-8")
    with _local_server(_SSEUpstream) as base:
        with _running_proxy(ProxyConfig.build(upstream=base)) as (host, port):
            conn = http.client.HTTPConnection(host, port, timeout=10.0)
            try:
                conn.request(
                    "POST",
                    "/v1/messages",
                    body=body,
                    headers={"Content-Type": "application/json"},
                )
                response = conn.getresponse()
                assert response.status == 200
                assert response.read() == SSE_EVENTS
            finally:
                conn.close()


def test_gateway_upstream_timeout_before_headers_still_502() -> None:
    body = json.dumps({"stream": True}).encode("utf-8")
    with _local_server(_SlowHeadersUpstream) as base:
        with _running_proxy(
            ProxyConfig.build(upstream=base, upstream_timeout=0.2)
        ) as (host, port):
            wire = _raw_post(host, port, "/v1/messages", body)
    assert wire.startswith(b"HTTP/1.1 502")


# --------------------------------------------------------------------------- #
# v0.11.0 — fix-unknown-checksum-label-silently-ungated.
#
# _coerce_custom_patterns stored any checksum string and the recognizer dispatch
# silently fell back to a regex-only recognizer, dropping the user's gate.
# --------------------------------------------------------------------------- #


@pytest.mark.parametrize("label", ["ID_CARD", "luhn"])
def test_unknown_checksum_label_rejected_at_load_and_cli(tmp_path, label) -> None:
    rules = _write_rules(
        tmp_path,
        "bad-checksum.yaml",
        "custom_patterns:\n"
        "  - type: employee_ref\n"
        "    pattern: 'REF-\\d{12}'\n"
        f"    checksum: {label}\n"
        "    confidence: 0.9\n",
    )
    with pytest.raises(RulesError) as excinfo:
        load_ruleset(rules)
    message = str(excinfo.value)
    assert "checksum" in message
    assert "id_card" in message and "bank_card" in message and "uscc" in message

    runner = CliRunner()
    result = runner.invoke(
        cli, ["mask", "--rules", str(rules)], input="ref=REF-000000000000"
    )
    assert result.exit_code == 2
    assert result.stdout == ""
    assert "Traceback" not in result.output
    error_lines = [line for line in result.stderr.splitlines() if "error:" in line]
    assert len(error_lines) == 1
    assert "checksum" in error_lines[0]


def test_known_checksum_label_still_gates(tmp_path) -> None:
    rules = _write_rules(
        tmp_path,
        "known-checksum.yaml",
        "custom_patterns:\n"
        "  - type: employee_ref\n"
        "    pattern: 'REF-\\d{12}'\n"
        "    checksum: id_card\n"
        "    confidence: 0.9\n",
    )
    runner = CliRunner()
    result = runner.invoke(
        cli, ["mask", "--rules", str(rules)], input="ref=REF-000000000000"
    )
    assert result.exit_code == 0
    assert result.stdout == "ref=REF-000000000000"  # gate rejected the candidate
    assert "masked 0 field(s)" in result.stderr


def test_known_checksum_label_on_isolated_18_digit_still_gates(tmp_path) -> None:
    rules = _write_rules(
        tmp_path,
        "known-checksum-18.yaml",
        "detectors:\n"
        "  id_card: {enabled: false}\n"
        "  phone: {enabled: false}\n"
        "  bank_card: {enabled: false}\n"
        "  uscc: {enabled: false}\n"
        "  intranet_domain: {enabled: false}\n"
        "custom_patterns:\n"
        "  - type: ref18\n"
        "    pattern: 'REF-\\d{18}'\n"
        "    checksum: id_card\n"
        "    confidence: 0.9\n",
    )
    runner = CliRunner()
    result = runner.invoke(
        cli, ["mask", "--rules", str(rules)], input="REF-111111111111111111"
    )
    assert result.exit_code == 0
    assert result.stdout == "REF-111111111111111111"
    assert "masked 0 field(s)" in result.stderr


def test_custom_pattern_without_checksum_still_masks(tmp_path) -> None:
    rules = _write_rules(
        tmp_path,
        "no-checksum.yaml",
        "custom_patterns:\n"
        "  - type: employee_ref\n"
        "    pattern: 'REF-\\d{12}'\n"
        "    confidence: 0.9\n",
    )
    runner = CliRunner()
    result = runner.invoke(
        cli, ["mask", "--rules", str(rules)], input="ref=REF-000000000000"
    )
    assert result.exit_code == 0
    assert result.stdout == "ref=REF-********0000"
    assert "masked 1 field(s)" in result.stderr


def test_checksum_label_set_has_a_single_source() -> None:
    # The loader validates against CHECKSUM_LABELS and the recognizer dispatch
    # indexes its validator map by the same labels; keep them in lockstep.
    assert tuple(_CHECKSUM_VALIDATORS) == CHECKSUM_LABELS


# --------------------------------------------------------------------------- #
# v0.11.0 — fix-scan-undecodable-file-reported-clean.
#
# scan decoded every file as UTF-8-with-replacement. A UTF-16 file's
# interleaved NULs made every recognizer miss, and scan still printed
# "no CN-PII detected" and exited 0 — a false all-clear on the CI gate.
# --------------------------------------------------------------------------- #


def test_scan_decodes_utf16_bom_files_and_finds_pii(tmp_path) -> None:
    text = f"id={ID_CARD}\nphone={PHONE}\n"
    fixtures = {
        "le.py": text.encode("utf-16"),  # LE + BOM
        "be.py": codecs.BOM_UTF16_BE + text.encode("utf-16-be"),
    }
    runner = CliRunner()
    for name, data in fixtures.items():
        path = tmp_path / name
        path.write_bytes(data)

        as_json = runner.invoke(cli, ["scan", "--json", str(path)])
        assert as_json.exit_code == 1, name
        records = [json.loads(line) for line in as_json.stdout.splitlines()]
        assert [r["type"] for r in records] == ["id_card", "phone"], name

        plain = runner.invoke(cli, ["scan", str(path)])
        assert plain.exit_code == 1, name
        assert "no CN-PII detected" not in plain.stdout
        assert "id_card" in plain.stdout


def test_scan_reports_decoding_loss_instead_of_a_clean_verdict(tmp_path) -> None:
    path = tmp_path / "bomless16.txt"
    path.write_bytes(f"id={ID_CARD}\n".encode("utf-16-le"))  # no BOM
    runner = CliRunner()

    plain = runner.invoke(cli, ["scan", str(path)])
    assert plain.exit_code == 3
    assert "no CN-PII detected" not in plain.stdout
    assert str(path) in plain.stderr
    assert "warning" in plain.stderr.lower()

    as_json = runner.invoke(cli, ["scan", "--json", str(path)])
    assert as_json.exit_code == 3
    assert as_json.stdout == ""
    assert str(path) in as_json.stderr


def test_scan_clean_utf8_and_gbk_controls_unchanged(tmp_path) -> None:
    clean = tmp_path / "clean.txt"
    clean.write_text("def add(a, b):\n    return a + b\n", encoding="utf-8")
    runner = CliRunner()
    result = runner.invoke(cli, ["scan", str(clean)])
    assert result.exit_code == 0
    assert "no CN-PII detected" in result.stdout

    gbk = tmp_path / "gbk.txt"
    gbk.write_bytes(f"# 客户资料\nid={ID_CARD}\nphone={PHONE}\n".encode("gbk"))
    result = runner.invoke(cli, ["scan", "--json", str(gbk)])
    assert result.exit_code == 1
    assert len(result.stdout.splitlines()) == 2


def test_scan_mixed_hit_and_undecodable_file_exits_one(tmp_path) -> None:
    hit = tmp_path / "hit.py"
    hit.write_text(f'id = "{ID_CARD}"\n', encoding="utf-8")
    lossy = tmp_path / "lossy.txt"
    lossy.write_bytes(f"id={ID_CARD}\n".encode("utf-16-le"))
    runner = CliRunner()
    result = runner.invoke(cli, ["scan", "--json", str(hit), str(lossy)])
    assert result.exit_code == 1  # hit precedence over the decoding-loss exit
    assert len(result.stdout.splitlines()) == 1
    assert "warning" in result.stderr.lower()
