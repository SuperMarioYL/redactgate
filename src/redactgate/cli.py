"""Command-line surface for RedactGate.

Three subcommands cover the v0.1 happy path:

- ``redactgate scan <file>`` — list every checksum-validated CN-PII hit in a
  file with its line / column / type / checksum status (the m1 demo step).
- ``redactgate proxy`` — start the outbound redaction surface: a stdin->stdout
  filter (``--stdin``) or a small local HTTP forward proxy (``--listen``), each
  masking PII field-level and appending JSONL audit entries.
- ``redactgate report`` — summarize an ``audit.jsonl`` (totals by type/action),
  the compliance-self-check view (``--report`` of an egress run).

Built on :mod:`click` (per the plan's stack). All rendering goes through
:mod:`rich` for readable tables / diffs. ``main()`` is the console-script entry
declared in ``pyproject.toml``.
"""

from __future__ import annotations

import codecs
import dataclasses
import sys
from pathlib import Path
from typing import Optional

import click
from rich.console import Console
from rich.table import Table
from rich.text import Text

from . import __version__
from .audit import AuditLog, read_entries
from .detectors import scan_text
from .proxy import ProxyConfig, RedactingProxyServer, run_stdin_filter
from .redactor import RedactResult, redact_text
from .rules import (
    MaskStyleName,
    MaskingStyle,
    RulesError,
    Ruleset,
    load_default_ruleset,
    load_ruleset,
)

# stderr console for status / tables; stdout stays clean for piped output.
_err = Console(stderr=True)
_out = Console()

#: Short Chinese label per detector type, used in tables / summaries.
TYPE_LABELS = {
    "id_card": "身份证",
    "phone": "手机号",
    "bank_card": "银行卡",
    "uscc": "统一社会信用代码",
    "intranet_domain": "内网域名",
}


def _label(detector_type: str) -> str:
    return TYPE_LABELS.get(detector_type, detector_type)


def _load_rules(rules_path: Optional[str]) -> Ruleset:
    """Load the effective ruleset (bundled default merged with an optional file).

    A malformed user ruleset is operator input, not a crash: report the
    :class:`RulesError` message on one line and exit with the usage-error code
    (2), matching the ``scan`` not-a-file path, instead of dumping a traceback
    that buries the actual typo under an internal stack.
    """
    try:
        if rules_path:
            return load_ruleset(rules_path)
        return load_default_ruleset()
    except RulesError as exc:
        # soft_wrap: the message names the offending key and the accepted values;
        # at rich's non-TTY width 80 the default word-wrap would split it across
        # lines (the same width-fragile one-line status class fixed in v0.9.0).
        _err.print(f"[red]error:[/red] {exc}", soft_wrap=True)
        sys.exit(2)


def _override_style(ruleset: Ruleset, style_name: str) -> Ruleset:
    """Return a copy of ``ruleset`` with the masking style overridden."""
    base = ruleset.masking
    new_masking = MaskingStyle(
        style=MaskStyleName(style_name),
        mask_char=base.mask_char,
        keep_prefix=base.keep_prefix,
        keep_suffix=base.keep_suffix,
        labels=base.labels,
    )
    return dataclasses.replace(ruleset, masking=new_masking)


def _print_mask_report(result: RedactResult) -> None:
    """Render a per-type summary of a mask run to stderr."""
    counts = result.counts_by_type()
    if not counts:
        # soft_wrap: one-line statuses must never word-wrap at a narrow
        # console width — a wrapped line splits phrases mid-way (the v0.9.0
        # fix-cli-status-soft-wrap regression; CI asserted on this line).
        _err.print("[green]✓[/green] no CN-PII masked.", soft_wrap=True)
        return
    table = Table(title="redactgate mask — summary", title_justify="left")
    table.add_column("Type", style="magenta")
    table.add_column("类型", style="magenta")
    table.add_column("Count", justify="right", style="cyan")
    for type_name in sorted(counts, key=lambda t: (-counts[t], t)):
        table.add_row(type_name, _label(type_name), str(counts[type_name]))
    _err.print(table)


# --------------------------------------------------------------------------- #
# Root group
# --------------------------------------------------------------------------- #


@click.group(
    context_settings={"help_option_names": ["-h", "--help"]},
    help=(
        "RedactGate — local outbound redaction gateway for coding agents.\n\n"
        "Mask checksum-validated Chinese PII (身份证/手机号/银行卡/统一社会信用代码/"
        "内网域名) before your Claude Code / Codex agent sends it offshore."
    ),
)
@click.version_option(__version__, "-V", "--version", prog_name="redactgate")
def cli() -> None:  # pragma: no cover - click dispatch
    pass


# --------------------------------------------------------------------------- #
# redactgate scan <file>
# --------------------------------------------------------------------------- #

#: BOMs that identify the file's Unicode encoding. UTF-32 entries must precede
#: UTF-16 because the UTF-32LE BOM begins with the UTF-16LE BOM.
_BOM_ENCODINGS = (
    (codecs.BOM_UTF8, "utf-8-sig"),
    (codecs.BOM_UTF32_LE, "utf-32"),
    (codecs.BOM_UTF32_BE, "utf-32"),
    (codecs.BOM_UTF16_LE, "utf-16"),
    (codecs.BOM_UTF16_BE, "utf-16"),
)


def _decode_file(path: Path) -> tuple[str, bool]:
    """Decode a scan target, reporting whether the decode lost information.

    A BOM is authoritative: PowerShell redirection and Windows exports write
    UTF-16, whose interleaved NUL bytes previously turned each digit run into
    unmatchable text while ``scan`` reported a clean file. BOM-less content is
    tried as strict UTF-8 first; only a failure falls back to
    ``errors="replace"`` (the old behaviour).

    Returns:
        ``(text, decoding_loss)``. ``decoding_loss`` is True when the text still
        carries U+FFFD replacement characters or NUL bytes — i.e. the bytes as
        written were not fully readable, so a "no PII" verdict would be a false
        all-clear.
    """
    raw = path.read_bytes()
    for bom, encoding in _BOM_ENCODINGS:
        if raw.startswith(bom):
            text = raw.decode(encoding, errors="replace")
            break
    else:
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError:
            text = raw.decode("utf-8", errors="replace")
    return text, ("\ufffd" in text or "\x00" in text)


@cli.command(help="Scan file(s) (or stdin via '-') and list every CN-PII hit.")
@click.argument("files", nargs=-1, required=True)
@click.option(
    "--rules",
    "rules_path",
    type=click.Path(exists=True, dir_okay=False),
    default=None,
    help="User ruleset YAML merged on top of the bundled default.",
)
@click.option(
    "--json",
    "as_json",
    is_flag=True,
    help="Emit hits as JSON lines (for scripting) instead of a table.",
)
def scan(files: tuple[str, ...], rules_path: Optional[str], as_json: bool) -> None:
    """List every checksum-validated CN-PII hit across one or more files.

    Pass ``-`` to read from stdin (e.g. ``git diff | redactgate scan -``), or
    multiple paths to scan them in one invocation. Exit code is 1 if any PII is
    found (so CI / pre-commit hooks can gate on it), 0 when every file was
    readable and clean, and 3 when no hits were found but one or more files
    could not be decoded cleanly (an all-clear would be a false negative).
    """
    ruleset = _load_rules(rules_path)
    sources: list[tuple[str, list]] = []
    undecodable: list[str] = []
    any_hits = False
    for path in files:
        if path == "-":
            text = sys.stdin.read()
            label = "<stdin>"
        else:
            file_path = Path(path)
            if not file_path.is_file():
                _err.print(f"[red]error:[/red] {path}: not a file")
                sys.exit(2)
            text, decoding_loss = _decode_file(file_path)
            label = str(file_path)
            if decoding_loss:
                undecodable.append(label)
        hits = scan_text(text, ruleset)
        sources.append((label, hits))
        if hits:
            any_hits = True

    for label in undecodable:
        _err.print(
            f"[yellow]warning:[/yellow] {label}: decoded with replacement "
            "characters or NUL bytes; scan results may be incomplete.",
            soft_wrap=True,
        )

    if as_json:
        import json

        for label, hits in sources:
            for hit in hits:
                click.echo(
                    json.dumps(
                        {
                            "file": label,
                            "type": hit.type,
                            "line": hit.line,
                            "col": hit.col,
                            "checksum_valid": hit.checksum_valid,
                            "confidence": round(hit.confidence, 3),
                        },
                        ensure_ascii=False,
                    )
                )
        sys.exit(1 if any_hits else (3 if undecodable else 0))

    if not any_hits:
        for label, _hits in sources:
            if label in undecodable:
                continue
            # soft_wrap=True: the label is a user-supplied path of arbitrary
            # length; at a narrow console width rich's default word-wrap
            # breaks "no CN-PII" across lines (the ci-red regression this
            # fixes). One-line statuses render unwrapped on every surface.
            _out.print(
                f"[green]✓[/green] {label}: no CN-PII detected.", soft_wrap=True
            )
        sys.exit(3 if undecodable else 0)

    total = 0
    for label, hits in sources:
        if not hits:
            continue
        table = Table(title=f"CN-PII in {label}", title_justify="left", show_lines=False)
        table.add_column("Line", justify="right", style="cyan", no_wrap=True)
        table.add_column("Col", justify="right", style="cyan", no_wrap=True)
        table.add_column("Type", style="magenta")
        table.add_column("类型", style="magenta")
        table.add_column("Checksum", justify="center")
        table.add_column("Confidence", justify="right")

        for hit in hits:
            check = (
                Text("✓", style="green") if hit.checksum_valid else Text("—", style="yellow")
            )
            table.add_row(
                str(hit.line),
                str(hit.col),
                hit.type,
                _label(hit.type),
                check,
                f"{hit.confidence:.2f}",
            )

        _out.print(table)
        total += len(hits)

    _out.print(f"[bold]{total}[/bold] hit(s) — checksum-validated only.")
    # Non-zero exit when PII is present, so CI / pre-commit hooks can gate on it.
    sys.exit(1)


# --------------------------------------------------------------------------- #
# redactgate mask  (stdin -> stdout egress filter)
# --------------------------------------------------------------------------- #


@cli.command(help="Zero-friction egress filter: mask CN-PII on stdin to stdout.")
@click.option(
    "--rules",
    "rules_path",
    type=click.Path(exists=True, dir_okay=False),
    default=None,
    help="User ruleset YAML merged on top of the bundled default.",
)
@click.option(
    "--style",
    type=click.Choice(["partial", "full", "label"]),
    default=None,
    help="Override the masking style (default: from the ruleset, 'partial').",
)
@click.option(
    "--report",
    is_flag=True,
    help="Print a per-type summary table to stderr after masking.",
)
@click.option(
    "--audit",
    "audit_path",
    type=click.Path(dir_okay=False),
    default=None,
    help="JSONL audit log to append masked-field records to (default: none).",
)
def mask(
    rules_path: Optional[str],
    style: Optional[str],
    report: bool,
    audit_path: Optional[str],
) -> None:
    """Read stdin, mask every checksum-validated CN-PII field, write to stdout.

    The canonical pipe one-liner the demo sells::

        cat examples/demo-repo/leaky.py | redactgate mask

    Business logic survives byte-for-byte; only confirmed PII fields are masked.
    Under a ``block`` policy the masked bytes are NOT written to stdout and the
    command exits non-zero (a BLOCK must stop egress, not mask-and-forward).
    ``redactgate proxy --stdin`` is kept as a back-compat alias for the same path.
    """
    ruleset = _load_rules(rules_path)
    if style is not None:
        ruleset = _override_style(ruleset, style)
    data = sys.stdin.read()
    result = redact_text(data, ruleset)
    # Audit first so a block is always recorded, then honour the policy: a BLOCK
    # must not egress even the masked bytes.
    if audit_path:
        with AuditLog(audit_path) as log:
            log.append_redactions(result.redactions, file="<stdin>")
    if result.blocked:
        _err.print(
            f"[red]redactgate mask[/red] BLOCKED [bold]{result.count}[/bold] field(s) "
            f"(policy:block); nothing written to stdout"
            + (f"; logged to {audit_path}" if audit_path else ""),
            soft_wrap=True,
        )
        sys.exit(1)
    sys.stdout.write(result.text)
    sys.stdout.flush()
    if report:
        _print_mask_report(result)
    else:
        _err.print(
            f"[green]redactgate mask[/green] masked [bold]{result.count}[/bold] field(s)"
            + (f"; logged to {audit_path}" if audit_path else ""),
            soft_wrap=True,
        )
    sys.exit(0)


# --------------------------------------------------------------------------- #
# redactgate proxy
# --------------------------------------------------------------------------- #


@cli.command(help="Start the outbound redaction surface (stdin filter or HTTP proxy).")
@click.option(
    "--stdin",
    "use_stdin",
    is_flag=True,
    help="Filter mode: redact text on stdin, write masked text to stdout.",
)
@click.option(
    "--listen",
    default=None,
    metavar="HOST:PORT",
    help="HTTP proxy mode: bind a local forward proxy (e.g. 127.0.0.1:8888).",
)
@click.option(
    "--rules",
    "rules_path",
    type=click.Path(exists=True, dir_okay=False),
    default=None,
    help="User ruleset YAML merged on top of the bundled default.",
)
@click.option(
    "--audit",
    "audit_path",
    type=click.Path(dir_okay=False),
    default="audit.jsonl",
    show_default=True,
    help="JSONL audit log to append masked-field records to.",
)
@click.option(
    "--upstream",
    "upstream",
    default=None,
    metavar="URL",
    help=(
        "Gateway mode: forward redacted requests to this HTTPS base "
        "(e.g. https://api.anthropic.com). Required for HTTPS model APIs — "
        "point your agent's base URL at this proxy, not HTTPS_PROXY."
    ),
)
@click.option(
    "--no-audit",
    is_flag=True,
    help="Disable audit logging (preview only).",
)
def proxy(
    use_stdin: bool,
    listen: Optional[str],
    upstream: Optional[str],
    rules_path: Optional[str],
    audit_path: str,
    no_audit: bool,
) -> None:
    """Run the stdin filter or the local HTTP gateway proxy."""
    ruleset = _load_rules(rules_path)
    audit_log = None if no_audit else AuditLog(audit_path)
    config = ProxyConfig.build(
        ruleset=ruleset, audit=audit_log, upstream=upstream
    )

    try:
        if use_stdin:
            result = run_stdin_filter(config)
            if result.blocked:
                _err.print(
                    f"[red]redactgate[/red] BLOCKED "
                    f"[bold]{result.count}[/bold] field(s) on stdin "
                    f"(policy:block); nothing written to stdout"
                    + ("" if no_audit else f"; logged to {audit_path}"),
                    soft_wrap=True,
                )
                sys.exit(1)
            _err.print(
                f"[green]redactgate[/green] masked "
                f"[bold]{result.count}[/bold] field(s) on stdin"
                + ("" if no_audit else f"; logged to {audit_path}"),
                soft_wrap=True,
            )
            sys.exit(0)

        host, port = _parse_listen(listen or "127.0.0.1:8888")
        server = RedactingProxyServer(config, host=host, port=port)
        bound_host, bound_port = server.address
        _err.print(
            f"[green]redactgate proxy[/green] listening on "
            f"http://{bound_host}:{bound_port}",
            soft_wrap=True,
        )
        if upstream:
            _err.print(
                "  Gateway mode: point your agent's model client base URL at "
                f"http://{bound_host}:{bound_port}.\n"
                f"  Request bodies are masked field-level, then forwarded to "
                f"{upstream} over HTTPS."
                + ("" if no_audit else f"\n  Audit log: {audit_path}")
            )
        else:
            _err.print(
                "  Forward-proxy mode (HTTP targets only). For HTTPS model APIs "
                "(api.anthropic.com / api.openai.com) restart with:\n"
                f"    redactgate proxy --listen {bound_host}:{bound_port} "
                f"--upstream https://api.anthropic.com\n"
                "  or pipe instead:  <cmd> | redactgate mask | <model-cmd>"
                + ("" if no_audit else f"\n  Audit log: {audit_path}")
            )
        _err.print("  Press Ctrl-C to stop.")
        try:
            server.serve_forever()
        except KeyboardInterrupt:  # pragma: no cover - interactive
            _err.print("\n[yellow]redactgate proxy stopped.[/yellow]")
            server.server_close()
    finally:
        if audit_log is not None:
            audit_log.close()


def _parse_listen(value: str) -> tuple[str, int]:
    """Parse a ``HOST:PORT`` string into ``(host, port)``."""
    if ":" not in value:
        raise click.BadParameter(
            f"--listen must be HOST:PORT (got {value!r})", param_hint="--listen"
        )
    host, _, port_str = value.rpartition(":")
    host = host or "127.0.0.1"
    try:
        port = int(port_str)
    except ValueError as exc:
        raise click.BadParameter(
            f"invalid port {port_str!r}", param_hint="--listen"
        ) from exc
    return host, port


# --------------------------------------------------------------------------- #
# redactgate report
# --------------------------------------------------------------------------- #


@cli.command(help="Summarize an audit log (the egress-redaction compliance view).")
@click.option(
    "--audit",
    "audit_path",
    type=click.Path(exists=True, dir_okay=False),
    default="audit.jsonl",
    show_default=True,
    help="JSONL audit log to summarize.",
)
def report(audit_path: str) -> None:
    """Print a per-type / per-action summary of an audit log."""
    entries = list(read_entries(audit_path))
    if not entries:
        _out.print(
            f"[yellow]No audit entries in {audit_path}.[/yellow]", soft_wrap=True
        )
        sys.exit(0)

    by_type: dict[str, int] = {}
    by_action: dict[str, int] = {}
    files: set[str] = set()
    for entry in entries:
        by_type[entry.type] = by_type.get(entry.type, 0) + 1
        by_action[entry.action] = by_action.get(entry.action, 0) + 1
        files.add(entry.file)

    table = Table(title=f"Egress redaction report — {audit_path}", title_justify="left")
    table.add_column("Type", style="magenta")
    table.add_column("类型", style="magenta")
    table.add_column("Count", justify="right", style="cyan")
    for type_name in sorted(by_type, key=lambda t: (-by_type[t], t)):
        table.add_row(type_name, _label(type_name), str(by_type[type_name]))
    _out.print(table)

    action_summary = ", ".join(
        f"{action}={count}" for action, count in sorted(by_action.items())
    )
    _out.print(
        f"[bold]{len(entries)}[/bold] field(s) redacted across "
        f"[bold]{len(files)}[/bold] source(s) — {action_summary}",
        soft_wrap=True,
    )
    sys.exit(0)


# --------------------------------------------------------------------------- #
# Programmatic helper (used by tests / examples) + entry point
# --------------------------------------------------------------------------- #


def redact_file(path: str | Path, ruleset: Ruleset | None = None) -> RedactResult:
    """Convenience: read ``path``, return its :class:`RedactResult` (no I/O side effects)."""
    text = Path(path).read_text(encoding="utf-8", errors="replace")
    return redact_text(text, ruleset)


def main() -> None:
    """Console-script entry point (``pyproject.toml [project.scripts]``)."""
    cli()


if __name__ == "__main__":  # pragma: no cover
    main()
