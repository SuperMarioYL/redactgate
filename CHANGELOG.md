# Changelog

All notable changes to RedactGate are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.11.0] - 2026-12-14

### Fixed

- **A `policy: block` hit that overlaps another detection still blocks egress.**
  `redact_detections` read the egress action from the collapsed overlap
  cluster's dominant type only, so a block-policy detection absorbed by a
  higher-confidence recognizer — or by a user `custom_patterns` entry that wins
  the cluster — lost its BLOCK. The masked value then left the process: `mask`
  exited 0 with the bytes on stdout, the gateway called forward instead of
  returning 403, and the audit log recorded `action=mask`. Block is now resolved
  over every member of the cluster (the cluster's type, label, checksum status
  and confidence stay the dominant detection's), so a block-policy hit stops
  egress even when it is not the dominant span, and the audit entry records
  `action=block`. Mask-policy-only overlaps keep their single whole-span
  redaction.

- **A `Transfer-Encoding: chunked` request body is decoded before redaction.**
  The gateway framed request bodies from `Content-Length` only, so a chunked
  body (what `httpx` sends for a streamed request) was read as empty, forwarded
  unredacted, never audited and never delivered — while the client still
  received the upstream's 200. The body is now read according to its framing:
  chunked coding is decoded before masking, malformed framing returns 400 and an
  unsupported coding returns 501 (forward is not called and no audit entry is
  written), and `transfer-encoding` is stripped from the forwarded headers
  because httpx re-frames the body it is given. Content-Length requests behave
  exactly as before.

- **The audit log keeps every record on its own line.** The audit sink opened
  the file in append mode and assumed it already ended with a newline, so
  appending to a log whose last write had flushed a record body but not its
  terminator (an interruption, a killed process, a copied log) fused the new
  record onto the partial line: both became one non-JSON line, `read_entries`
  dropped it, and `report` printed a clean empty log. A torn tail is now
  terminated before the first append, and each record plus its `"\n"` is
  written in a single call.

- **Full-width-digit spellings of CN PII are detected and masked.** Full-width
  digits (U+FF10-U+FF19), the form a Chinese IME or a Word/WeChat copy-paste
  produces, matched `\d` but not the ASCII literals that complete each
  recognizer (the 身份证 check class, the 手机号 `1[3-9]` prefix, the USCC
  alphabet), and Luhn used `ord(ch) - 48`. Those values were not detected at
  all: `mask` reported "masked 0 field(s)", exited 0 and wrote them to stdout
  byte-for-byte. Digits are now canonicalised once, length-preservingly, at
  the detection boundary, so a full-width 身份证/手机号/银行卡/统一社会信用代码 is
  detected, masked and audited like its ASCII spelling at the same offsets and
  line/column, and the checksum gates reject invalid values as before.

- **A truncated upstream SSE body is no longer reported as a complete
  response.** The handler flushed the upstream status and headers first, then
  wrote the chunked terminator `0\r\n\r\n` unconditionally in its `finally`, so
  an upstream that stalled or closed mid-body produced a framing-complete,
  successful 200 for a truncated answer (a direct client raises
  `IncompleteRead` in the same scenario). The terminating chunk is now written
  only after the upstream stream was exhausted; on an error the upstream stream
  is closed, no terminator is fabricated, and the client sees an incomplete
  chunked message. The complete-SSE path, the pre-header 502, and the
  client-disconnect stream release are unchanged.

- **`scan` no longer reports a clean verdict for a file it could not decode.**
  Files were read as UTF-8 with `errors="replace"`, so a UTF-16 file (PowerShell
  redirect output, a Windows export) turned each digit run into unmatchable
  text and `scan` printed "✓ <path>: no CN-PII detected." and exited 0 — a
  false all-clear for a CI hook gating on the exit code. Decoding is now
  BOM-aware (UTF-8/UTF-16/UTF-32) with a strict-UTF-8 fallback, and a file whose
  text still carries U+FFFD or NUL bytes is treated as scanned with decoding
  loss: no "no CN-PII detected" line, one stderr warning naming the path, and
  exit 3 when no hits were found (exit 1 keeps precedence). Both README locales
  now document scan exit codes 0/1/3.

- **An unknown `custom_patterns` `checksum` label is rejected at ruleset load.**
  The loader stored any string unchecked while the recognizer dispatch silently
  fell back to a regex-only recognizer, so a typo such as `checksum: ID_CARD`
  silently dropped the user-declared checksum gate and over-redacted arbitrary
  business text. The label set (`id_card`/`bank_card`/`uscc`) is now validated
  with the other ruleset enums — `load_ruleset` raises the documented
  `RulesError` and the CLI prints `error: ...` with exit 2 — and
  `rules.CHECKSUM_LABELS` is the single definition the recognizer dispatch keys
  from. A pattern with no `checksum` key still yields a regex-only recognizer.

## [0.10.0] - 2026-11-07

### Fixed

- **An overlapping detection cluster is now masked across its whole span, not
  just the highest-confidence member's.** `_dedupe_spans` kept one detection per
  overlap cluster (correct — a value caught by two recognizers must be masked and
  audited once) but masked only that winner's span, dropping every byte the
  winner did not cover. A user `custom_patterns` entry that overlaps a built-in
  on a narrower span at >= the built-in's confidence therefore won the cluster
  and left the rest of the value in the clear: with a custom pattern matching the
  6-digit prefix of a checksum-valid 身份证 at confidence 0.99,
  `id=110101199003078515` came out as `id=1101*1199003078515` — one character
  masked, 12 of the 18 digits egressed, and the audit log recorded a single
  `employee_id` hit. Each cluster is now masked as the union of its members'
  spans (type, label and checksum status stay the dominant detection's), so no
  byte any enabled recognizer flagged is left raw while one value still yields
  one audit entry. The v0.7.0 id_card/bank_card regression is unchanged.

- **Mobile numbers written with a `+86` country code or 4-4-3 grouping are now
  detected.** The phone recognizer matched only the contiguous 11 digits and the
  3-4-4 grouped form, so `+8613800138000` (the canonical international spelling,
  also when glued to the number) and `1380 0138 000` / `1380-0138-000` (the other
  standard Chinese display grouping) were not detected at all and egressed
  byte-for-byte. The recognizer now accepts an optional `+86`/`86` prefix
  (optionally followed by one space or dash, included in the masked span) and
  the 4-4-3 alternative; the lookarounds still forbid matching inside a longer
  digit run, so `86138001380001` / `138001380001` stay undetected as before.

- **A malformed `--rules` file produces a one-line error instead of a Python
  traceback.** `load_ruleset` documents "Raises: RulesError: if a file is
  missing or malformed", but `detectors.<type>.policy: <unknown>` and a
  non-numeric `version:` raised bare `ValueError`s, bypassing the documented
  type, and the CLI caught nothing — so every bad ruleset (including the ones
  that did raise `RulesError`) dumped a stack trace with the internal source
  tree in it. Both paths now raise `RulesError` (naming the detector and the
  `mask|block` choices), and the CLI reports `error: <message>` with exit code 2,
  matching the existing `scan` not-a-file path.

- **Version surfaces are back in lockstep at 0.10.0, and the guard no longer
  hardcodes the version.** At the shipped v0.9.0 the package read 0.9.0 while
  `README.md:12` and `README.en.md:12` still advertised `v0.7.0` and
  `docs/demo-results.json` (the recorded-demo provenance the README links)
  recorded `0.7.0`; the suite stayed green because the guard checked only the
  files it hardcoded — and kept its own copy of the version in an `expected =`
  anchor. The guard now reads `VERSION` as the single source of truth, covers
  both README locales and the demo record, and requires the newest `## [x.y.z]`
  CHANGELOG heading to equal `VERSION`, so a bump that touches one surface fails.

## [0.9.0] - 2026-10-09

### Fixed

- **One-line CLI status messages no longer word-wrap at narrow console widths.**
  The single-line status prints (e.g. the `redactgate scan <clean-file>`
  "✓ <path>: no CN-PII detected." line) went through rich with the default
  `soft_wrap=False`, so in a non-TTY (default width 80 — every CI runner,
  pipe, and scripted invocation) a long file path made rich word-wrap the
  line mid-phrase. In CI the wrap landed inside "no CN-PII", failing
  `test_scan_clean_file_exits_zero` on both matrix legs and leaving the `ci`
  workflow red on main since 2026-09-08; whether the test passed locally was
  pure tmp-path-length luck. These one-line statuses now render unwrapped
  (`soft_wrap=True`) on every surface, guarded by a width-forced regression
  test (`test_scan_clean_status_line_is_wrap_proof`) that fails on the
  pre-fix source. Version surfaces are bumped to 0.9.0 in lockstep.

## [0.8.0] - 2026-09-08

### Fixed

- **Version surfaces are now in lockstep at 0.8.0.** At the shipped v0.7.0 the
  package surfaces (VERSION, pyproject.toml `version`,
  `redactgate.__version__`, `redactgate --version`) all read 0.7.0, but
  `web/site.json` `content_version` was still `v0.6.0` — one release stale —
  so the live site (redactgate.lei6393.com) advertised v0.6.0 while the package
  shipped 0.7.0. The CHANGELOG bottom link-reference block had drifted too:
  `[Unreleased]` compared to `v0.4.0...HEAD` (not the latest tag) and the
  `[0.5.0]` / `[0.6.0]` / `[0.7.0]` release links were missing, so those
  section headers rendered as plain text with no release link and the
  "what changed since the last release" diff was wrong. Every version surface is
  now bumped to 0.8.0 in lockstep, the CHANGELOG link-reference block is rebuilt
  so `[Unreleased]` compares to `v0.8.0...HEAD` and every release from 0.5.0
  onward has a link, and a single-source-of-truth version-consistency test
  asserts the four file surfaces (VERSION, pyproject.toml `version`,
  `__version__`, `web/site.json` `content_version`) and the CHANGELOG section
  header all agree, so a future bump that touches only one surface re-fails the
  test.

## [0.7.0] - 2026-08-29

### Fixed

- **Overlapping PII spans are now masked and audited once, not twice.** A
  居民身份证 whose 18th character is the GB 11643 check digit `X` was matched
  by both the id_card recognizer (18 chars) and the bank_card recognizer (its
  17-digit prefix, whose trailing `X` satisfies the bank-card lookahead); when
  that prefix also passed Luhn, both detections survived the identical-span
  dedupe (their spans differ) and one PII value produced two `Redaction`s — the
  audit log over-counted and mislabelled a `bank_card` entry for an 身份证, and
  for the `label` masking style the second application corrupted the buffer.
  `_dedupe_spans` now collapses overlapping spans (not just identical ones),
  keeping the highest-confidence detection per overlap cluster, so each byte is
  masked and audited at most once. Built-in recognizers use digit/alnum
  lookarounds so two genuinely distinct PII values are never overlapping; only
  the same value seen by two recognizers is collapsed.

- **Chinese mobile numbers written with space/dash separators are now
  detected.** The phone recognizer only matched 11 contiguous digits, so a
  mobile written as `138-0013-8000` or `138 0013 8000` (the common display form
  in code/diffs) leaked byte-for-byte, while a grouped bank card
  (`6222 0210 0011 2230`) was caught. A grouped `1[3-9]\d(?:[ -]\d{4}){2}`
  alternative now mirrors the bank-card recognizer; the matched raw carries the
  separators and partial masking preserves them so the field keeps its shape.

## [0.6.0] - 2026-08-22

### Fixed

- **The gateway now actually closes the upstream httpx SSE stream when the
  client disconnects during response-header send.** The v0.5.0 fix relocated
  the `try/finally` so a `BrokenPipeError` from `end_headers()` still entered
  the finally and called `upstream_resp.stream.close()`. But on the real httpx
  path that stream was `_httpx_forward`'s `_stream()` generator, and the
  `for`-loop that would start it sits *after* `end_headers()`. So when
  `end_headers()` raised on a mid-SSE client disconnect (the exact scenario the
  v0.5.0 fix targeted), the generator was still in the CREATED state; calling
  `close()` on a never-started generator is a no-op and does not run its
  `finally`, so `response.close()` was never called — the httpx streaming
  `Response` (and owned `Client`) leaked, while the upstream model API could
  keep emitting tokens into a buffer with no consumer. The v0.5.0 regression
  test passed only because its fake stream was a class with a plain `.close()`,
  not a generator, so it never exercised the real path.
  `_stream()` is now `_UpstreamStream`, a non-generator iterator whose
  `.close()` unconditionally calls `response.close()` (+`client.close()` when
  owned), so the handler's finally releases the upstream stream whether or not
  iteration ever began. The regression test now uses a real SSE upstream +
  `_httpx_forward` and spies on `httpx.Response.close` / `httpx.Client.close`
  to assert both are called despite iteration never beginning.

- **A custom pattern declared `confidence: 0.0` is honored instead of being
  clobbered to 0.6.** `_coerce_custom_patterns` defaulted confidence with
  `_opt_float(...) or 0.6`; because `0.0` is falsy, a pattern declared with
  `confidence: 0.0` was silently rewritten to `0.6` — so hits the user intended
  to drop below the default `min_confidence` (0.5) instead cleared the threshold
  and got masked (over-redaction on the user's own extensibility surface).
  Confidence is now defaulted on `None` rather than truthiness, so a valid
  `0.0` survives.

## [0.5.0] - 2026-08-18

### Fixed

- **Gateway no longer leaks the upstream SSE stream when the response-header send fails.**
  In the streaming (`text/event-stream`) path the `try/finally` that closes the
  upstream stream began *after* `end_headers()`, which flushes the header buffer
  to the client socket. A client that disconnected before the first chunk (the
  common coding-agent cancel-mid-SSE pattern) made `end_headers()` raise
  `BrokenPipeError` *before* the `try` was entered, so the `finally` never ran:
  `upstream_resp.stream.close()` was never called and the open httpx streaming
  `Response` + `Client` (held by `_httpx_forward`'s `_stream()` generator) leaked
  until refcount/GC, while the upstream model API could keep generating tokens
  into a buffer with no consumer. The `try` now wraps the header send too, so a
  header-send failure still enters the `finally` and releases the stream; the
  terminating-chunk write is guarded so a second `BrokenPipeError` there does
  not mask the original.

### Changed

- **The gateway reuses one long-lived `httpx.Client` across requests** instead of
  constructing and destroying one per request. `_httpx_forward` previously built a
  fresh `httpx.Client` (full TLS handshake, no HTTP keepalive) on every gateway
  request — a real latency hit for the primary use case of a coding agent making
  many HTTPS model-API requests through the gateway. `RedactingProxyServer` now
  owns a single thread-safe `httpx.Client` (passed into `_httpx_forward`) so the
  TLS handshake is amortized and keepalive is enabled; only individual per-request
  `httpx.Response`s are closed, and the shared `Client` is closed on shutdown.
  Standalone `_httpx_forward` calls (tests) keep the per-call client behaviour.

## [0.4.0] - 2026-08-14

### Fixed

Three gateway-mode correctness fixes on the `_httpx_forward` / `_handle` path
introduced by the v0.3.0 `--upstream` gateway mode. Fix-only release, no scope
expansion.

- **Gateway no longer forwards the client's `Host` header to the HTTPS upstream.**
  In gateway mode the client points its model-SDK base URL at the local proxy,
  so its request carries `Host: 127.0.0.1:<port>`; httpx honoured the explicitly
  supplied Host over the URL-derived one, so model-API edges (Cloudflare/ALB/
  nginx) routed by the mismatched Host and returned 404/421/403 — the v0.3.0
  gateway HTTPS surface was broken for the primary use case. The client `Host`
  is now dropped from the forwarded headers so httpx derives it from the
  upstream URL.
- **Gateway no longer advertises `Content-Encoding: gzip` on an already-decompressed body.**
  httpx auto-decompresses, so the body the proxy holds is identity while the
  response headers still advertised `content-encoding: gzip` with the original
  compressed length — the client tried to gunzip plain bytes and failed, so
  every compressed model-API response (Anthropic/OpenAI gzip by default because
  the SDK's `Accept-Encoding` is forwarded) was undecodable. `content-encoding`
  is now dropped from the forwarded response headers.
- **Gateway streams SSE responses instead of buffering the whole body.**
  `text/event-stream` responses (the common `stream: true` model mode) are now
  forwarded chunk-by-chunk under `Transfer-Encoding: chunked` instead of being
  read into memory whole, so tokens reach the client as they arrive rather than
  after the upstream finishes (which also risked client-side read timeouts while
  the proxy blocked on the full body). Non-streamable content types keep the
  buffered path.

## [0.3.0] - 2026-08-06

### Fixed

- **Policy.BLOCK now stops egress on every surface** instead of
  masking-and-forwarding: the HTTP gateway returns a 403 without calling the
  upstream, and the stdin / `mask` commands write nothing to stdout and exit
  non-zero, while the audit log still records `action=block`.
- **Numeric JSON leaves carrying PII are redacted**, not leaked byte-for-byte: a
  request body like `{"id_card": 110101199003078515}` is masked the same as a
  string leaf (a non-PII number such as `max_tokens: 256` is left untouched).
- **The `--listen` proxy can actually intercept HTTPS model-API traffic** via an
  HTTP-gateway `--upstream` mode: the client points its model client base URL at
  the local proxy, which redacts the body and forwards it over HTTPS to the
  configured upstream. A blind `CONNECT` tunnel is deliberately not implemented
  because it could not redact encrypted bodies.

### Added

- Self-hosted product site as a distribution channel.

### Changed

- Reconciled the README footer license example MIT → Apache 2.0.

## [0.2.0] - 2026-08-02

### Added

- **`redactgate mask`** — first-class stdin→stdout egress filter, the canonical
  one-liner the demo sells (`cat file | redactgate mask`). Supports `--style`
  (partial/full/label) and `--report` (per-type summary to stderr). The existing
  `redactgate proxy --stdin` path is kept as a back-compat alias.
- **`redactgate scan` reads stdin (`-`) and multiple file paths**, aggregating
  hits across them with a CI-friendly exit code (1 if any PII is found), so a
  pre-commit hook or `git diff | redactgate scan -` gate is one invocation.

### Fixed

- **Custom recognizers now fire.** A `custom_patterns` entry in a ruleset YAML
  was parsed and documented in v0.1 but never executed by `detect` — it now
  builds a real recognizer (regex-only, or checksum-gated on `id_card` /
  `bank_card` / `uscc`) and is honoured by `detect`, `scan_text`, and
  `redact_text`. A malformed custom regex now fails fast at ruleset-load time.
- **Audit log is thread-safe.** The local HTTP forward proxy serves concurrent
  requests on a threaded server; `AuditLog.append` is now guarded by a lock so
  two threads can never interleave a half-JSON line into the compliance trail.
- **`read_entries` tolerates malformed lines.** A single corrupt line in an
  accreting audit log no longer aborts `redactgate report`; clean entries are
  still parsed and surfaced.

### Changed

- LICENSE copyright notice filled (`Copyright 2026 SuperMarioYL`); the README
  body and footer now consistently read Apache 2.0 (matching the badge).

## [0.1.0] - 2026-06-29

First public release.

### Added

- **Checksum-validated Chinese-PII detectors** (`redactgate.detectors`) covering
  five types: 身份证号 (GB 11643 校验位), 手机号, 银行卡 (Luhn), 统一社会信用代码
  (mod-11-2), and 内网域名. Only spans that pass their checksum are reported, so a
  plain 18-digit number is not flagged.
- **`redactgate scan <file>`** — lists every CN-PII hit with line, offset, type,
  and checksum status, zero-config.
- **`redactgate proxy`** — local outbound gateway that masks each hit field-level
  inside the diff hunk (business logic is preserved) before egress.
- **JSONL audit log** — every redaction appends a one-line entry recording what
  was masked, where, and the action taken.
- **`redactgate report`** — summary of the redactions in an audit log.
- **Bundled CN-PII ruleset** (`rules/default.yaml`) controlling which detectors
  are enabled, the masking style, and an allowlist; user rulesets merge on top.
- Bilingual README (中文 primary + English sibling), Apache 2.0 licensed.

[Unreleased]: https://github.com/SuperMarioYL/redactgate/compare/v0.11.0...HEAD
[0.11.0]: https://github.com/SuperMarioYL/redactgate/releases/tag/v0.11.0
[0.10.0]: https://github.com/SuperMarioYL/redactgate/releases/tag/v0.10.0
[0.9.0]: https://github.com/SuperMarioYL/redactgate/releases/tag/v0.9.0
[0.8.0]: https://github.com/SuperMarioYL/redactgate/releases/tag/v0.8.0
[0.7.0]: https://github.com/SuperMarioYL/redactgate/releases/tag/v0.7.0
[0.6.0]: https://github.com/SuperMarioYL/redactgate/releases/tag/v0.6.0
[0.5.0]: https://github.com/SuperMarioYL/redactgate/releases/tag/v0.5.0
[0.4.0]: https://github.com/SuperMarioYL/redactgate/releases/tag/v0.4.0
[0.3.0]: https://github.com/SuperMarioYL/redactgate/releases/tag/v0.3.0
[0.2.0]: https://github.com/SuperMarioYL/redactgate/releases/tag/v0.2.0
[0.1.0]: https://github.com/SuperMarioYL/redactgate/releases/tag/v0.1.0
