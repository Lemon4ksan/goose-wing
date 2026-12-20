# Agent rules: workflow, invariants, and geometry (Part 2 of 2)

This file (`.agents/AGENTS.md`) and root [`AGENTS.md`](file:///AGENTS.md) form
the two-part rulebook for `goose-wing`. Both load into `<user_rules>`; keep each
under 10.8 KB (hard cap: 13.5 KB) so neither truncates. See
[`AGENTS.md`](file:///AGENTS.md) for Part 1 (module map, import traps, glossary,
`core::` pointers, and Goose idioms).

## Commits, PRs, and releases

- Follow Conventional Commits (`feat:`, `fix:`, `refactor:`, `perf:`, `style:`,
  `test:`, `chore:`, `ci:`); mark breaking changes with `!` or
  `BREAKING CHANGE:`.
- `release-please` manages releases; never bump `version.txt` or `CHANGELOG.md`
  by hand.
- Fill every section of
  [`.github/PULL_REQUEST_TEMPLATE.md`](file:///.github/PULL_REQUEST_TEMPLATE.md)
  (`model-id`, `effort`, `prompt`, `Description`, `Type of change`, `Checklist`,
  `How has this been tested?`).

## CI, verification, and `goose-lit`

- `.github/workflows/ci.yml` filters suites via `paths-filter` on `push` and
  `pull_request`; `pr-template.yml` validates PR bodies.
- CI pins `aardappel/goose v2026.5` (`.github/actions/setup-goose/action.yml`).
  Remote `laptop` runs `v2026.6-56-g5050acc1`. Run `goose`, `goose-lit`, and
  `goosemarklint` via `laptop-run -- <cmd>` (pass `--no-sync` when already
  synced; `.git` is not synced, so omit `--staged` remotely).
- Recipes live in [`Justfile`](file:///Justfile) (capital `J`). Run checks and
  confirm exit code `0` before claiming completion:
  ```bash
  python tools/test_runner.py --check-only   # just check
  goose format --check .                     # just fmt-check
  python scripts/verify_wing_gate.py "<file.goose>" --max-gcrap 25
  goose check --bce-lines wing_h1.goose      # plus standalone roots (e.g. wing_spar.goose)
  goose-lit gate auth/jwks.goose 25
  goose-lit crap http/headers.goose --threshold 25.0
  goose-lit tests/lit/lit_wire_and_e2e.goose
  python scripts/test_lit.py                 # just lit
  just logbook                               # regen docs/logbook/ with --lint
  just logbook-check                         # CI drift check (--check)
  ```
- `scripts/verify_wing_gate.py` fails closed on `goose check` errors and missing
  `goose-lit`. Run `goose check --bce-lines` explicitly on standalone roots
  such as `wing_h1.goose` (and planned `wing_spar.goose`).
- LIT directives: `// RUN: goose %s | %FileCheck %s`, `// RUN: goose check %s`,
  `// CHECK:`, `// CHECK-NEXT:`, `// CHECK-NOT:`.

## Engineering principles

- Parse once at the ingress boundary into typed, bounded structs; internal FSMs
  trust validated types.
- Make minimal, self-contained diffs. Do not refactor adjacent modules unless
  required.
- Test wire conformance against RFC vectors, not private helpers or mocks.
- Keep teardowns, closes, resets, and timer cancels idempotent.
- **Anti-shredding**: Prefer cohesive context structs (`Conn`, `TurnCtx`) over
  14-20 loose parameters. Do not create `*_internal.goose` splits, artificial
  micro-wrappers, or fragmented helpers to appease G-CRAP 25 or the 65-line loop
  cap. If a cohesive FSM, SWAR loop, or decoder exceeds G-CRAP 25, update
  `.lit/baseline` instead of shredding.

## Tests, `tests/flights/`, and honest skips

- Add new tests to the domain flight under `tests/flights/` (once landed) rather
  than creating new `tests/*regress*.goose` or
  `tests/lit/verify_regression_*_c1/_c2.goose` files.
- Never print fake `=true` assertions when an OS dependency (OpenSSL, SChannel,
  Docker) is missing. Fail, or emit an explicit `SKIP` outside `=true` checks.

## Static invariants (Rules 1-19)

Checked by [`scripts/lint_invariants.py`](file:///scripts/lint_invariants.py)
and [`.githooks/pre-commit`](file:///.githooks/pre-commit). Markers show actual
enforcement (`partial` = narrower regex/scope; `manual` = convention only):

1. **No aliases, wrappers, or dead code**: No pass-through wrappers, primitive
   or slice `type` aliases, `import ... as ...`, synonymous local aliases, 0-arg
   constructors, trivial 1-line getters/arithmetic wrappers (domain predicates
   and bitmasks allowed), or mechanical leaf names like `add_one`. Dead-code
   token check is `partial` (`--staged` or `--check-dead-code` only).
2. **`// Example:` on wire parsers and transformers** (`--strict-examples`):
   Required on cursor mutators (`idx: i64&`, `pos: i64&`, `offset: u64&`,
   `cursor: i64&`), slice-consuming parsers, prefix-assumption parsers,
   `parse_*`/`decode_*`/`extract_*`/`scan_*`, and wire transformers
   (`build_*_type`, `pack_*`, `unpack_*`, `escape_*`, `unescape_*`,
   `sanitize_*`). Omit on getters, setters, constructors, resets, predicates,
   and I/O handlers.
3. **No consecutive `bool` parameters**: Use an `enum` or config struct.
4. **No `[>..]` allocation in loops** (`partial`: catches only direct
   `var x: ...[>..]` inside loops). Hoist and `.clear()` or use `u8[..N]`.
5. **Transactional cursor contract** (`manual`): Document or guarantee whether
   `idx: i64&` stays unchanged or stops at the bad byte on `false`.
6. **Named RFC constants** (`manual`): Define wire frame types, close codes, and
   bitmasks as module-level `const` values citing the RFC section.
7. **No obvious comments or placeholders**: No restating names, `does not
   panic`, `TODO`, `FIXME`, `HACK`, `XXX`, or `simplified for now`.
8. **Linear Git history**: Pre-commit blocks merge commits (`--ff-only` only).
9. **Value returns over out-parameters**: Return digests, slices, and single
   results directly (`-> u8[32]`, `-> (T, bool)`). Reserve `out: B&` for
   cumulative streaming sinks.
10. **`const u8[:]` vs `core::ByteCursor`**: HTTP, header, URL, and text
    tokenizers take `const u8[:]` (+ `idx: i64&`). Length-prefixed binary
    protocols (`tls/*`, `quic/frames.goose`, `core/io/*`) use
    `core::ByteCursor` and `core::ByteBuilder`.
11. **Constant-time ops, wipe, and stack scrub** (`partial`: checks only 8 var
    names with `==`/`!=`; wipe and scrub are `manual`): Use `core::ct_eq_bytes`
    / `ct_eq_tag16/32/48` for MACs/tags, `core::secure_zeroize_*` on secrets
    before every return, and `defer core::secure_scrub_stack()` after secret
    `bignum::*` calls.
12. **No `u8[>..]` in wire frame structs** (`partial`: checks only `*Frame`,
    `*Packet`, `*WireHeader`). Use `const u8[:]` or `u8[..N]`.
13. **No silent buffer drops**: Reject `if buf.len < buf.cap` without `else`.
    Use `guard buf.try_push(x) else { return ..., false; }` or `try_append`.
14. **No substring field extraction**: Never use `find` or `contains` to extract
    fields from JSON, JWTs, HTTP headers, URLs, or cookies. Use `json::Reader`,
    `core::read_json_string_into`, `core::parse_url`, and `HeaderMap`.
15. **No fallback to valid enum variants**: Return `(Enum, bool)` or an explicit
    `Unknown`/`Invalid` variant for unrecognized input.
16. **Stateful entropy in RNG/ID generators**: Never seed `var state: u64 =
    0x...` inside a nonce/JTI/ID generator; pass `rng: WyRand&` or mix
    `clock_ns()`.
17. **Token buffer capacities**: Size JWT, Bearer, DPoP, and OAuth token buffers
    to `>= 2048..4096` bytes, not `< 1024`.
18. **Transactional out-buffer hygiene** (`partial`: checks `out*`/`dst` with
    `.push`/`.append`): Validate preconditions before mutating `out`, or call
    `out.clear()` / `out.resize(mark)` on every `return false`.
19. **`HeaderMap` Bloom filter sync**: Route inserts through `add_header` /
    `append_header`, never raw `req.headers.push(...)`.

## Logbook and encyclopedia comments

Extracted by
[`scripts/gen_encyclopedia_docs.py`](file:///scripts/gen_encyclopedia_docs.py):

- Put a module-top `// ===` ASCII diagram showing state flow or wire layout.
- Tag non-obvious logic with `// Defense(<class>):`, `// Invariant(<ref>):`, or
  `// Quirk(<peer>):`.
- Explain **what breaks if removed**. Ban rote branch narration (`// increments
  i`, `// returns false`).
- Run `just logbook` (`--lint`) to regenerate `docs/logbook/` and
  `just logbook-check` (`--check`) in CI to catch drift.

## RFC fidelity and citation format

- Verify wire frames and intermediate crypto values byte-for-byte against RFC
  Appendix vectors. Add negative tests for oversize inputs, unknown enums,
  escaped quotes (`\"`), CRLF injection, and OWS variations.
- Cite current RFCs (9110/9112/9113/9114 over 2616/7230) as:
  ```goose
  // RFC <NUM> Section <X.Y>: <TITLE> - <SPECIFIC_REQUIREMENT>
  ```
- [`scripts/audit_rfc_citations.py`](file:///scripts/audit_rfc_citations.py)
  checks `1 <= rfc_num < 15000`, `rfc<NUM>.txt` presence in `.agents/rfc/`, and
  section existence via regex. It parses `<TITLE>` but does **not** verify
  `<TITLE>` verbatim against `rfc<NUM>.txt`; double-check headings manually.

## Code formatting and geometry

- Target 100 columns; hard limit is 120 (RFC vectors, URLs, and `// CHECK:`
  exempt). Functions with `>= 5` params exceeding 100 columns put one param per
  4-space indented line with a trailing comma.
- 4 spaces per indent; no tabs, trailing spaces, `\n\n\n`, or blank lines
  after `{` or before `}`.
- Nesting depth ceiling is 3 levels inside a function (16 spaces from col 0;
  `>= 20` rejected). Invert preconditions with `guard`.
- Loop functions (`while`/`for`) are capped at 65 lines (enforced). Flat
  dispatch tables or classifiers (depth `<= 2`, no loops) allow up to 100 lines
  (`manual`); never split flat `match` tables into `part1`/`part2`.
- `namespace wing_*;` is a repo convention (`manual`, not checked by
  `lint_invariants.py`).

## Documentation, `goosemarklint`, and style

- `docs/*.md` uses `snake_case`; root meta-files and module `README.md` use
  `UPPERCASE`.
- Hard-wrap prose, blockquotes, and list items at 80 columns (tables, code
  blocks, headings, and long links exempt). Run `just md-fmt` and `just md-lint`
  after editing `.md` files.
- Start directly with facts. Avoid AI buzzwords (`crucial`, `robust`,
  `comprehensive`, `seamlessly`, `vital`, `testament`, `delve`, `meticulously`,
  `pivotal`, `game-changer`, `plethora`, `tapestry`, `leverage`; note
  `lint_invariants.py` omits `vital` and `testament` from its regex).
- Use sentence case headings, straight quotes (`'`, `"`), hyphens or parentheses
  instead of em dashes, and clickable `file:///` links for file references.
