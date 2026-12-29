# Wing Command-Line Interface (`cli/`)

Command-line HTTP/1.1, HTTP/2, HTTP/3, WebSocket, and SSE client plus
programmable test server built on `wing.goose` with an arena-backed `CliPlan`
(`root struct`) and no fixed header, resolve, form, or route count caps.

```goose
import wing;

var p = CliPlan { .. };
defer zeroize_cli_plan(p);
if parse_cli_plan(os.args(), p) {
    let code = execute_cli_plan(p);
}
```

## Submodules

### Entrypoint & Mode Dispatch (`cli/main.goose`)

```goose
const WING_CLI_VERSION: const u8[:] = "wing cli 0.2.0\n"
fn main()
```

Disables core dumps, auto-disables ANSI color when neither stdout nor stderr is
a TTY, parses `os.args()` via `parse_cli_plan` into `CliPlan`, zeroizes secret
arena spans on exit, and dispatches `Help`, `Version`, `Client`
(`execute_cli_plan`), or `Serve` (`execute_serve_plan`).

### Unbounded Plan, Globbing, Config & `.netrc` (`cli/plan.goose`)

Defines `root struct CliPlan` (single `u8[>..]` arena, `secret_spans`, and
growable `transfers`, `urls`, `outputs`, `headers`, `forms`, `resolves`,
`connect_tos`, and `inline_routes` tables) plus `TransferSpec`.

- `expand_url_glob`: expands `{a,b}`, `[01-05:step]`, and `[a-c]` while
  preserving IPv6 brackets and backslash escapes (capped at `MAX_GLOB_URLS`).
- `parse_config_file_tokens`: curl `-K / --config` and `~/.wingrc` lexer
  supporting comments, `opt = "value"`, `opt: value`, and bare flags.
- `parse_netrc_for_host` / `lookup_netrc_credentials`: matches `machine` or
  `default` entries and zeroizes the raw file buffer on return.
- `parse_byte_size_spec`: parses `k`/`M`/`G`-suffixed sizes for `--max-filesize`
  and `--limit-rate`.

### Flag Parser & Compatibility Layer (`cli/args.goose`)

Implements `parse_cli_plan` on top of `Lemon4ksan/goose-cli@v0.1.0`
(`cli::Scanner`):

- Multi-transfer `--next` (`-:`), config files (`-K` / `--config`, `-` stdin,
  recursion depth <= 4), and `~/.wingrc` (skipped via `-q` or `WING_NO_RC=1`).
- Curl payload semantics: `-d` / `--data-ascii` strips CR/LF from `@file` and
  defaults to `application/x-www-form-urlencoded`; `--data-binary` preserves
  bytes verbatim; `--data-raw` skips `@` expansion; `--json` defaults to JSON
  headers without overriding explicit `-H`.
- Header ops: `-H "Name:"` removes default headers, `-H "Name;"` sends an empty
  value, `-H @file` loads header lines, `--proxy-header` marks proxy headers.
- Auth, proxy, and network: `-u user[:pass]`, `--basic`, `--digest`,
  `--anyauth`, `-n`/`--netrc`, `--netrc-optional`, `--netrc-file`,
  `-U`/`--proxy-user`, `--connect-to`, `--resolve`, `--interface`,
  `--location-trusted`, `--post301`/`--post302`/`--post303`, `--retry-delay`.
- Engine flags: `--impersonate` (`wing|chrome|firefox|safari|none`),
  `--tlsv1.2`, `--tlsv1.3`, `--tls-backend` (`auto|pure|system`), `--pq-hybrid`,
  `--keylog`, `--crlfile`, `--cert-status`, `--early-data`, `--ktls`,
  `--no-sessionid`, `--no-alpn`, `--https-only`, `--har`, `--hsts`, `--cache`,
  `--no-altsvc`, `--no-quic-race`, `--no-compression-dict`, `--verify-digest`,
  `--strict-decoding`, `--dpop-key`, `--http-sig-key`, `--traceparent`,
  `--request-id`, `--sse`, `--last-event-id`.

`parse_cli_args` delegates to `parse_cli_plan` (with `no_rc_file = true`) and
projects the first transfer into `root struct CliConfig` for compatibility.

### HTTP Client Execution Engine (`cli/client.goose`)

Executes `CliPlan` transfers through `wing_client::Client` with keep-alive,
HTTP/2, HTTP/3, cookies, HSTS, DNS cache, and HTTP cache reuse:

- `execute_cli_plan` / `execute_one_transfer`: supports `-Z` / `--parallel`
  concurrent batching via `client::send_batch` (with `--parallel-max N`).
- `try_streaming_transfer` / `stream_pump_chunks`: streams HTTP/1.1, HTTP/2, and
  HTTP/3 via a persistent `core::SafeFileWriter` (symlink-safe overwrite/append)
  or unbuffered stdout (`-N`), enforcing `--max-filesize` (exit `63`),
  `--limit-rate`, and `ProgressState`.
- Buffered path uses `client::execute_request_with_arena` (`OverflowArena`).
- `map_http_error_to_curl_exit`: maps errors to curl exit codes (`3`, `6`, `7`,
  `22`, `23`, `28`, `35`, `47`, `55`, `56`, `60`, `63`, `77`).

### Realtime SSE & WebSocket (`cli/realtime.goose`)

- `execute_sse_client_cmd`: streams Server-Sent Events via `client::dial_sse`
  and `client::sse_recv_event` with `--last-event-id` support.
- `execute_ws_client_cmd`: connects `ws://` / `wss://` via `client::dial_ws`,
  optionally sends `-d` body, and streams frames through a single
  `core::SafeFileWriter` or stdout.

### Output, `--write-out`, HAR 1.2 & Progress (`cli/output.goose`)

- `format_write_out_ext`: supports `@file` / `@-`, `%%`, `\n\r\t`, `%header{k}`,
  `%{header_json}`, `%{json}` (including `ja4` and `tls_alpn`),
  `%{speed_download}`, `%{speed_upload}`, `%{exitcode}`, `%{errormsg}`,
  `%{remote_port}`, `%{filename_effective}`, `%{urlnum}`, and timing vars.
- `write_har_archive`: writes collected `sess.last_har_json` entries as HAR 1.2.
- `ProgressState`: throttled (>= 100 ms) single-line stderr progress meter when
  stderr is a TTY.
- `extract_content_disposition_filename`: parses RFC 6266 `filename*=` and
  `filename=` through strict percent-decoding and `goose_path` segment checks.

### Terminal Formatting & Help (`cli/term.goose`)

ANSI color helpers, `sanitize_terminal_text` control/Bidi escaping, sensitive
header redaction, grouped `print_help`, verbose wire/timing summary, and server
request logging.

### Programmable Server (`cli/server.goose`, `cli/rules.goose`)

`execute_serve_plan` runs `wing serve` with an unbounded
`root struct ProgrammableServerStage` (`rules: RouteRule[>..]`), scenario DSL
parsing, TLS 1.3 support, and built-in `httpbin` endpoints.
