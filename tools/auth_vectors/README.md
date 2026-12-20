# Authentication and message signature conformance vectors

Standalone offline vector stand for RFC 8725 (JWT BCP), RFC 7520, RFC 7797,
RFC 8037, RFC 9449 (DPoP), RFC 9530 (Digest Fields), and RFC 9421 (HTTP
Message Signatures). The stand uses static JSON vectors and a Goose harness
calling `wing_auth` and `wing_http` directly, with no Docker or network calls.

## Files

- `vectors.json`: single source of truth holding 78 positive and negative
  vectors across four suites (`rfc8725_jwt`, `rfc9449_dpop`, `rfc9530_digest`,
  `rfc9421_signatures`).
- `verify_auth_vectors.goose`: Goose verifier that parses `vectors.json` with
  `json::reader`, executes every vector against real `wing_auth` and `wing_http`
  APIs, prints per-suite counts, and exits non-zero on any parse error or
  mismatch.
- `runner.py`: Python 3.12+ schema validator (with offline SHA-256, SHA-512,
  HMAC-SHA256, and RFC 7638 thumbprint cross-checks) plus build/run wrapper.

## Suite coverage

| Suite | Total | Positive | Negative | Scope |
| :--- | ---: | ---: | ---: | :--- |
| `rfc8725_jwt` | 38 | 10 | 28 | RFC 7520 RS256/HS256, RFC 8037 EdDSA, RFC 7797 `b64:false`, `alg:none`, algorithm confusion, duplicate/malformed headers, `exp`/`nbf` skew bounds, `crit` checks, missing claims, `typ` checks |
| `rfc9449_dpop` | 16 | 2 | 14 | Roundtrip with `ath`/`nonce`/`jkt` and default-port URI normalization, RFC 8037/7638 thumbprint, seed rejection, `typ` checks, embedded private `d`, missing/bad `htm`/`htu`, `iat` bounds, `jti` replay cache |
| `rfc9530_digest` | 14 | 7 | 7 | `sha-256`/`sha-512` structured dict formatting and verification, empty body, dual-algorithm dicts, streaming chunks, mismatch, malformed base64/SFV, unsupported-only algorithm |
| `rfc9421_signatures` | 10 | 2 | 8 | Canonical signature-base and HMAC-SHA256 verification, Ed25519 sign/verify, tampered header/method, wrong key, expiry, duplicate/uppercase/`@signature-params` component rejection |

## Usage

Validate `vectors.json` offline without invoking `goose`:

```bash
python tools/auth_vectors/runner.py --validate-only
```

Compile and execute the Goose verifier against `vectors.json`:

```bash
python tools/auth_vectors/runner.py
```

Compile only (without running):

```bash
python tools/auth_vectors/runner.py --build-only
```

Run the Goose verifier directly after building:

```bash
goose run tools/auth_vectors/verify_auth_vectors.goose
```
