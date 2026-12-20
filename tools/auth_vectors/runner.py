#!/usr/bin/env python3

# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Lemon4ksan

"""Offline schema validator and runner for RFC 8725/DPoP/9421/9530 vectors.

Validates `tools/auth_vectors/vectors.json` (including deterministic SHA-256,
SHA-512, HMAC-SHA256, and RFC 7638 thumbprint cross-checks) and optionally
compiles and executes `tools/auth_vectors/verify_auth_vectors.goose`.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import json
import os
import re
import subprocess
import sys
from pathlib import Path
from typing import Any

ROOT_DIR = Path(__file__).resolve().parent.parent.parent
SUITE_DIR = Path(__file__).resolve().parent
DEFAULT_VECTORS = SUITE_DIR / "vectors.json"
HARNESS_SRC = SUITE_DIR / "verify_auth_vectors.goose"
CACHE_DIR = ROOT_DIR / ".lit" / "cache" / "auth_vectors"
HARNESS_EXE = CACHE_DIR / (
    "verify_auth_vectors.exe" if sys.platform == "win32" else "verify_auth_vectors"
)

EXPECTED_SUITES = (
    "rfc8725_jwt",
    "rfc9449_dpop",
    "rfc9530_digest",
    "rfc9421_signatures",
)
VALID_POLARITIES = {"positive", "negative"}
VALID_JWT_ALGS = {
    "none",
    "HS256",
    "HS384",
    "HS512",
    "EdDSA",
    "ES256",
    "ES384",
    "RS256",
    "RS384",
    "RS512",
    "PS256",
    "PS384",
    "PS512",
}
VALID_JWT_ERRORS = {
    "None",
    "MalformedToken",
    "InvalidBase64",
    "InvalidHeaderJson",
    "InvalidClaimsJson",
    "UnsupportedAlgorithm",
    "AlgorithmMismatch",
    "SignatureInvalid",
    "TokenExpired",
    "TokenNotYetValid",
    "IssuerMismatch",
    "AudienceMismatch",
    "SubjectMismatch",
    "KeyNotFound",
    "CriticalHeaderUnsupported",
    "TypeMismatch",
}
VALID_MODES: dict[str, set[str]] = {
    "rfc8725_jwt": {
        "verify_jwt_hmac",
        "verify_jwt_hmac_sig",
        "verify_jwt_rsa_sig",
        "verify_jwt_eddsa_sig",
        "sign_verify_eddsa",
        "verify_jws_unencoded_hs256",
        "verify_jwt_eddsa",
        "verify_jwt_rsa",
    },
    "rfc9449_dpop": {
        "create_and_verify",
        "verify_jkt",
        "crafted_proof",
        "verify_header",
        "replay_check",
    },
    "rfc9530_digest": {
        "verify_digest",
        "verify_streaming",
    },
    "rfc9421_signatures": {
        "verify_hmac_known",
        "sign_verify_ed25519",
        "build_base",
    },
}
ALLOWED_KEYS: dict[str, set[str]] = {
    "rfc8725_jwt": {
        "id",
        "rfc",
        "mode",
        "polarity",
        "token",
        "secret",
        "expected_alg",
        "expected_issuer",
        "expected_audience",
        "expected_subject",
        "expected_typ",
        "supported_crit",
        "expected_error",
        "alg",
        "key_b64u",
        "signing_input",
        "sig_b64u",
        "n_b64u",
        "e_b64u",
        "seed_b64u",
        "pub_b64u",
        "kid",
        "iss",
        "sub",
        "aud",
        "now_sec",
        "leeway_seconds",
        "exp",
        "flip_sig_bit",
        "expected_ok",
        "require_exp",
        "require_nbf",
    },
    "rfc9449_dpop": {
        "id",
        "rfc",
        "mode",
        "polarity",
        "seed_b64u",
        "pub_b64u",
        "header_json",
        "claims_json",
        "method",
        "uri",
        "expected_method",
        "expected_uri",
        "access_token",
        "nonce",
        "jti",
        "alt_jti",
        "expected_jkt",
        "expected_alg",
        "now_sec",
        "use_seed_as_key",
        "expected_ok",
    },
    "rfc9530_digest": {
        "id",
        "rfc",
        "mode",
        "polarity",
        "alg",
        "body",
        "header_value",
        "chunks",
        "check_format",
        "expected_ok",
    },
    "rfc9421_signatures": {
        "id",
        "rfc",
        "mode",
        "polarity",
        "method",
        "url",
        "content_type",
        "label",
        "key_id",
        "alg",
        "created",
        "expires",
        "components",
        "key",
        "verify_key",
        "seed_b64u",
        "signature_input",
        "signature",
        "expected_sig_base",
        "tamper_content_type",
        "tamper_method",
        "now_sec",
        "expected_ok",
    },
}


def _decode_b64u(val: str) -> bytes:
    if "=" in val:
        raise ValueError(f"unpadded base64url expected, got padding in {val!r}")
    pad = "=" * ((4 - (len(val) % 4)) % 4)
    return base64.urlsafe_b64decode(val + pad)


def _require_str(vec: dict[str, Any], key: str, vid: str) -> str:
    val = vec.get(key)
    if not isinstance(val, str) or not val:
        raise ValueError(f"{vid}: missing or empty string field {key!r}")
    return val


def _require_bool(vec: dict[str, Any], key: str, vid: str) -> bool:
    val = vec.get(key)
    if not isinstance(val, bool):
        raise ValueError(f"{vid}: missing or non-bool field {key!r}")
    return val


def _require_int(vec: dict[str, Any], key: str, vid: str) -> int:
    val = vec.get(key)
    if isinstance(val, bool) or not isinstance(val, int):
        raise ValueError(f"{vid}: missing or non-int field {key!r}")
    return val


def _validate_jwt_vector(vec: dict[str, Any], vid: str) -> None:
    mode = vec["mode"]
    if mode == "verify_jwt_hmac":
        _require_str(vec, "token", vid)
        _require_str(vec, "secret", vid)
        alg = _require_str(vec, "expected_alg", vid)
        err = _require_str(vec, "expected_error", vid)
        _require_int(vec, "now_sec", vid)
        if alg not in VALID_JWT_ALGS:
            raise ValueError(f"{vid}: unknown expected_alg {alg!r}")
        if err not in VALID_JWT_ERRORS:
            raise ValueError(f"{vid}: unknown expected_error {err!r}")
    elif mode == "verify_jwt_hmac_sig":
        if _require_str(vec, "alg", vid) not in VALID_JWT_ALGS:
            raise ValueError(f"{vid}: unknown alg {vec['alg']!r}")
        key = _decode_b64u(_require_str(vec, "key_b64u", vid))
        si = _require_str(vec, "signing_input", vid).encode("ascii")
        sig = _decode_b64u(_require_str(vec, "sig_b64u", vid))
        expected_ok = _require_bool(vec, "expected_ok", vid)
        flip = bool(vec.get("flip_sig_bit", False))
        calc = hmac.new(key, si, hashlib.sha256).digest()
        if flip:
            sig = bytes([sig[0] ^ 0x80]) + sig[1:]
        if hmac.compare_digest(calc, sig) != expected_ok:
            raise ValueError(f"{vid}: HMAC-SHA256 math disagrees with expected_ok={expected_ok}")
    elif mode == "verify_jwt_rsa_sig":
        if _require_str(vec, "alg", vid) not in VALID_JWT_ALGS:
            raise ValueError(f"{vid}: unknown alg {vec['alg']!r}")
        n_raw = _decode_b64u(_require_str(vec, "n_b64u", vid))
        _decode_b64u(_require_str(vec, "e_b64u", vid))
        _require_str(vec, "signing_input", vid)
        sig_raw = _decode_b64u(_require_str(vec, "sig_b64u", vid))
        _require_bool(vec, "expected_ok", vid)
        if len(n_raw) < 256 or len(sig_raw) != len(n_raw):
            raise ValueError(f"{vid}: RSA modulus/signature length mismatch")
    elif mode == "verify_jwt_eddsa_sig":
        pub = _decode_b64u(_require_str(vec, "pub_b64u", vid))
        _require_str(vec, "signing_input", vid)
        sig = _decode_b64u(_require_str(vec, "sig_b64u", vid))
        _require_bool(vec, "expected_ok", vid)
        if len(pub) != 32 or len(sig) != 64:
            raise ValueError(f"{vid}: Ed25519 pub/sig must be 32/64 bytes")
    elif mode == "sign_verify_eddsa":
        seed = _decode_b64u(_require_str(vec, "seed_b64u", vid))
        pub = _decode_b64u(_require_str(vec, "pub_b64u", vid))
        if len(seed) != 32 or len(pub) != 32:
            raise ValueError(f"{vid}: Ed25519 seed/pub must be 32 bytes")
        if _require_str(vec, "expected_error", vid) not in VALID_JWT_ERRORS:
            raise ValueError(f"{vid}: unknown expected_error")
        _require_int(vec, "exp", vid)
        _require_int(vec, "now_sec", vid)
    elif mode == "verify_jws_unencoded_hs256":
        _require_str(vec, "token", vid)
        _decode_b64u(_require_str(vec, "key_b64u", vid))
        _require_bool(vec, "expected_ok", vid)
    elif mode == "verify_jwt_eddsa":
        _require_str(vec, "token", vid)
        if len(_decode_b64u(_require_str(vec, "pub_b64u", vid))) != 32:
            raise ValueError(f"{vid}: Ed25519 public key must be 32 bytes")
        if _require_str(vec, "expected_alg", vid) not in VALID_JWT_ALGS:
            raise ValueError(f"{vid}: unknown expected_alg")
        if _require_str(vec, "expected_error", vid) not in VALID_JWT_ERRORS:
            raise ValueError(f"{vid}: unknown expected_error")
        _require_int(vec, "now_sec", vid)
    elif mode == "verify_jwt_rsa":
        _require_str(vec, "token", vid)
        if len(_decode_b64u(_require_str(vec, "n_b64u", vid))) < 256:
            raise ValueError(f"{vid}: RSA modulus must be >= 256 bytes")
        _decode_b64u(_require_str(vec, "e_b64u", vid))
        if _require_str(vec, "expected_alg", vid) not in VALID_JWT_ALGS:
            raise ValueError(f"{vid}: unknown expected_alg")
        if _require_str(vec, "expected_error", vid) not in VALID_JWT_ERRORS:
            raise ValueError(f"{vid}: unknown expected_error")
        _require_int(vec, "now_sec", vid)


def _validate_dpop_vector(vec: dict[str, Any], vid: str) -> None:
    mode = vec["mode"]
    expected_ok = _require_bool(vec, "expected_ok", vid)
    if mode == "verify_jkt":
        pub_b64u = _require_str(vec, "pub_b64u", vid)
        if len(_decode_b64u(pub_b64u)) != 32:
            raise ValueError(f"{vid}: pub_b64u must decode to 32 bytes")
        exp_jkt = _require_str(vec, "expected_jkt", vid)
        canon = json.dumps(
            {"crv": "Ed25519", "kty": "OKP", "x": pub_b64u},
            separators=(",", ":"),
        ).encode("ascii")
        calc_jkt = base64.urlsafe_b64encode(hashlib.sha256(canon).digest()).rstrip(b"=").decode()
        if (calc_jkt == exp_jkt) != expected_ok:
            raise ValueError(f"{vid}: RFC 7638 thumbprint mismatch: {calc_jkt} vs {exp_jkt}")
    elif mode == "verify_header":
        json.loads(_require_str(vec, "header_json", vid))
        _require_str(vec, "expected_alg", vid)
    elif mode == "crafted_proof":
        if len(_decode_b64u(_require_str(vec, "seed_b64u", vid))) != 32:
            raise ValueError(f"{vid}: seed_b64u must decode to 32 bytes")
        json.loads(_require_str(vec, "header_json", vid))
        json.loads(_require_str(vec, "claims_json", vid))
        _require_str(vec, "expected_method", vid)
        _require_str(vec, "expected_uri", vid)
        _require_int(vec, "now_sec", vid)
    elif mode == "create_and_verify":
        if len(_decode_b64u(_require_str(vec, "seed_b64u", vid))) != 32:
            raise ValueError(f"{vid}: seed_b64u must decode to 32 bytes")
        _require_str(vec, "method", vid)
        _require_str(vec, "uri", vid)
        _require_str(vec, "expected_method", vid)
        _require_str(vec, "expected_uri", vid)
        _require_str(vec, "jti", vid)
        _require_int(vec, "now_sec", vid)
    elif mode == "replay_check":
        if len(_decode_b64u(_require_str(vec, "seed_b64u", vid))) != 32:
            raise ValueError(f"{vid}: seed_b64u must decode to 32 bytes")
        _require_str(vec, "method", vid)
        _require_str(vec, "uri", vid)
        _require_str(vec, "jti", vid)
        _require_str(vec, "alt_jti", vid)
        _require_int(vec, "now_sec", vid)


def _validate_digest_vector(vec: dict[str, Any], vid: str) -> None:
    mode = vec["mode"]
    expected_ok = _require_bool(vec, "expected_ok", vid)
    body = vec.get("body")
    if not isinstance(body, str):
        raise ValueError(f"{vid}: missing string field 'body'")
    hdr = _require_str(vec, "header_value", vid)
    if mode == "verify_digest" and vec.get("check_format"):
        alg = _require_str(vec, "alg", vid)
        h = hashlib.sha256 if alg == "sha-256" else hashlib.sha512
        calc = f"{alg}=:{base64.b64encode(h(body.encode('utf-8')).digest()).decode('ascii')}:"
        if (calc == hdr) != expected_ok:
            raise ValueError(f"{vid}: RFC 9530 header mismatch: {calc!r} vs {hdr!r}")
    elif mode == "verify_streaming":
        chunks = vec.get("chunks")
        if not isinstance(chunks, list) or not all(isinstance(c, str) for c in chunks):
            raise ValueError(f"{vid}: 'chunks' must be a list of strings")
        if "".join(chunks) != body:
            raise ValueError(f"{vid}: joined chunks do not equal body")


def _validate_sig_vector(vec: dict[str, Any], vid: str) -> None:
    mode = vec["mode"]
    expected_ok = _require_bool(vec, "expected_ok", vid)
    _require_str(vec, "method", vid)
    _require_str(vec, "url", vid)
    comps = vec.get("components")
    if not isinstance(comps, list) or not comps or not all(isinstance(c, str) for c in comps):
        raise ValueError(f"{vid}: 'components' must be a non-empty list of strings")
    if mode == "verify_hmac_known":
        sig_key = _require_str(vec, "key", vid).encode("utf-8")
        _require_str(vec, "verify_key", vid)
        sig_base = _require_str(vec, "expected_sig_base", vid).encode("utf-8")
        label = _require_str(vec, "label", vid)
        sig_hdr = _require_str(vec, "signature", vid)
        mac_b64 = base64.b64encode(hmac.new(sig_key, sig_base, hashlib.sha256).digest()).decode()
        expected_hdr = f"{label}=:{mac_b64}:"
        if sig_hdr != expected_hdr:
            raise ValueError(f"{vid}: RFC 9421 signature mismatch: {sig_hdr!r} vs {expected_hdr!r}")
        if (
            not vec.get("tamper_content_type")
            and not vec.get("tamper_method")
            and vec.get("verify_key") == vec.get("key")
            and _require_int(vec, "now_sec", vid) < _require_int(vec, "expires", vid)
            and not expected_ok
        ):
            raise ValueError(f"{vid}: untampered valid vector marked expected_ok=false")
    elif mode == "sign_verify_ed25519":
        if len(_decode_b64u(_require_str(vec, "seed_b64u", vid))) != 32:
            raise ValueError(f"{vid}: seed_b64u must decode to 32 bytes")
        _require_int(vec, "created", vid)
        _require_int(vec, "expires", vid)
        _require_int(vec, "now_sec", vid)


def validate_vectors(path: Path) -> dict[str, tuple[int, int, int]]:
    """Validates `vectors.json` schema and returns {suite: (total, positive, negative)}."""
    doc = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(doc, dict) or doc.get("schema_version") != 1:
        raise ValueError("vectors.json must have schema_version == 1")
    suites = doc.get("suites")
    if not isinstance(suites, dict):
        raise ValueError("vectors.json missing object field 'suites'")
    if tuple(suites.keys()) != EXPECTED_SUITES:
        raise ValueError(f"Expected suites {EXPECTED_SUITES}, got {tuple(suites.keys())}")

    seen_ids: set[str] = set()
    counts: dict[str, tuple[int, int, int]] = {}
    validators = {
        "rfc8725_jwt": _validate_jwt_vector,
        "rfc9449_dpop": _validate_dpop_vector,
        "rfc9530_digest": _validate_digest_vector,
        "rfc9421_signatures": _validate_sig_vector,
    }
    for suite_name in EXPECTED_SUITES:
        entries = suites[suite_name]
        if not isinstance(entries, list) or not entries:
            raise ValueError(f"Suite {suite_name!r} must be a non-empty list")
        pos = 0
        neg = 0
        for entry in entries:
            if not isinstance(entry, dict):
                raise ValueError(f"{suite_name}: vector entry must be an object")
            extra = set(entry.keys()) - ALLOWED_KEYS[suite_name]
            if extra:
                raise ValueError(f"{suite_name}/{entry.get('id')}: unexpected keys {sorted(extra)}")
            vid = _require_str(entry, "id", suite_name)
            if vid in seen_ids:
                raise ValueError(f"Duplicate vector id {vid!r}")
            seen_ids.add(vid)
            _require_str(entry, "rfc", vid)
            mode = _require_str(entry, "mode", vid)
            if mode not in VALID_MODES[suite_name]:
                raise ValueError(f"{vid}: invalid mode {mode!r} for {suite_name}")
            polarity = _require_str(entry, "polarity", vid)
            if polarity not in VALID_POLARITIES:
                raise ValueError(f"{vid}: invalid polarity {polarity!r}")
            if polarity == "positive":
                pos += 1
            else:
                neg += 1
            validators[suite_name](entry, vid)
        counts[suite_name] = (len(entries), pos, neg)
    return counts


def build_harness(force: bool = False) -> Path:
    CACHE_DIR.mkdir(parents=True, exist_ok=True)
    if (
        not force
        and HARNESS_EXE.is_file()
        and HARNESS_EXE.stat().st_mtime >= HARNESS_SRC.stat().st_mtime
    ):
        return HARNESS_EXE
    env = os.environ.copy()
    if sys.platform == "win32" and "GOOSE_CC" not in env:
        gcc_bat = ROOT_DIR / "tools" / "gcc_stack.bat"
        if gcc_bat.is_file():
            env["GOOSE_CC"] = str(gcc_bat)
    cmd = ["goose", "build", "-O2", "-o", str(HARNESS_EXE), str(HARNESS_SRC)]
    res = subprocess.run(cmd, cwd=ROOT_DIR, env=env, capture_output=True, text=True, check=False)
    if res.returncode != 0:
        raise RuntimeError(f"Failed to build {HARNESS_SRC}:\n{res.stdout}\n{res.stderr}")
    return HARNESS_EXE


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--vectors",
        type=Path,
        default=DEFAULT_VECTORS,
        help="Path to vectors JSON corpus (default: tools/auth_vectors/vectors.json).",
    )
    parser.add_argument(
        "--validate-only",
        action="store_true",
        help="Validate vectors.json offline without invoking goose.",
    )
    parser.add_argument(
        "--build-only",
        action="store_true",
        help="Validate vectors.json and compile verify_auth_vectors.goose without executing.",
    )
    parser.add_argument(
        "--rebuild",
        action="store_true",
        help="Force rebuilding the cached verifier binary.",
    )
    args = parser.parse_args()

    counts = validate_vectors(args.vectors)
    total = sum(v[0] for v in counts.values())
    print(f"Schema OK: {args.vectors} ({total} vectors)")
    for suite_name in EXPECTED_SUITES:
        tot, pos, neg = counts[suite_name]
        print(f"  {suite_name}: total={tot} positive={pos} negative={neg}")
    if args.validate_only:
        return 0

    exe = build_harness(force=args.rebuild)
    if args.build_only:
        print(f"Built {exe}")
        return 0

    res = subprocess.run(
        [str(exe), str(args.vectors)],
        cwd=ROOT_DIR,
        capture_output=True,
        text=True,
        check=False,
    )
    if res.stdout:
        print(res.stdout, end="")
    if res.stderr:
        print(res.stderr, end="", file=sys.stderr)
    if res.returncode != 0:
        return res.returncode

    match = re.search(r"^total:\s+passed=(\d+)\s+failed=(\d+)$", res.stdout, flags=re.MULTILINE)
    if not match:
        print("ERR: missing total summary line from verifier output", file=sys.stderr)
        return 1
    passed, failed = int(match.group(1)), int(match.group(2))
    if passed != total or failed != 0:
        print(f"ERR: expected passed={total} failed=0, got passed={passed} failed={failed}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
