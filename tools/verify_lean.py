# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Lemon4ksan

"""Generate or verify Lean 4 models from goose-wing source files using hiss."""

from __future__ import annotations

import argparse
import difflib
import hashlib
import os
import platform
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import urllib.request
import zipfile
from pathlib import Path

HISS_REPO = "Lemon4ksan/hiss"
HISS_VERSION = "v0.5.0"

RELEASE_ASSETS: dict[tuple[str, str], tuple[str, str]] = {
    (
        "Linux",
        "x86_64",
    ): (
        f"hiss-{HISS_VERSION}-linux-x64.tar.gz",
        "74e7e2c4f72bfd80a9e8205104560acd21d40cc9afd731d85e751d79df78c43e",
    ),
    (
        "Darwin",
        "arm64",
    ): (
        f"hiss-{HISS_VERSION}-macos-arm64.tar.gz",
        "0b2c8e848cb780312efa1d26e46f3a22d7c8976b2e18d5f4429c12a46d6ab1b1",
    ),
    (
        "Windows",
        "AMD64",
    ): (
        f"hiss-{HISS_VERSION}-windows-x64.zip",
        "aab03c76f2d2b13aa6adf1356edb60c2de78babd480fb5eea032146e4fbaa46a",
    ),
}

# (source_path, lean_namespace, output_filename, extra_hiss_args)
TARGETS: list[tuple[str, str, str, list[str]]] = [
    (
        "http/headers/chunked_fsm.goose",
        "WingProofs.Gen.ChunkedFsm",
        "ChunkedFsm.lean",
        [
            "--follow-imports",
            "--fn",
            "new_chunk_fsm_decoder,chunk_fsm_reset,record_chunk_fsm_overhead,chunk_fsm_size,chunk_fsm_has_size,fail_chunk_trailer,feed_chunk_hex_char,finish_chunk_ext_lf,feed_chunk_body_full,feed_chunk_body_partial,feed_chunk_body",
        ],
    ),
    (
        "core/time/gcra.goose",
        "WingProofs.Gen.Gcra",
        "Gcra.lean",
        [
            "--follow-imports",
            "--fn",
            "new_gcra_rule,gcra_clamp_drift,gcra_remaining_burst,gcra_eval,gcra_allow,gcra_peek,gcra_penalize",
        ],
    ),
    (
        "h1/wire.goose",
        "WingProofs.Gen.H1Wire",
        "H1Wire.lean",
        [
            "--follow-imports",
            "--fn",
            "is_valid_token,is_valid_field_value,has_bare_cr_or_lf,advance_h1_lws,advance_h1_tchar,scan_chunk_ext_val,is_valid_chunk_ext,verify_chunk_trailing_crlf,reset_response,is_empty_body_status,active_response_body",
        ],
    ),
    (
        "http2/framing.goose",
        "WingProofs.Gen.H2Framing",
        "H2Framing.lean",
        [
            "--follow-imports",
            "--fn",
            "parse_frame_header,validate_frame_header_rules,extract_padded_frame_payload,extract_headers_frame_payload,validate_settings_parameter",
        ],
    ),
    (
        "rfc/h3_quic.goose",
        "WingProofs.Gen.H3Quic",
        "H3Quic.lean",
        [
            "--follow-imports",
            "--fn",
            "is_h3_grease_frame,is_h2_reserved_frame_in_h3,is_allowed_on_control_stream,is_allowed_on_request_stream,is_h2_reserved_setting_in_h3,quic_varint_len,varint_read_2,varint_read_4,varint_read_8,decode_varint_cursor,decode_varint",
        ],
    ),
    (
        "http/headers/lexical.goose",
        "WingProofs.Gen.HttpLexical",
        "HttpLexical.lean",
        [
            "--follow-imports",
            "--fn",
            "swar_to_lower_64,hash_header_name,advance_crlf,scan_header_field_value_swar",
        ],
    ),
    (
        "core/math/arithmetic.goose",
        "WingProofs.Gen.MathArith",
        "MathArith.lean",
        [
            "--follow-imports",
            "--fn",
            "mul_wide_u64,wymum,sat_mask_u32,sat_mask_u64,add_sat_u32,add_sat_u64,sub_sat_u32,sub_sat_u64,mul_sat_u32,mul_sat_u64,shl_sat_u64,add_sat_i64,sub_sat_i64,add_checked_u64,mul_checked_i64,mul_sat_i64,div_rem_u64,safe_euclid_divisor,rem_euclid_i64,div_euclid_i64",
        ],
    ),
    (
        "core/math/ct.goose",
        "WingProofs.Gen.MathCt",
        "MathCt.lean",
        [
            "--follow-imports",
            "--fn",
            "ct_is_zero_u32,ct_is_zero_u64,ct_eq_u32,ct_lt_u32,ct_lt_u64,ct_mask_u32,ct_mask_u64,ct_select_u32,ct_select_u64,ct_min_u64,ct_max_u64,ct_min_i64,ct_max_i64,ct_abs_i64,clamp_i64",
        ],
    ),
    (
        "http3/qpack_codec.goose",
        "WingProofs.Gen.QpackCodec",
        "QpackCodec.lean",
        [
            "--follow-imports",
            "--fn",
            "qpack_decode_int,decode_ric,encode_ric,decode_base,encode_base,validate_qpack_field_val,validate_qpack_field_name",
        ],
    ),
    (
        "quic/flow_control.goose",
        "WingProofs.Gen.QuicFlow",
        "QuicFlow.lean",
        [
            "--follow-imports",
            "--fn",
            "new_flow_control,remaining_conn_credit,update_remote_max_data,check_conn_window_update",
        ],
    ),
    (
        "quic/packet.goose",
        "WingProofs.Gen.QuicPacket",
        "QuicPacket.lean",
        [
            "--follow-imports",
            "--fn",
            "is_client_stream,is_server_stream,is_bidi_stream,is_uni_stream,decode_packet_number_checked,decode_packet_number,can_send,on_bytes_received,on_bytes_sent,validate",
        ],
    ),
    (
        "security/rate_limit_internal.goose",
        "WingProofs.Gen.RateLimitLegacy",
        "RateLimitLegacy.lean",
        [
            "--follow-imports",
            "--fn",
            "clamp_clock_drift,calc_remaining_burst,ceil_ns_to_sec,clamp_edge_max_clients,calc_edge_bucket_cap",
        ],
    ),
    (
        "rfc/h2.goose",
        "WingProofs.Gen.RfcH2",
        "RfcH2.lean",
        [
            "--follow-imports",
            "--fn",
            "validate_stream_id_association,validate_goaway_last_stream_id",
        ],
    ),
    (
        "rfc/http.goose",
        "WingProofs.Gen.RfcHttp",
        "RfcHttp.lean",
        [
            "--follow-imports",
            "--fn",
            "is_empty_body_status,is_redirect_status,is_heuristically_cacheable_status,is_safe_for_early_data,is_valid_dpop_nonce,is_standard_jws_header_param,is_jwt_standard_claim_name,is_grease_token_type",
        ],
    ),
    (
        "rfc/tls.goose",
        "WingProofs.Gen.RfcTls",
        "RfcTls.lean",
        [
            "--follow-imports",
            "--fn",
            "is_valid_ccs_payload,is_known_tls_extension,is_permitted_cert_req_extension,is_forbidden_cert_req_extension,is_forbidden_nst_extension,is_forbidden_ch_extension,is_permitted_sh_extension,is_permitted_hrr_extension,is_permitted_ee_extension,is_forbidden_ee_extension,is_supported_tls13_cipher_suite,tls13_cipher_suite_key_len,tls13_cipher_suite_hash_len,is_valid_compression_algorithm,is_within_decompression_ratio,is_x25519_pq_group,is_post_quantum_group,is_forbidden_tls13_sig_scheme,is_forbidden_cert_signature_algorithm,is_grease_u16",
        ],
    ),
    (
        "rfc/ws.goose",
        "WingProofs.Gen.RfcWs",
        "RfcWs.lean",
        [
            "--follow-imports",
            "--fn",
            "is_ws_control_opcode,is_valid_ws_opcode,is_valid_ws_close_code",
        ],
    ),
    (
        "tls/asn1.goose",
        "WingProofs.Gen.TlsAsn1",
        "TlsAsn1.lean",
        [
            "--follow-imports",
            "--fn",
            "asn1_read_be_u16,asn1_read_be_u24,asn1_read_be_u32,validate_asn1_integer,span_slice,span_from_end",
        ],
    ),
    (
        "core/time/token_bucket.goose",
        "WingProofs.Gen.TokenBucket",
        "TokenBucket.lean",
        [
            "--follow-imports",
            "--fn",
            "token_bucket_refill,token_bucket_consume",
        ],
    ),
    (
        "core/url/ip.goose",
        "WingProofs.Gen.UrlIp",
        "UrlIp.lean",
        [
            "--follow-imports",
            "--fn",
            "is_valid_ipv4_format,strip_ipv6_brackets,is_scoped_ipv6_for_zone_id,validate_zone_id,parse_ipv4_decimal_octet,parse_ipv6_hex_piece,is_ipv4_mapped_v6,normalize_ip_for_match,normalize_cidr_for_match,ip_addr_equals,match_cidr_prefix_bits,cidr_contains_ip,cidr_contains_cidr,validate_http_host_port,is_valid_http_host_regname",
        ],
    ),
    (
        "core/crypto/base64.goose",
        "WingProofs.Gen.WingBase64",
        "WingBase64.lean",
        [
            "--follow-imports",
            "--fn",
            "base64_encode_common_sextet,base64_decode_sextet,base64_unpadded_len,is_valid_base64_padded_common,base64url_val,is_valid_padded_base64url,is_valid_base64url,base64_val,is_valid_base64",
        ],
    ),
    (
        "core/math/bits.goose",
        "WingProofs.Gen.WingBits",
        "WingBits.lean",
        [
            "--follow-imports",
            "--fn",
            "rotl32,rotr32,rotl64,rotr64,is_pow2_u64,next_pow2_u64,read_le_u16,read_le_u24,read_le_u32,read_le_u64,read_be_u16,read_be_u24,read_be_u32,read_be_u64,write_le_u16,write_le_u32,write_le_u64,swar_eq_mask,swar_has_zero_byte,swar_has_byte,swar_has_ctl_or_del",
        ],
    ),
    (
        "core/compress/checksum.goose",
        "WingProofs.Gen.WingChecksum",
        "WingChecksum.lean",
        [
            "--follow-imports",
            "--fn",
            "xxh64_rotl,xxh64_round,xxh64_merge_round,xxh64_avalanche,xxh64,xxh64_digest_32",
        ],
    ),
    (
        "core/bytes/parse.goose",
        "WingProofs.Gen.WingParse",
        "WingParse.lean",
        [
            "--follow-imports",
            "--fn",
            "hex_digit_to_val,parse_dec_bounded,parse_u64_dec,parse_i64_dec,parse_u32_dec,parse_i32_dec",
        ],
    ),
    (
        "core/bytes/utf8.goose",
        "WingProofs.Gen.WingUtf8",
        "WingUtf8.lean",
        [
            "--follow-imports",
            "--fn",
            "is_pure_ascii,find_crlf,skip_utf8_dfa_ascii_run,validate_utf8,decode_utf8,decode_last_utf8,decode_utf8_lossy,decode_last_utf8_lossy",
        ],
    ),
    (
        "wire/budget.goose",
        "WingProofs.Gen.WireBudget",
        "WireBudget.lean",
        [
            "--follow-imports",
            "--fn",
            "is_budget_within_envelope,h1_connection_ram_budget,h2_connection_ram_budget,h3_connection_ram_budget,tls_connection_ram_budget,dns_packet_ram_budget,verify_ingress_budget_bounds",
        ],
    ),
    (
        "wire/h1.goose",
        "WingProofs.Gen.WireH1",
        "WireH1.lean",
        [
            "--follow-imports",
            "--fn",
            "is_valid_h1_request_target,is_valid_h1_host_value,h1_request_framing_valid,h1_response_framing_valid,is_valid_h1_reason_phrase,scan_h1_wire_field_name,has_bare_cr_or_lf",
        ],
    ),
]


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _exe_name() -> str:
    return "hiss.exe" if os.name == "nt" else "hiss"


def _download_hiss(cache_dir: Path) -> Path:
    system = platform.system()
    machine = platform.machine()
    key = (system, machine)
    if key == ("Linux", "amd64"):
        key = ("Linux", "x86_64")
    elif key == ("Windows", "x86_64"):
        key = ("Windows", "AMD64")
    if key not in RELEASE_ASSETS:
        raise RuntimeError(
            f"No prebuilt hiss release asset for {system}/{machine}; set HISS_BIN instead."
        )
    asset_name, expected_sha = RELEASE_ASSETS[key]
    version_dir = cache_dir / HISS_VERSION
    exe_path = version_dir / _exe_name()
    stamp_path = version_dir / ".sha256"
    if (
        exe_path.is_file()
        and stamp_path.is_file()
        and stamp_path.read_text(encoding="utf-8").strip() == expected_sha
    ):
        return exe_path

    url = f"https://github.com/{HISS_REPO}/releases/download/{HISS_VERSION}/{asset_name}"
    version_dir.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory() as tmp:
        archive_path = Path(tmp) / asset_name
        print(f"Downloading {url}...")
        urllib.request.urlretrieve(url, archive_path)
        actual_sha = _sha256_file(archive_path)
        if actual_sha != expected_sha:
            raise RuntimeError(
                f"SHA-256 mismatch for {asset_name}: expected {expected_sha}, got {actual_sha}"
            )
        exe = _exe_name()
        extracted: Path | None = None
        if asset_name.endswith(".zip"):
            with zipfile.ZipFile(archive_path) as zf:
                for info in zf.infolist():
                    if Path(info.filename).name == exe and not info.is_dir():
                        with zf.open(info) as src, exe_path.open("wb") as dst:
                            shutil.copyfileobj(src, dst)
                        extracted = exe_path
                        break
        else:
            with tarfile.open(archive_path, "r:gz") as tf:
                for member in tf.getmembers():
                    if member.isfile() and Path(member.name).name == exe:
                        src = tf.extractfile(member)
                        if src is None:
                            continue
                        with src, exe_path.open("wb") as dst:
                            shutil.copyfileobj(src, dst)
                        extracted = exe_path
                        break
        if extracted is None:
            raise RuntimeError(f"Could not find {exe} inside {asset_name}")
    if os.name != "nt":
        exe_path.chmod(exe_path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    stamp_path.write_text(expected_sha + "\n", encoding="utf-8")
    return exe_path


def _hiss_version_matches(exe: Path) -> bool:
    expected = HISS_VERSION.lstrip("v")
    try:
        res = subprocess.run(
            [str(exe), "--version"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=10,
        )
    except (OSError, subprocess.SubprocessError):
        return False
    if res.returncode != 0:
        return False
    combined = f"{res.stdout}\n{res.stderr}"
    return bool(re.search(rf"(?:^|\s)v?{re.escape(expected)}(?:\s|$)", combined))


def find_hiss_bin(repo_root: Path, explicit: str | None) -> Path:
    if explicit:
        p = Path(explicit)
        if not p.is_file():
            raise FileNotFoundError(f"--hiss-bin points to missing file: {p}")
        return p

    env_bin = os.environ.get("HISS_BIN")
    if env_bin:
        p = Path(env_bin)
        if not p.is_file():
            raise FileNotFoundError(f"HISS_BIN points to missing file: {p}")
        return p

    local_bin = repo_root / "bin" / _exe_name()
    if local_bin.is_file() and _hiss_version_matches(local_bin):
        return local_bin

    on_path = shutil.which(_exe_name())
    if on_path:
        path_bin = Path(on_path)
        if _hiss_version_matches(path_bin):
            return path_bin

    cache_root = Path(os.environ.get("HISS_CACHE_DIR", repo_root / "lean" / ".lake" / "hiss-bin"))
    return _download_hiss(cache_root)


def run_target(
    hiss_bin: Path,
    repo_root: Path,
    rel_src: str,
    namespace: str,
    out_path: Path,
    extra_args: list[str],
) -> None:
    cmd = [
        str(hiss_bin),
        "lean",
        rel_src,
        "--namespace",
        namespace,
        "--strict",
        "-o",
        str(out_path.resolve()),
    ]
    if "--follow-imports" in extra_args:
        cmd.extend(["--root", "."])
    cmd.extend(extra_args)
    res = subprocess.run(
        cmd,
        cwd=repo_root,
        capture_output=True,
        text=True,
        encoding="utf-8",
    )
    if res.returncode != 0:
        raise RuntimeError(
            f"hiss failed for {rel_src} (exit {res.returncode}):\n{res.stderr.strip()}"
        )


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Translate verified goose-wing kernels to Lean 4 models with hiss"
    )
    parser.add_argument(
        "--hiss-bin",
        default=None,
        help="Path to the hiss CLI binary (overrides HISS_BIN, bin/, PATH, release download)",
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="Fail if generated Lean files differ from committed files",
    )
    args = parser.parse_args()

    repo_root = Path(__file__).resolve().parent.parent
    hiss_bin = find_hiss_bin(repo_root, args.hiss_bin)
    gen_dir = repo_root / "lean" / "WingProofs" / "Gen"
    gen_dir.mkdir(parents=True, exist_ok=True)
    expected_names = {out_name for _, _, out_name, _ in TARGETS}

    if args.check:
        mismatches = 0
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            for rel_src, ns, out_name, extra in TARGETS:
                expected_path = gen_dir / out_name
                actual_path = tmp_dir / out_name
                run_target(hiss_bin, repo_root, rel_src, ns, actual_path, extra)
                if not expected_path.is_file():
                    print(f"MISSING GENERATED: {expected_path.relative_to(repo_root)}")
                    mismatches += 1
                    continue
                exp_bytes = expected_path.read_bytes()
                act_bytes = actual_path.read_bytes()
                if exp_bytes != act_bytes:
                    diff = difflib.unified_diff(
                        exp_bytes.decode("utf-8", errors="replace").splitlines(keepends=True),
                        act_bytes.decode("utf-8", errors="replace").splitlines(keepends=True),
                        fromfile=str(expected_path.relative_to(repo_root)),
                        tofile=f"generated/{out_name}",
                    )
                    sys.stdout.writelines(diff)
                    mismatches += 1
            for existing in sorted(gen_dir.glob("*.lean")):
                if existing.name not in expected_names:
                    print(f"STALE GENERATED: {existing.relative_to(repo_root)}")
                    mismatches += 1
        return 1 if mismatches else 0

    for rel_src, ns, out_name, extra in TARGETS:
        out_path = gen_dir / out_name
        run_target(hiss_bin, repo_root, rel_src, ns, out_path, extra)
        print(f"Generated {out_path.relative_to(repo_root)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
