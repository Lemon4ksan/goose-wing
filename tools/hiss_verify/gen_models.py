#!/usr/bin/env python3

# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Lemon4ksan

"""Generate Lean 4 models in tools/hiss_verify/lean/WingModels/ using hiss."""

from __future__ import annotations

import argparse
import os
import subprocess
from pathlib import Path

# Each entry: (source_relpath, lean_namespace, output_filename, extra_hiss_args)
MODELS: list[tuple[str, str, str, list[str]]] = [
    (
        "core/io/molt.goose",
        "WingModels.CoreMolt",
        "CoreMolt.lean",
        [
            "--fn",
            "molt_next_gen,molt_next_gen_u16,molt_has_op,molt_set_op,molt_clear_op,"
            "molt_mask_pending,molt_can_reclaim_mask,molt_arm,molt_begin_op,"
            "molt_cancel_op_bit,molt_begin_drain,molt_finish_op,molt_can_reclaim,molt_reclaim",
        ],
    ),
    (
        "core/time/airbrake.goose",
        "WingModels.CoreAirbrake",
        "CoreAirbrake.lean",
        [
            "--follow-imports",
            "--root",
            "core",
            "--fn",
            "airbrake_reset,airbrake_arm_header,airbrake_disarm_header,"
            "airbrake_header_expired,airbrake_note_cont,airbrake_note_empty",
        ],
    ),
    (
        "core/time/gcra.goose",
        "WingModels.CoreGcra",
        "CoreGcra.lean",
        [
            "--follow-imports",
            "--root",
            "core",
            "--fn",
            "new_gcra_rule,gcra_remaining_burst",
        ],
    ),
    (
        "core/math/arithmetic.goose",
        "WingModels.CoreArithmetic",
        "CoreArithmetic.lean",
        [
            "--follow-imports",
            "--root",
            "core",
            "--fn",
            "mul_wide_u64,wymum,sat_mask_u32,sat_mask_u64,add_sat_u32,add_sat_u64,"
            "sub_sat_u32,sub_sat_u64,mul_sat_u32,mul_sat_u64,shl_sat_u64,"
            "add_sat_i64,sub_sat_i64,add_checked_u64,mul_checked_i64,mul_sat_i64,"
            "div_rem_u64,safe_euclid_divisor,rem_euclid_i64,div_euclid_i64,"
            "ct_is_zero_u32,ct_is_zero_u64,ct_lt_u32,ct_lt_u64,ct_select_u64,ct_abs_i64",
        ],
    ),
    (
        "core/math/bits.goose",
        "WingModels.CoreBits",
        "CoreBits.lean",
        [
            "--follow-imports",
            "--root",
            "core",
            "--fn",
            "rotl32,rotr32,rotl64,rotr64,is_pow2_u64,next_pow2_u64,"
            "read_le_u16,read_le_u24,read_le_u32,read_le_u64,"
            "read_be_u16,read_be_u24,read_be_u32,read_be_u64,"
            "swar_eq_mask,swar_has_zero_byte,swar_has_byte,swar_has_ctl_or_del",
        ],
    ),
    (
        "core/bytes/case.goose",
        "WingModels.CoreBytesCase",
        "CoreBytesCase.lean",
        [
            "--follow-imports",
            "--root",
            "core",
            "--fn",
            "is_ascii_lower,is_ascii_alpha,is_ascii_digit,is_ascii_alphanumeric,"
            "is_ascii_hexdigit,is_ascii_vchar,is_ascii_printable,is_tchar,"
            "is_uri_unreserved,to_lower_ascii_byte,swar_to_lower_64,swar_to_upper_64,"
            "eq_ascii_fold,starts_with_fold,ends_with_fold,index_of_fold,"
            "contains_fold,to_lower_ascii,read_le_u64",
        ],
    ),
    (
        "core/bytes/parse.goose",
        "WingModels.CoreBytesParse",
        "CoreBytesParse.lean",
        [
            "--follow-imports",
            "--root",
            "core",
            "--fn",
            "hex_digit_to_val,parse_dec_bounded,parse_u64_dec,parse_i64_dec,"
            "parse_u32_dec,parse_i32_dec",
        ],
    ),
    (
        "spar/quill.goose",
        "WingModels.SparQuill",
        "SparQuill.lean",
        [
            "--follow-imports",
            "--root",
            "spar",
            "--fn",
            "is_forbidden_authority_byte,is_valid_authority,quill_scratch_append",
        ],
    ),
    (
        "spar/hpack.goose",
        "WingModels.SparHpack",
        "SparHpack.lean",
        [
            "--follow-imports",
            "--root",
            "spar",
            "--fn",
            "hpack_decode_int,hpack_encode_int,hpack_record_pseudo,"
            "hpack_check_mandatory_pseudos,hpack_find_static,hpack_is_volatile,"
            "hpack_bit_set,hpack_bit_get",
        ],
    ),
    (
        "spar/effect.goose",
        "WingModels.SparEffect",
        "SparEffect.lean",
        [
            "--follow-imports",
            "--root",
            "spar",
            "--fn",
            "is_fatal_proto_err,proto_err_to_h2_code,proto_err_to_http_status",
        ],
    ),
    (
        "rfc/h3_quic.goose",
        "WingModels.RfcH3Quic",
        "RfcH3Quic.lean",
        [
            "--fn",
            "is_h3_grease_frame,is_h2_reserved_frame_in_h3,is_allowed_on_control_stream,"
            "is_allowed_on_request_stream,is_h2_reserved_setting_in_h3,quic_varint_len,"
            "varint_read_2,varint_read_4,varint_read_8,decode_varint_cursor,decode_varint",
        ],
    ),
    (
        "rfc/h2.goose",
        "WingModels.RfcH2",
        "RfcH2.lean",
        [
            "--fn",
            "validate_stream_id_association,validate_goaway_last_stream_id",
        ],
    ),
    (
        "rfc/tls.goose",
        "WingModels.RfcTls",
        "RfcTls.lean",
        [
            "--fn",
            "is_valid_ccs_payload,is_known_tls_extension,is_permitted_cert_req_extension,"
            "is_forbidden_cert_req_extension,is_forbidden_nst_extension,is_forbidden_ch_extension,"
            "is_permitted_sh_extension,is_permitted_hrr_extension,is_permitted_ee_extension,"
            "is_forbidden_ee_extension,is_supported_tls13_cipher_suite,tls13_cipher_suite_key_len,"
            "tls13_cipher_suite_hash_len,is_valid_compression_algorithm,"
            "is_within_decompression_ratio,is_x25519_pq_group,is_post_quantum_group,"
            "is_forbidden_tls13_sig_scheme,is_forbidden_cert_signature_algorithm,is_grease_u16",
        ],
    ),
    (
        "wire/budget.goose",
        "WingModels.WireBudget",
        "WireBudget.lean",
        [
            "--fn",
            "h1_connection_ram_budget,h2_connection_ram_budget,h3_connection_ram_budget,"
            "tls_connection_ram_budget,dns_packet_ram_budget,is_budget_within_envelope",
        ],
    ),
    (
        "wire/h1.goose",
        "WingModels.WireH1",
        "WireH1.lean",
        [
            "--fn",
            "is_valid_h1_request_target,is_valid_h1_host_value,"
            "is_valid_h1_reason_phrase,has_bare_cr_or_lf",
        ],
    ),
    (
        "wire/hpack.goose",
        "WingModels.WireHpack",
        "WireHpack.lean",
        [
            "--fn",
            "hpack_prefix_mask,decode_hpack_int_multibyte,hpack_decode_int,"
            "is_forbidden_h2_trailer_field,make_h2_response_pseudo",
        ],
    ),
    (
        "quic/internal.goose",
        "WingModels.QuicInternal",
        "QuicInternal.lean",
        [
            "--fn",
            "int_cbrt,path_amplification_limit,calc_unspent_credit,"
            "calc_window_renewal_threshold,calc_safe_accumulate_bytes,"
            "is_within_limit,validate_recv_final_size",
        ],
    ),
    (
        "quic/conn_internal.goose",
        "WingModels.QuicConnInternal",
        "QuicConnInternal.lean",
        [
            "--fn",
            "calc_amplification_limit,is_within_amplification_budget,calc_encoded_ack_delay",
        ],
    ),
    (
        "quic/packet.goose",
        "WingModels.QuicPacket",
        "QuicPacket.lean",
        [
            "--fn",
            "is_client_stream,is_server_stream,is_bidi_stream,is_uni_stream",
        ],
    ),
    (
        "security/ssrf.goose",
        "WingModels.SecuritySsrf",
        "SecuritySsrf.lean",
        [
            "--fn",
            "octets_all_zero,is_forbidden_proxy_port,is_udp_amplification_port",
        ],
    ),
    (
        "security/policy_internal.goose",
        "WingModels.SecurityPolicy",
        "SecurityPolicy.lean",
        [
            "--fn",
            "is_private_ipv4_octets,is_private_ipv4_4octets,ipv6_octs_all_zero,"
            "is_invalid_ipv4_octet_state,is_cloud_metadata_or_reserved_ipv4_4octets",
        ],
    ),
    (
        "http/cache/freshness.goose",
        "WingModels.HttpFreshness",
        "HttpFreshness.lean",
        [
            "--fn",
            "new_cache_timestamps,with_monotonic",
        ],
    ),
    (
        "auth/dpop_leaf_internal.goose",
        "WingModels.AuthDpop",
        "AuthDpop.lean",
        [
            "--fn",
            "dpop_ec_curve_coord_len,is_asymmetric_dpop_alg,dpop_rsa_alg_bits",
        ],
    ),
    (
        "auth/jwe.goose",
        "WingModels.AuthJwe",
        "AuthJwe.lean",
        [
            "--fn",
            "jwe_enc_key_len",
        ],
    ),
    (
        "tls/handshake_internal.goose",
        "WingModels.TlsHandshake",
        "TlsHandshake.lean",
        [
            "--fn",
            "has_consecutive_dots,is_tls_grease_u16",
        ],
    ),
    (
        "tls/pki_slot_internal.goose",
        "WingModels.TlsPkiSlot",
        "TlsPkiSlot.lean",
        [
            "--fn",
            "pki_next_generation",
        ],
    ),
    (
        "tls/record.goose",
        "WingModels.TlsRecord",
        "TlsRecord.lean",
        [
            "--fn",
            "increment_record_seq_num,validate_change_cipher_spec_record,quic_extract_hp_sample",
        ],
    ),
    (
        "h1/wire.goose",
        "WingModels.H1Wire",
        "H1Wire.lean",
        [
            "--fn",
            "is_valid_field_value,has_bare_cr_or_lf,verify_chunk_trailing_crlf,is_empty_body_status",
        ],
    ),
    (
        "http2/hpack_internal.goose",
        "WingModels.Http2Hpack",
        "Http2Hpack.lean",
        [
            "--fn",
            "is_forbidden_authority_byte,is_forbidden_path_byte",
        ],
    ),
    (
        "http3/connection.goose",
        "WingModels.Http3Conn",
        "Http3Conn.lean",
        [
            "--fn",
            "is_valid_h3_response_status",
        ],
    ),
    (
        "http3/server_session.goose",
        "WingModels.Http3Session",
        "Http3Session.lean",
        [
            "--fn",
            "varint_encoded_len",
        ],
    ),
    (
        "http3/qpack_internal.goose",
        "WingModels.Http3Qpack",
        "Http3Qpack.lean",
        [
            "--fn",
            "resolve_qpack_dyn_abs",
        ],
    ),
    (
        "dns/internal.goose",
        "WingModels.DnsInternal",
        "DnsInternal.lean",
        [
            "--fn",
            "read_dns_u16,read_dns_u32,validate_svc_params_framing,is_valid_wire_label",
        ],
    ),
    (
        "fingerprint/profile.goose",
        "WingModels.FpProfile",
        "FpProfile.lean",
        [
            "--fn",
            "is_allowed_tls_cipher,grease_u16_from_nibble",
        ],
    ),
    (
        "fingerprint/akamai_internal.goose",
        "WingModels.FpAkamai",
        "FpAkamai.lean",
        [
            "--fn",
            "pseudo_header_bit,has_all_four_pseudo_headers",
        ],
    ),
    (
        "net/driver/uring.goose",
        "WingModels.NetUring",
        "NetUring.lean",
        [
            "--fn",
            "is_valid_pbuf_ring_entries,extract_uring_cqe_buffer_id",
        ],
    ),
    (
        "net/driver/af_xdp.goose",
        "WingModels.NetAfXdp",
        "NetAfXdp.lean",
        [
            "--fn",
            "xsk_validate_umem_span,xsk_validate_fill_offset",
        ],
    ),
    (
        "net/tunnel_internal.goose",
        "WingModels.NetTunnel",
        "NetTunnel.lean",
        [
            "--fn",
            "host_mask_for_rem_bits,has_zero_host_bits,"
            "is_forbidden_connect_udp_host_byte,has_invalid_header_value_byte",
        ],
    ),
    (
        "realtime/websocket.goose",
        "WingModels.RealtimeWs",
        "RealtimeWs.lean",
        [
            "--fn",
            "is_ws_masking_valid",
        ],
    ),
    (
        "proxy/headers_internal.goose",
        "WingModels.ProxyHeaders",
        "ProxyHeaders.lean",
        [
            "--fn",
            "is_standard_h2_request_pseudo",
        ],
    ),
    (
        "proxy/internal.goose",
        "WingModels.ProxyInternal",
        "ProxyInternal.lean",
        [
            "--fn",
            "gcd_positive_i32",
        ],
    ),
    (
        "cookie/limits.goose",
        "WingModels.CookieLimits",
        "CookieLimits.lean",
        [
            "--fn",
            "has_prohibited_ctl",
        ],
    ),
]


def default_hiss_bin() -> str:
    env_bin = os.environ.get("HISS_BIN")
    if env_bin:
        return env_bin
    win_bin = Path(r"C:\dev\tools\bin\hiss.exe")
    if win_bin.is_file():
        return str(win_bin)
    return "hiss"


def main() -> int:
    parser = argparse.ArgumentParser(description="Generate Lean models from goose-wing using hiss.")
    parser.add_argument("--hiss", default=default_hiss_bin(), help="Path to hiss binary.")
    parser.add_argument(
        "--repo-root",
        default=str(Path(__file__).resolve().parents[2]),
        help="Path to goose-wing repository root.",
    )
    parser.add_argument(
        "--out-dir",
        default="",
        help="Output directory for WingModels/*.lean.",
    )
    args = parser.parse_args()

    repo_root = Path(args.repo_root).resolve()
    out_dir = (
        Path(args.out_dir).resolve()
        if args.out_dir
        else repo_root / "tools" / "hiss_verify" / "lean" / "WingModels"
    )
    out_dir.mkdir(parents=True, exist_ok=True)

    failed = 0
    for rel_src, ns, out_name, extra in MODELS:
        src_path = repo_root / rel_src
        out_path = out_dir / out_name
        cmd = [
            args.hiss,
            "lean",
            str(src_path),
            "--namespace",
            ns,
            "--strict",
            "-o",
            str(out_path),
        ]
        # Resolve --root relative to repo_root when present.
        i = 0
        while i < len(extra):
            if extra[i] == "--root" and i + 1 < len(extra):
                cmd.extend(["--root", str((repo_root / extra[i + 1]).resolve())])
                i += 2
            else:
                cmd.append(extra[i])
                i += 1
        res = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8")
        if res.returncode != 0:
            print(f"[FAIL] {out_name} <- {rel_src} (rc={res.returncode})")
            if res.stdout.strip():
                print("  stdout:", res.stdout.strip())
            if res.stderr.strip():
                print("  stderr:", res.stderr.strip())
            failed += 1
        else:
            print(f"[OK]   {out_name} <- {rel_src} ({out_path.stat().st_size} B)")

    print(f"\nGenerated {len(MODELS) - failed}/{len(MODELS)} models into {out_dir}")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
