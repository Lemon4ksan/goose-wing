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
    (
        "auth/acme_wire.goose",
        "WingProofs.Gen.AuthAcme",
        "AuthAcme.lean",
        [
            "--fn",
            "parse_acme_order_status,parse_acme_challenge_status,parse_acme_authz_status,mark_acme_key_seen",
        ],
    ),
    (
        "auth/digest_internal.goose",
        "WingProofs.Gen.AuthDigest",
        "AuthDigest.lean",
        [
            "--fn",
            "try_mark_digest_param,digest_param_status_from_bool",
        ],
    ),
    (
        "auth/dpop_leaf_internal.goose",
        "WingProofs.Gen.AuthDpop",
        "AuthDpop.lean",
        [
            "--fn",
            "dpop_ec_curve_coord_len,is_asymmetric_dpop_alg,dpop_rsa_alg_bits",
        ],
    ),
    (
        "auth/jwe.goose",
        "WingProofs.Gen.AuthJwe",
        "AuthJwe.lean",
        [
            "--fn",
            "jwe_enc_key_len",
        ],
    ),
    (
        "auth/jwt_core.goose",
        "WingProofs.Gen.AuthJwt",
        "AuthJwt.lean",
        [
            "--follow-imports",
            "--fn",
            "parse_jwt_alg,split_jwt_parts,validate_jwt_expiration,validate_jwt_not_before,verify_jwt_algorithm",
        ],
    ),
    (
        "core/time/airbrake.goose",
        "WingProofs.Gen.CoreAirbrake",
        "CoreAirbrake.lean",
        [
            "--follow-imports",
            "--fn",
            "airbrake_reset,airbrake_arm_header,airbrake_disarm_header,airbrake_header_expired,airbrake_note_cont,airbrake_note_empty",
        ],
    ),
    (
        "core/bytes/case.goose",
        "WingProofs.Gen.CoreBytesCase",
        "CoreBytesCase.lean",
        [
            "--fn",
            "is_ascii_lower,is_ascii_alpha,is_ascii_digit,is_ascii_alphanumeric,is_ascii_hexdigit,is_ascii_vchar,is_ascii_printable,is_tchar,is_uri_unreserved,to_lower_ascii_byte,swar_to_lower_64,swar_to_upper_64,to_lower_ascii",
        ],
    ),
    (
        "core/bytes/json.goose",
        "WingProofs.Gen.CoreBytesJson",
        "CoreBytesJson.lean",
        [
            "--fn",
            "is_json_plain_string,json_short_escape_seq,encode_utf8_scalar_bytes,pack_hex4_u32,combine_utf16_surrogates,map_json_short_escape",
        ],
    ),
    (
        "core/bytes/trim.goose",
        "WingProofs.Gen.CoreBytesTrim",
        "CoreBytesTrim.lean",
        [
            "--fn",
            "is_lws,is_ascii_space,trim_lws_start,trim_lws_end,trim_lws,trim_ascii_space_start,trim_ascii_space_end,trim_ascii_space,trim_start_byte,trim_end_byte,trim_byte",
        ],
    ),
    (
        "core/compress/brotli.goose",
        "WingProofs.Gen.CoreCompressBrotli",
        "CoreCompressBrotli.lean",
        [
            "--fn",
            "bit_reverse_8,decode_cmd_code,push_brotli_dist_ring,compute_brotli_literal_context,resolve_literal_htree_idx,update_brotli_prev_bytes",
        ],
    ),
    (
        "core/compress/deflate.goose",
        "WingProofs.Gen.CoreCompressDeflate",
        "CoreCompressDeflate.lean",
        [
            "--fn",
            "reverse_bits_u32,length_code_index,dist_code_index,validate_incomplete_distance_codes",
        ],
    ),
    (
        "core/compress/zstd.goose",
        "WingProofs.Gen.CoreCompressZstd",
        "CoreCompressZstd.lean",
        [
            "--fn",
            "zstd_high_bit,decode_zstd_window_descriptor,lit_len_to_code,match_len_to_code,offset_to_code,is_valid_windowed_match",
        ],
    ),
    (
        "core/crypto/ct.goose",
        "WingProofs.Gen.CoreCryptoCt",
        "CoreCryptoCt.lean",
        [
            "--fn",
            "ct_is_zero_bit",
        ],
    ),
    (
        "core/crypto/ecdsa.goose",
        "WingProofs.Gen.CoreCryptoEcdsa",
        "CoreCryptoEcdsa.lean",
        [
            "--fn",
            "u256_cmp,limbs_sub,limbs_add_inplace,u384_cmp",
        ],
    ),
    (
        "core/crypto/rsa.goose",
        "WingProofs.Gen.CoreCryptoRsa",
        "CoreCryptoRsa.lean",
        [
            "--fn",
            "rsa_be_cmp,rsa_exp_is_nonzero_bit,is_valid_rsa_public_exponent,parse_der_tlv_header,parse_der_positive_int,parse_rsa_public_key_der",
        ],
    ),
    (
        "core/io/cork.goose",
        "WingProofs.Gen.CoreIoCork",
        "CoreIoCork.lean",
        [
            "--fn",
            "new_cork_buffer,cork_pending,cork_available,cork_is_empty,cork_is_full,cork_as_slice,cork_reset,clear,resize",
        ],
    ),
    (
        "core/io/cursor.goose",
        "WingProofs.Gen.CoreIoCursor",
        "CoreIoCursor.lean",
        [
            "--fn",
            "cursor_from,cursor_len,make_bit_reader,read_bits,builder_init,put_u8,put_u16,put_u24,put_u32,put_bytes",
        ],
    ),
    (
        "core/io/page_ring.goose",
        "WingProofs.Gen.CoreIoPageRing",
        "CoreIoPageRing.lean",
        [
            "--fn",
            "page_ring_available,page_ring_oldest_offset,page_ring_clear,ring_advance_cursor",
        ],
    ),
    (
        "core/io/ring.goose",
        "WingProofs.Gen.CoreIoRing",
        "CoreIoRing.lean",
        [
            "--follow-imports",
            "--fn",
            "new_ring_buffer,len,cap,available,is_empty,is_full,clear,read_slices,commit_written,contiguous_readable",
        ],
    ),
    (
        "core/io/molt.goose",
        "WingProofs.Gen.CoreMolt",
        "CoreMolt.lean",
        [
            "--fn",
            "molt_next_gen,molt_next_gen_u16,molt_has_op,molt_set_op,molt_clear_op,molt_mask_pending,molt_begin_drain_mask,molt_can_reclaim_mask,molt_arm,molt_begin_op,molt_cancel_op_bit,molt_begin_drain,molt_finish_op,molt_can_reclaim,molt_reclaim",
        ],
    ),
    (
        "core/math/flat_index.goose",
        "WingProofs.Gen.CoreMathFlatIndex",
        "CoreMathFlatIndex.lean",
        [
            "--follow-imports",
            "--fn",
            "flat_index_hash_u64,flat_index_clear,swar_tag_byte,swar_match_byte,swar_match_empty,swar_match_free,swar_slices_valid",
        ],
    ),
    (
        "core/time/duration.goose",
        "WingProofs.Gen.CoreTimeDuration",
        "CoreTimeDuration.lean",
        [
            "--follow-imports",
            "--fn",
            "nanos,as_nanos,as_micros,as_millis,as_secs,abs,is_zero,is_negative,compare,round",
        ],
    ),
    (
        "core/url/idna.goose",
        "WingProofs.Gen.CoreUrlIdna",
        "CoreUrlIdna.lean",
        [
            "--fn",
            "punycode_adapt,has_valid_punycode_hyphens,uts46_is_label_separator,punycode_find_next_min_cp,punycode_base36_digit,is_valid_punycode_basic_prefix,punycode_decode_delta,is_valid_decoded_non_ascii_scalar",
        ],
    ),
    (
        "fingerprint/akamai_internal.goose",
        "WingProofs.Gen.FpAkamai",
        "FpAkamai.lean",
        [
            "--fn",
            "format_akamai_pseudo_headers,pseudo_header_bit,has_all_four_pseudo_headers",
        ],
    ),
    (
        "fingerprint/profile.goose",
        "WingProofs.Gen.FpProfile",
        "FpProfile.lean",
        [
            "--fn",
            "is_allowed_tls_cipher,grease_u16_from_nibble",
        ],
    ),
    (
        "net/driver/af_xdp.goose",
        "WingProofs.Gen.NetAfXdp",
        "NetAfXdp.lean",
        [
            "--fn",
            "xsk_is_loopback_fd,xsk_validate_umem_span,xsk_validate_fill_offset,new_af_xdp_socket",
        ],
    ),
    (
        "net/tunnel_internal.goose",
        "WingProofs.Gen.NetTunnel",
        "NetTunnel.lean",
        [
            "--fn",
            "has_invalid_header_value_byte,is_valid_unbracketed_host,is_valid_connect_reason_phrase,has_ctrl_or_space_bytes,is_valid_socks_domain,is_forbidden_connect_udp_host_byte,host_mask_for_rem_bits,has_zero_host_bits,is_valid_ip_range,is_all_zero_ip_bytes",
        ],
    ),
    (
        "net/driver/uring.goose",
        "WingProofs.Gen.NetUring",
        "NetUring.lean",
        [
            "--fn",
            "uring_prep_send,uring_prep_recv,uring_prep_accept,uring_prep_cancel,uring_prep_accept_multishot,uring_prep_sqe_recv_multishot,uring_prep_recvmsg,uring_prep_poll_add,uring_prep_poll_remove,is_valid_pbuf_ring_entries,uring_buf_ring_recycle,extract_uring_cqe_buffer_id,is_terminal_uring_cqe",
        ],
    ),
    (
        "security/csrf.goose",
        "WingProofs.Gen.SecurityCsrf",
        "SecurityCsrf.lean",
        [
            "--fn",
            "is_nonzero_csrf_mask",
        ],
    ),
    (
        "security/policy_internal.goose",
        "WingProofs.Gen.SecurityPolicy",
        "SecurityPolicy.lean",
        [
            "--fn",
            "is_private_ipv4_octets,is_private_ipv4_4octets,pack_flexible_ipv4_octets,ipv6_octs_all_zero,is_ipv4_mapped_octs,is_siit_translated_octs,is_private_or_reserved_ipv6_octets,is_invalid_ipv4_octet_state,is_cloud_metadata_or_reserved_ipv4_4octets,is_aws_ipv6_imds_octs,is_cloud_metadata_or_reserved_ipv6_octets",
        ],
    ),
    (
        "security/privacypass_internal.goose",
        "WingProofs.Gen.SecurityPrivacyPass",
        "SecurityPrivacyPass.lean",
        [
            "--fn",
            "is_valid_quoted_pair_byte,is_valid_qdtext_byte,is_all_zero_bytes",
        ],
    ),
    (
        "security/ssrf.goose",
        "WingProofs.Gen.SecuritySsrf",
        "SecuritySsrf.lean",
        [
            "--fn",
            "new_ssrf_guard_policy,is_dangerous_service_port,is_reserved_ipv4_octets,is_ipv4_mapped_v6_octets,octets_all_zero,is_reserved_ipv6_octets,is_forbidden_proxy_port,is_udp_amplification_port",
        ],
    ),
    (
        "server/pool.goose",
        "WingProofs.Gen.ServerPool",
        "ServerPool.lean",
        [
            "--fn",
            "new_sync_head_release,mark_head_released,new_inline_handler_future,complete_inline_future,new_connection_timer,notify_request_start,notify_request_end,is_connection_tick_due",
        ],
    ),
    (
        "tls/handshake_internal.goose",
        "WingProofs.Gen.TlsHandshakeFsm",
        "TlsHandshakeFsm.lean",
        [
            "--follow-imports",
            "--fn",
            "client_wait_pre_transition,client_wait_cert_cr_transition,client_wait_cert_or_cv_transition,client_wait_post_transition,server_wait_initial_transition,server_wait_cert_step,server_wait_cv_step,server_wait_done_transition,has_consecutive_dots,is_sni_digit_or_dot,is_ip_literal_or_invalid,is_valid_sni_ldh_labels,validate_sni_host_bytes,is_http11_name,select_alpn_result,is_tls_grease_u16",
        ],
    ),
    (
        "tls/handshake_wire_internal.goose",
        "WingProofs.Gen.TlsHandshakeWire",
        "TlsHandshakeWire.lean",
        [
            "--fn",
            "validate_hrr_count,validate_hrr_cipher_suite,validate_server_early_data_cipher",
        ],
    ),
    (
        "tls/key_schedule.goose",
        "WingProofs.Gen.TlsKeySchedule",
        "TlsKeySchedule.lean",
        [
            "--fn",
            "strike_register_rotate,truncate_client_hello_for_binder,validate_psk_identities_and_binders_count",
        ],
    ),
    (
        "tls/pki_nc_san_internal.goose",
        "WingProofs.Gen.TlsPkiNc",
        "TlsPkiNc.lean",
        [
            "--fn",
            "x509_check_mask_byte,x509_is_ipv4_literal,x509_is_dn_unsupported_string_tag",
        ],
    ),
    (
        "tls/record.goose",
        "WingProofs.Gen.TlsRecord",
        "TlsRecord.lean",
        [
            "--fn",
            "slice_get_u8,slice_read_u8,slice_get_bytes,slice_get_u8_length_prefixed,increment_record_seq_num,ct_compare_tag16,validate_change_cipher_spec_record,quic_extract_hp_sample",
        ],
    ),
    (
        "tls/record_internal.goose",
        "WingProofs.Gen.TlsRecordInternal",
        "TlsRecordInternal.lean",
        [
            "--fn",
            "tls_be_u16_head,tls_be_u24_head,tls_be_u32_head,quic_crypto_offset_delta",
        ],
    ),
    (
        "tls/x509_san.goose",
        "WingProofs.Gen.TlsX509San",
        "TlsX509San.lean",
        [
            "--fn",
            "x509_strip_trailing_dot,match_ip_name_constraint",
        ],
    ),
    (
        "net/proxy_protocol_internal.goose",
        "WingProofs.Gen.NetProxyProtocol",
        "NetProxyProtocol.lean",
        [
            "--follow-imports",
            "--fn",
            "validate_proxy_v2_preamble,parse_proxy_v2_command,parse_proxy_v2_family_transport,pp2_is_zero_4,pp2_is_zero_16,pp2_is_ipv4_mapped_16,calc_proxy_v2_sub_tlv_len",
        ],
    ),
    (
        "net/pool_internal.goose",
        "WingProofs.Gen.NetPoolInternal",
        "NetPoolInternal.lean",
        [
            "--follow-imports",
            "--fn",
            "is_epoll_rdhup_signaled,is_pool_key_overflowed,pool_scheme_to_u64,is_all_numeric_dot_host,is_origin_group_unused,retry_after_sec_to_ms_sat",
        ],
    ),
    (
        "net/poller_internal.goose",
        "WingProofs.Gen.NetPoller",
        "NetPoller.lean",
        [
            "--follow-imports",
            "--fn",
            "poll_flags_to_interest,interest_to_epoll_flags,interest_to_uring_poll_mask,next_poller_reg_gen,poller_uring_user_data,is_coarse_timeout_expired,map_uring_revents_to_poll_flags,map_kevent_to_poll_flags,uring_events_to_poll_mask,uring_poll_mask_to_events",
        ],
    ),
    (
        "net/io_host_internal.goose",
        "WingProofs.Gen.NetIoHost",
        "NetIoHost.lean",
        [
            "--follow-imports",
            "--fn",
            "io_error_from_errno,io_error_from_uring_res,next_link_gen,host_uring_tag,host_rio_rx_offset,host_rio_tx_offset,desired_poll_mask,host_slot_has_inflight_ops",
        ],
    ),
    (
        "net/goose_io.goose",
        "WingProofs.Gen.NetGooseIo",
        "NetGooseIo.lean",
        [
            "--follow-imports",
            "--fn",
            "is_valid,is_listener,is_empty,failed,next_slot_gen,connect_failure_from_errno",
        ],
    ),
    (
        "net/accel.goose",
        "WingProofs.Gen.NetAccel",
        "NetAccel.lean",
        [
            "--follow-imports",
            "--fn",
            "next_reactor_slot_gen,reactor_slot_inflight_any,uring_tx_buf_span,reactor_accel_slot_token,reactor_accel_match_token,reactor_accel_match_any_token",
        ],
    ),
    (
        "net/retry.goose",
        "WingProofs.Gen.NetRetry",
        "NetRetry.lean",
        [
            "--follow-imports",
            "--fn",
            "new_backoff_config,uniform_random,new_host_circuit_breaker,new_adaptive_retry_budget,record_primary_request,allow_retry_budget",
        ],
    ),
    (
        "net/isolation.goose",
        "WingProofs.Gen.NetIsolation",
        "NetIsolation.lean",
        [
            "--follow-imports",
            "--fn",
            "network_anonymization_key_equals,has_invalid_partition_key_byte,network_isolation_key_equals,empty_network_isolation_key",
        ],
    ),
    (
        "client/acme.goose",
        "WingProofs.Gen.ClientAcme",
        "ClientAcme.lean",
        [
            "--follow-imports",
            "--fn",
            "is_valid_replay_nonce,order_reached_poll_target,is_pollable_order_status",
        ],
    ),
    (
        "client/replay_guard.goose",
        "WingProofs.Gen.ClientReplayGuard",
        "ClientReplayGuard.lean",
        [
            "--follow-imports",
            "--fn",
            "evaluate_early_data_request,evaluate_early_data_response",
        ],
    ),
    (
        "client/internal.goose",
        "WingProofs.Gen.ClientRedirect",
        "ClientRedirect.lean",
        [
            "--follow-imports",
            "--fn",
            "redirect_error_to_string,should_drop_referrer,is_origin_only_referrer,is_redirect_rewritten_payload_header",
        ],
    ),
    (
        "client/stream.goose",
        "WingProofs.Gen.ClientStream",
        "ClientStream.lean",
        [
            "--follow-imports",
            "--fn",
            "is_complete,has_error,client_window_on_ingress,client_window_can_receive,client_window_on_consume,reset_abort",
        ],
    ),
    (
        "server/router_internal.goose",
        "WingProofs.Gen.ServerRouter",
        "ServerRouter.lean",
        [
            "--follow-imports",
            "--fn",
            "pso_mask_to_srv_ingress,pso_mask_to_srv_egress,srv_masks_to_pso_mask,is_empty_root_node,has_valid_route_braces,is_dot_dot_segment,checked_route_u16_add,is_valid_route_pct_triplet,is_valid_canonical_path_component,is_already_canonical_route_path",
        ],
    ),
    (
        "server/internal.goose",
        "WingProofs.Gen.ServerInternal",
        "ServerInternal.lean",
        [
            "--follow-imports",
            "--fn",
            "classify_cache_age,advance_high_water_mark,is_valid_slot,soa_free_decode_l1,soa_table_columns_aligned",
        ],
    ),
    (
        "server/pipeline_internal.goose",
        "WingProofs.Gen.ServerPipeline",
        "ServerPipeline.lean",
        [
            "--follow-imports",
            "--fn",
            "csrf_target_scheme,cors_short_circuit_outcome",
        ],
    ),
    (
        "server/pipeline_ingress_internal.goose",
        "WingProofs.Gen.ServerPipelineIngress",
        "ServerPipelineIngress.lean",
        [
            "--follow-imports",
            "--fn",
            "is_valid_forwarded_port,has_custom_forwarding_header,is_canonical_ipv4_fast,resolve_auth_wall_ns",
        ],
    ),
    (
        "server/packed_router.goose",
        "WingProofs.Gen.ServerPackedRouter",
        "ServerPackedRouter.lean",
        [
            "--follow-imports",
            "--fn",
            "make_packed_meta,add_u16_len,calc_packed_catchall_span",
        ],
    ),
    (
        "server/stream_internal.goose",
        "WingProofs.Gen.ServerStream",
        "ServerStream.lean",
        [
            "--follow-imports",
            "--fn",
            "cork_flush_error_code,h3_max_data_payload_for_credit,calc_window_threshold",
        ],
    ),
    (
        "server/reply.goose",
        "WingProofs.Gen.ServerReply",
        "ServerReply.lean",
        [
            "--follow-imports",
            "--fn",
            "is_safe_redirect_location",
        ],
    ),
    (
        "tls/handshake.goose",
        "WingProofs.Gen.TlsHandshake",
        "TlsHandshake.lean",
        [
            "--follow-imports",
            "--fn",
            "validate_client_handshake_transition,is_hello_retry_request,validate_server_random_downgrade,parse_key_update",
        ],
    ),
    (
        "tls/ech_internal.goose",
        "WingProofs.Gen.TlsEch",
        "TlsEch.lean",
        [
            "--follow-imports",
            "--fn",
            "is_valid_dns_char,is_ipv4_numeric_label,validate_ech_dns_label,validate_ech_public_name_bytes,is_supported_ech_cipher,ech_config_allows_cipher,calc_ech_padding_len",
        ],
    ),
    (
        "tls/pki_crl_internal.goose",
        "WingProofs.Gen.TlsPkiCrl",
        "TlsPkiCrl.lean",
        [
            "--follow-imports",
            "--fn",
            "validate_crl_serial_length,crl_validate_temporal,crl_serials_equal_canonical",
        ],
    ),
    (
        "tls/pki_ocsp_internal.goose",
        "WingProofs.Gen.TlsPkiOcsp",
        "TlsPkiOcsp.lean",
        [
            "--follow-imports",
            "--fn",
            "x509_validate_ocsp_temporal",
        ],
    ),
    (
        "tls/internal.goose",
        "WingProofs.Gen.TlsInternal",
        "TlsInternal.lean",
        [
            "--follow-imports",
            "--fn",
            "parse_2digit,validate_time_fields,civil_to_epoch_seconds,pack_sct_timestamp_ms,pss_expected_salt_len,is_valid_rsa_pubkey_min_bits,pem_is_ws,pem_is_label_char,pem_is_valid_label",
        ],
    ),
    (
        "tls/sct.goose",
        "WingProofs.Gen.TlsSct",
        "TlsSct.lean",
        [
            "--follow-imports",
            "--fn",
            "sct_entry_wire_len,ct_quorum_satisfied",
        ],
    ),
    (
        "tls/x509_chain_internal.goose",
        "WingProofs.Gen.TlsX509Chain",
        "TlsX509Chain.lean",
        [
            "--follow-imports",
            "--fn",
            "validate_chain_cert_validity,x509_validate_anchor_validity",
        ],
    ),
    (
        "auth/pkce.goose",
        "WingProofs.Gen.AuthPkce",
        "AuthPkce.lean",
        [
            "--follow-imports",
            "--fn",
            "is_valid_code_verifier",
        ],
    ),
    (
        "auth/oauth_internal.goose",
        "WingProofs.Gen.AuthOauth",
        "AuthOauth.lean",
        [
            "--follow-imports",
            "--fn",
            "is_acme_base64url_chars,is_valid_acme_thumbprint,is_valid_acme_challenge_slot,mark_device_auth_key_seen,is_uri_unreserved_bytes,mark_introspection_key_seen",
        ],
    ),
    (
        "auth/device_grant.goose",
        "WingProofs.Gen.AuthDeviceGrant",
        "AuthDeviceGrant.lean",
        [
            "--follow-imports",
            "--fn",
            "step_device_poll_interval,parse_device_poll_error",
        ],
    ),
    (
        "auth/jwk_internal.goose",
        "WingProofs.Gen.AuthJwk",
        "AuthJwk.lean",
        [
            "--follow-imports",
            "--fn",
            "jwk_key_type_to_string,parse_jwk_key_type,classify_jwk_key_op",
        ],
    ),
    (
        "auth/jwt_internal.goose",
        "WingProofs.Gen.AuthJwtInternal",
        "AuthJwtInternal.lean",
        [
            "--follow-imports",
            "--fn",
            "max_jwt_header_json_len,max_jwt_claims_json_len,jwt_fits_stack_4096",
        ],
    ),
    (
        "auth/internal.goose",
        "WingProofs.Gen.AuthInternal",
        "AuthInternal.lean",
        [
            "--follow-imports",
            "--fn",
            "jwt_alg_to_string,hmac_min_key_len,is_valid_quoted_digest_byte,is_digest_token_delim,has_nonzero_byte_32",
        ],
    ),
    (
        "security/fetch_policy_internal.goose",
        "WingProofs.Gen.SecurityFetchPolicy",
        "SecurityFetchPolicy.lean",
        [
            "--follow-imports",
            "--fn",
            "is_valid_sf_param_key,is_valid_sf_quoted_val,is_valid_sf_bool,is_valid_sf_token,is_valid_sf_binary,is_valid_origin_port,strip_default_origin_port",
        ],
    ),
    (
        "security/crypto_jar.goose",
        "WingProofs.Gen.SecurityCryptoJar",
        "SecurityCryptoJar.lean",
        [
            "--follow-imports",
            "--fn",
            "active_key,set_active_key_id,find_key,needs_rotation,new_private_jar,new_signed_jar",
        ],
    ),
    (
        "core/crypto/blake3.goose",
        "WingProofs.Gen.CoreCryptoBlake3",
        "CoreCryptoBlake3.lean",
        [
            "--follow-imports",
            "--fn",
            "blake3_permute,blake3_first_8,blake3_new_chunk_state,blake3_chunk_len,blake3_chunk_start_flag,blake3_parent_output,blake3_new_internal,blake3_hasher_new",
        ],
    ),
    (
        "core/time/calendar.goose",
        "WingProofs.Gen.CoreTimeCalendar",
        "CoreTimeCalendar.lean",
        [
            "--follow-imports",
            "--fn",
            "is_leap_year,days_in_month",
        ],
    ),
    (
        "core/time/time.goose",
        "WingProofs.Gen.CoreTimeTime",
        "CoreTimeTime.lean",
        [
            "--follow-imports",
            "--fn",
            "unix,is_zero,compare,before,after,utc,tz_offset",
        ],
    ),
    (
        "core/io/types.goose",
        "WingProofs.Gen.CoreIoTypes",
        "CoreIoTypes.lean",
        [
            "--follow-imports",
            "--fn",
            "io_link_is_valid,io_link_slot,io_link_gen,io_link_owner,wake_token_is_valid",
        ],
    ),
    (
        "core/math/random.goose",
        "WingProofs.Gen.CoreMathRandom",
        "CoreMathRandom.lean",
        [
            "--follow-imports",
            "--fn",
            "splitmix64,new_wyrand,next_u64,next_u32,fast_range_biased_u64",
        ],
    ),
    (
        "core/bytes/split.goose",
        "WingProofs.Gen.CoreBytesSplit",
        "CoreBytesSplit.lean",
        [
            "--follow-imports",
            "--fn",
            "make_byte_tokenizer,token_rest,find_unquoted_byte,split_once_unquoted_byte",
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
