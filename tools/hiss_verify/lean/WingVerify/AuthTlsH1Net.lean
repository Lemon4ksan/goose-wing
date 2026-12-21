-- SPDX-License-Identifier: Apache-2.0
-- Copyright (c) 2026 Lemon4ksan

-- Formal proofs across 11 additional goose-wing packages:
-- auth, tls, h1, http2, http3, dns, fingerprint, net, realtime, proxy, cookie.
-- Pure kernel proofs (zero bv_decide / native axioms).
import WingModels.AuthDpop
import WingModels.AuthJwe
import WingModels.TlsHandshake
import WingModels.TlsPkiSlot
import WingModels.TlsRecord
import WingModels.RfcTls
import WingModels.H1Wire
import WingModels.Http2Hpack
import WingModels.SparQuill
import WingModels.Http3Conn
import WingModels.Http3Session
import WingModels.RfcH3Quic
import WingModels.Http3Qpack
import WingModels.DnsInternal
import WingModels.FpProfile
import WingModels.FpAkamai
import WingModels.NetUring
import WingModels.NetAfXdp
import WingModels.NetTunnel
import WingModels.RealtimeWs
import WingModels.ProxyHeaders
import WingModels.ProxyInternal
import WingModels.CookieLimits
import Std.Do

namespace WingVerify.AuthTlsH1Net

open Hiss

-- ---- auth/: DPoP & JWE -----------------------------------------------------

theorem dpop_rsa_alg_implies_asymmetric (alg : Array UInt8)
    (h : (WingModels.AuthDpop.dpop_rsa_alg_bits alg).2.2 = true) :
    WingModels.AuthDpop.is_asymmetric_dpop_alg alg = true := by
  unfold WingModels.AuthDpop.dpop_rsa_alg_bits at h
  unfold WingModels.AuthDpop.is_asymmetric_dpop_alg
  dsimp only [Id.run, pure, Pure.pure] at *
  by_cases h1 : alg = #[82, 83, 50, 53, 54]
  · simp [h1]
  · by_cases h2 : alg = #[82, 83, 51, 56, 52]
    · simp [h2]
    · by_cases h3 : alg = #[82, 83, 53, 49, 50]
      · simp [h3]
      · by_cases h4 : alg = #[80, 83, 50, 53, 54]
        · simp [h4]
        · by_cases h5 : alg = #[80, 83, 51, 56, 52]
          · simp [h5]
          · by_cases h6 : alg = #[80, 83, 53, 49, 50]
            · simp [h6]
            · simp [h1, h2, h3, h4, h5, h6] at h

#guard WingModels.AuthDpop.dpop_ec_curve_coord_len #[80, 45, 50, 53, 54] == 32 -- P-256
#guard WingModels.AuthDpop.dpop_ec_curve_coord_len #[80, 45, 51, 56, 52] == 48 -- P-384
#guard WingModels.AuthDpop.dpop_ec_curve_coord_len #[80, 45, 53, 50, 49] == 66 -- P-521
#guard WingModels.AuthJwe.jwe_enc_key_len #[65, 49, 50, 56, 71, 67, 77] == 16 -- A128GCM
#guard WingModels.AuthJwe.jwe_enc_key_len #[65, 50, 53, 54, 71, 67, 77] == 32 -- A256GCM

theorem jwe_enc_key_len_valid_values (enc : Array UInt8) :
    WingModels.AuthJwe.jwe_enc_key_len enc = 0 ∨
    WingModels.AuthJwe.jwe_enc_key_len enc = 16 ∨
    WingModels.AuthJwe.jwe_enc_key_len enc = 32 := by
  unfold WingModels.AuthJwe.jwe_enc_key_len
  dsimp only [Id.run, pure, Pure.pure]
  by_cases h1 : enc = #[65, 49, 50, 56, 71, 67, 77]
  · simp [h1]
  · by_cases h2 : enc = #[65, 50, 53, 54, 71, 67, 77]
    · simp [h2]
    · simp [h1, h2]

-- ---- tls/: GREASE parity, PKI generation, record seq_num, CCS --------------

theorem tls_grease_parity (v : UInt16) :
    WingModels.TlsHandshake.is_tls_grease_u16 v = WingModels.RfcTls.is_grease_u16 v := by
  rfl

theorem pki_next_generation_nonzero_and_bounded (cur : UInt32) :
    WingModels.TlsPkiSlot.pki_next_generation cur ≠ 0 ∧
    WingModels.TlsPkiSlot.pki_next_generation cur < 0xFFFFFFFF := by
  unfold WingModels.TlsPkiSlot.pki_next_generation
  dsimp only [Id.run, pure, Pure.pure]
  by_cases h : cur ≥ 0xFFFFFFFE
  · simp only [h, ↓reduceIte]; decide
  · have hlt : cur < 0xFFFFFFFE := UInt32.not_le.mp h
    have hlt_n : cur.toNat < 0xFFFFFFFE := UInt32.lt_iff_toNat_lt.mp hlt
    simp only [h, ↓reduceIte]
    have hadd : (cur + 1).toNat = cur.toNat + 1 := by
      rw [UInt32.toNat_add, show (1 : UInt32).toNat = 1 from rfl, Nat.mod_eq_of_lt (by omega)]
    constructor
    · intro hz
      have := congrArg UInt32.toNat hz
      rw [hadd] at this; change cur.toNat + 1 = 0 at this; omega
    · exact UInt32.lt_iff_toNat_lt.mpr (by rw [hadd]; change cur.toNat + 1 < 0xFFFFFFFF; omega)

theorem increment_record_seq_num_no_wrap (seq : UInt64) :
    let (ok, nxt) := WingModels.TlsRecord.increment_record_seq_num seq
    (ok = true ↔ seq < 0xFFFFFFFFFFFFFFFF) ∧
    (ok = true → nxt = seq + 1 ∧ nxt > seq) := by
  unfold WingModels.TlsRecord.increment_record_seq_num
  dsimp only [Id.run, pure, Pure.pure]
  have hm : (0xFFFFFFFFFFFFFFFF : UInt64).toNat = 2 ^ 64 - 1 := by decide
  by_cases hge : seq ≥ 0xFFFFFFFFFFFFFFFF
  · have hmax : seq = 0xFFFFFFFFFFFFFFFF :=
      UInt64.le_antisymm (UInt64.le_iff_toNat_le.mpr (by
        have hs : seq.toNat < 2 ^ 64 := seq.toBitVec.isLt
        omega)) hge
    subst hmax
    simp
  · have hlt : seq < 0xFFFFFFFFFFFFFFFF := UInt64.not_le.mp hge
    have hlt_n := UInt64.lt_iff_toNat_lt.mp hlt
    have hadd : (seq + 1).toNat = seq.toNat + 1 := by
      rw [UInt64.toNat_add, show (1 : UInt64).toNat = 1 from rfl, Nat.mod_eq_of_lt (by omega)]
    simp only [hge, ↓reduceIte, hlt, true_and, forall_const]
    exact UInt64.lt_iff_toNat_lt.mpr (by omega)

theorem validate_ccs_accepts_only_one_byte_01 (p : Array UInt8) (hsz_lt : p.size < 2 ^ 63) :
    WingModels.TlsRecord.validate_change_cipher_spec_record p =
      .ok WingModels.TlsRecord.Alert.CloseNotify ↔ p = #[0x01] := by
  constructor
  · intro h
    unfold WingModels.TlsRecord.validate_change_cipher_spec_record at h
    by_cases hlen : Hiss.len p = 1
    · have hsz : p.size = 1 := by
        have ht := congrArg Int64.toInt hlen
        have h1 : (1 : Int64).toInt = 1 := by decide
        rw [h1, Hiss.len, int64_toInt_ofNat_lt hsz_lt] at ht
        omega
      have hget : Hiss.get p 0 = .ok p[0] :=
        Hiss.get_of_bounds p 0 (by decide) (by change 0 < p.size; omega)
      simp only [hlen, bne_self_eq_false, Bool.false_eq_true, ↓reduceIte, hget,
        bind, Except.bind, pure, Except.pure] at h
      by_cases h0 : p[0] = 0x01
      · apply Array.ext_getElem?
        intro i
        cases i with
        | zero => simp [hsz, h0]
        | succ k => simp [hsz]
      · simp [h0] at h
    · have hne : (Hiss.len p != 1) = true := bne_iff_ne.mpr hlen
      simp [hne, pure, Except.pure] at h
  · rintro rfl; decide

-- ---- h1/ + net/ + cookie/: 3-way RFC 9110 §5.5 field value byte parity -----

private theorem u8_forall_fin (p : UInt8 → Bool)
    (h : ∀ hi : Fin 16, ∀ lo : Fin 16, p (UInt8.ofNat (hi.val * 16 + lo.val)) = true)
    (b : UInt8) : p b = true := by
  have hlt : b.toNat < 256 := b.toBitVec.isLt
  have hb : UInt8.ofNat ((b.toNat / 16) * 16 + b.toNat % 16) = b := by
    apply UInt8.eq_of_toBitVec_eq; apply BitVec.eq_of_toNat_eq
    change ((b.toNat / 16) * 16 + b.toNat % 16) % 256 = b.toNat
    rw [show (b.toNat / 16) * 16 + b.toNat % 16 = b.toNat by omega, Nat.mod_eq_of_lt hlt]
  rw [← hb]; exact h ⟨b.toNat / 16, by omega⟩ ⟨b.toNat % 16, by omega⟩

theorem h1_net_field_value_byte_parity (b : UInt8) :
    (((b == 9) || ((b >= 0x20) && (b <= 0x7E))) || (b >= 0x80)) =
      !(((b < 0x20) && (b != 9)) || (b == 0x7F)) := by
  have hb : b.toNat < 256 := b.toBitVec.isLt
  have c20 : (0x20 : UInt8).toNat = 32 := rfl
  have c80 : (0x80 : UInt8).toNat = 128 := rfl
  by_cases c1 : b.toNat = 9
  · have : b = 9 := UInt8.eq_of_toBitVec_eq (BitVec.eq_of_toNat_eq c1); subst this; decide
  · by_cases c2 : b.toNat = 0x7F
    · have : b = 0x7F := UInt8.eq_of_toBitVec_eq (BitVec.eq_of_toNat_eq c2); subst this; decide
    · have hne9 : b ≠ 9 := fun h => c1 (by rw [h]; rfl)
      have hne7f : b ≠ 0x7F := fun h => c2 (by rw [h]; rfl)
      by_cases c3 : b.toNat < 0x20
      · have hlt : b < 0x20 := UInt8.lt_iff_toNat_lt.mpr c3
        have hnge : ¬(b ≥ 0x20) := UInt8.not_le.mpr hlt
        have hnge80 : ¬(b ≥ 0x80) := UInt8.not_le.mpr (UInt8.lt_iff_toNat_lt.mpr (by omega))
        simp [beq_eq_false_iff_ne.mpr hne9, bne_iff_ne.mpr hne9,
          beq_eq_false_iff_ne.mpr hne7f, hlt, hnge, hnge80]
      · have hge20 : b ≥ 0x20 := UInt8.le_iff_toNat_le.mpr (by omega)
        by_cases c4 : b.toNat ≤ 0x7E
        · have hle : b ≤ 0x7E := UInt8.le_iff_toNat_le.mpr c4
          simp [hge20, hle, hne7f, UInt8.not_lt.mpr hge20]
        · have hge80 : b ≥ 0x80 := UInt8.le_iff_toNat_le.mpr (by omega)
          simp [hge80, hne7f, UInt8.not_lt.mpr hge20]

theorem net_cookie_ctl_byte_parity (b : UInt8) :
    (((b < 0x20) && (b != 9)) || (b == 0x7F)) =
      (((b <= 0x08) || ((b >= 0x0A) && (b <= 0x1F))) || (b == 0x7F)) := by
  have hb : b.toNat < 256 := b.toBitVec.isLt
  have c08 : (8 : UInt8).toNat = 8 := rfl
  have c0a : (0x0A : UInt8).toNat = 10 := rfl
  have c1f : (0x1F : UInt8).toNat = 31 := rfl
  have c20 : (0x20 : UInt8).toNat = 32 := rfl
  by_cases c1 : b.toNat = 9
  · have : b = 9 := UInt8.eq_of_toBitVec_eq (BitVec.eq_of_toNat_eq c1); subst this; decide
  · have hne9 : b ≠ 9 := fun h => c1 (by rw [h]; rfl)
    by_cases c2 : b.toNat ≤ 8
    · have hle8 : b ≤ 8 := UInt8.le_iff_toNat_le.mpr c2
      have hlt20 : b < 0x20 := UInt8.lt_iff_toNat_lt.mpr (by omega)
      simp [hle8, hlt20, hne9]
    · by_cases c3 : b.toNat ≤ 0x1F
      · have hge0a : b ≥ 0x0A := UInt8.le_iff_toNat_le.mpr (by omega)
        have hle1f : b ≤ 0x1F := UInt8.le_iff_toNat_le.mpr c3
        have hlt20 : b < 0x20 := UInt8.lt_iff_toNat_lt.mpr (by omega)
        simp [hge0a, hle1f, hlt20, hne9]
      · have hge20 : b ≥ 0x20 := UInt8.le_iff_toNat_le.mpr (by omega)
        have hgt8 : ¬(b ≤ 8) := UInt8.not_le.mpr (UInt8.lt_iff_toNat_lt.mpr (by omega))
        have hgt1f : ¬(b ≤ 0x1F) := UInt8.not_le.mpr (UInt8.lt_iff_toNat_lt.mpr (by omega))
        simp [UInt8.not_lt.mpr hge20, hgt8, hgt1f]

theorem h1_empty_body_status_exact (code : UInt16) :
    WingModels.H1Wire.is_empty_body_status code = true ↔
      (100 ≤ code ∧ code < 200) ∨ code = 204 ∨ code = 304 := by
  unfold WingModels.H1Wire.is_empty_body_status
  dsimp only [Id.run, pure, Pure.pure]
  simp only [Bool.or_eq_true, Bool.and_eq_true, decide_eq_true_eq, beq_iff_eq, or_assoc]

#guard WingModels.H1Wire.has_bare_cr_or_lf #[13] == .ok true
#guard WingModels.H1Wire.has_bare_cr_or_lf #[10] == .ok true
#guard WingModels.H1Wire.has_bare_cr_or_lf #[13, 10] == .ok false
#guard WingModels.H1Wire.verify_chunk_trailing_crlf #[97, 98, 13, 10] 2 == .ok .Complete
#guard WingModels.H1Wire.verify_chunk_trailing_crlf #[97, 98, 13, 120] 2 == .ok .BadRequest

-- ---- http2/ + spar/: authority & path validator parity ---------------------

theorem spar_http2_authority_byte_parity (b : UInt8) :
    WingModels.SparQuill.is_forbidden_authority_byte b =
      WingModels.Http2Hpack.is_forbidden_authority_byte b := by
  rfl

theorem http2_forbidden_path_implies_forbidden_authority (b : UInt8)
    (h : WingModels.Http2Hpack.is_forbidden_path_byte b = true) :
    WingModels.Http2Hpack.is_forbidden_authority_byte b = true := by
  unfold WingModels.Http2Hpack.is_forbidden_path_byte at h
  unfold WingModels.Http2Hpack.is_forbidden_authority_byte
  dsimp only [Id.run, pure, Pure.pure] at h ⊢
  simp only [Bool.or_eq_true, decide_eq_true_eq, beq_iff_eq] at h ⊢
  rcases h with ((((((((((h | h) | h) | h) | h) | h) | h) | h) | h) | h) | h) <;> simp [h]

-- ---- http3/: status, varint parity, QPACK relative indexing ----------------

theorem h3_response_status_rejects_101_and_oob (s : Int32) :
    WingModels.Http3Conn.is_valid_h3_response_status s = true ↔
      100 ≤ s ∧ s ≤ 599 ∧ s ≠ 101 := by
  unfold WingModels.Http3Conn.is_valid_h3_response_status
    WingModels.Http3Conn.H3_STATUS_MIN WingModels.Http3Conn.H3_STATUS_MAX
    WingModels.Http3Conn.H3_STATUS_SWITCHING_PROTOCOLS
  dsimp only [Id.run, pure, Pure.pure]
  simp only [Bool.and_eq_true, decide_eq_true_eq, bne_iff_ne, and_assoc]

theorem h3_varint_encoded_len_matches_rfc (b : UInt8) :
    (WingModels.Http3Session.varint_encoded_len b).toInt =
      ((WingModels.RfcH3Quic.quic_varint_len b).toNat : Int) := by
  have hsh8 : Hiss.shr b 6 = b >>> 6 := by
    apply UInt8.eq_of_toBitVec_eq
    change BitVec.ofInt 8 (Int.fdiv (b.toNat : Int) ((64 : Nat) : Int)) = b.toBitVec >>> 6
    have hf : Int.fdiv (b.toNat : Int) ((64 : Nat) : Int) = ((b.toNat / 64 : Nat) : Int) := by
      cases hx : b.toNat <;> simp [Int.fdiv]
    rw [hf, BitVec.ofInt_natCast]
    apply BitVec.eq_of_toNat_eq
    have hx : b.toNat < 2 ^ 8 := b.toBitVec.isLt
    simp [BitVec.toNat_ofNat, BitVec.toNat_ushiftRight, Nat.shiftRight_eq_div_pow,
      Nat.mod_eq_of_lt (by omega : b.toNat / 64 < 256)]
  have htag : ((b >>> 6) &&& 0x03) = 0 ∨ ((b >>> 6) &&& 0x03) = 1 ∨
      ((b >>> 6) &&& 0x03) = 2 ∨ ((b >>> 6) &&& 0x03) = 3 := by
    have ht : ((b >>> 6) &&& 0x03).toNat < 4 := by
      change (b >>> 6).toNat &&& 3 < 4
      rw [Nat.and_two_pow_sub_one_eq_mod _ 2]
      exact Nat.mod_lt _ (by omega)
    have h03 : ((b >>> 6) &&& 0x03).toNat = 0 ∨ ((b >>> 6) &&& 0x03).toNat = 1 ∨
        ((b >>> 6) &&& 0x03).toNat = 2 ∨ ((b >>> 6) &&& 0x03).toNat = 3 := by omega
    rcases h03 with h | h | h | h
    · exact Or.inl (UInt8.eq_of_toBitVec_eq (BitVec.eq_of_toNat_eq h))
    · exact Or.inr (Or.inl (UInt8.eq_of_toBitVec_eq (BitVec.eq_of_toNat_eq h)))
    · exact Or.inr (Or.inr (Or.inl (UInt8.eq_of_toBitVec_eq (BitVec.eq_of_toNat_eq h))))
    · exact Or.inr (Or.inr (Or.inr (UInt8.eq_of_toBitVec_eq (BitVec.eq_of_toNat_eq h))))
  unfold WingModels.Http3Session.varint_encoded_len WingModels.RfcH3Quic.quic_varint_len
  dsimp only [Id.run, pure, Pure.pure]
  rw [hsh8]
  rcases htag with h | h | h | h <;> rw [h] <;> decide

theorem resolve_qpack_dyn_abs_post_base_no_overflow (base ric rel : UInt64)
    (h : (WingModels.Http3Qpack.resolve_qpack_dyn_abs base ric rel true).2 = true) :
    base.toNat + rel.toNat < ric.toNat ∧
    (WingModels.Http3Qpack.resolve_qpack_dyn_abs base ric rel true).1.toNat =
      base.toNat + rel.toNat := by
  unfold WingModels.Http3Qpack.resolve_qpack_dyn_abs at h ⊢
  dsimp only [Id.run, pure, Pure.pure] at h ⊢
  have hmax : (0xFFFFFFFFFFFFFFFF : UInt64).toNat = 2 ^ 64 - 1 := by decide
  have hb : base.toNat < 2 ^ 64 := base.toBitVec.isLt
  have hsub : (0xFFFFFFFFFFFFFFFF - base).toNat = 2 ^ 64 - 1 - base.toNat := by
    rw [UInt64.toNat_sub_of_le _ _ (UInt64.le_iff_toNat_le.mpr (by omega)), hmax]
  by_cases hfit : rel ≤ 0xFFFFFFFFFFFFFFFF - base
  · have hle_n : rel.toNat ≤ 2 ^ 64 - 1 - base.toNat := by
      have := UInt64.le_iff_toNat_le.mp hfit; omega
    have hadd : (base + rel).toNat = base.toNat + rel.toNat := by
      rw [UInt64.toNat_add, Nat.mod_eq_of_lt (by omega)]
    simp only [hfit, decide_true, Bool.not_true, Bool.false_eq_true, ↓reduceIte,
      decide_eq_true_eq] at h ⊢
    exact ⟨by rw [← hadd]; exact UInt64.lt_iff_toNat_lt.mp h, hadd⟩
  · simp [show ¬(0xFFFFFFFFFFFFFFFF - base ≥ rel) from hfit] at h

theorem resolve_qpack_dyn_abs_pre_base_no_underflow (base ric rel : UInt64)
    (h : (WingModels.Http3Qpack.resolve_qpack_dyn_abs base ric rel false).2 = true) :
    rel.toNat < base.toNat ∧
    base.toNat - rel.toNat - 1 < ric.toNat := by
  unfold WingModels.Http3Qpack.resolve_qpack_dyn_abs at h
  dsimp only [Id.run, pure, Pure.pure] at h
  by_cases hgt : rel < base
  · have hgt_n := UInt64.lt_iff_toNat_lt.mp hgt
    have hsub1 : (base - rel).toNat = base.toNat - rel.toNat :=
      UInt64.toNat_sub_of_le base rel (UInt64.le_of_lt hgt)
    have hsub2 : (base - rel - 1).toNat = base.toNat - rel.toNat - 1 := by
      rw [UInt64.toNat_sub_of_le (base - rel) 1 (UInt64.le_iff_toNat_le.mpr (by
        rw [show (1 : UInt64).toNat = 1 from rfl]; omega)), hsub1, show (1 : UInt64).toNat = 1 from rfl]
    simp only [Bool.false_eq_true, ↓reduceIte, hgt, decide_true, Bool.not_true,
      decide_eq_true_eq] at h
    have hlt_ric := UInt64.lt_iff_toNat_lt.mp h
    exact ⟨hgt_n, by omega⟩
  · simp [show ¬(base > rel) from hgt] at h

-- ---- dns/: wire readers, SVCB framing, label validator ---------------------

theorem read_dns_u16_neg_off (s : Array UInt8) (off : Int64) (h : off < 0) :
    WingModels.DnsInternal.read_dns_u16 s off = .ok 0 := by
  simp [WingModels.DnsInternal.read_dns_u16, h, pure, Except.pure]

theorem read_dns_u32_neg_off (s : Array UInt8) (off : Int64) (h : off < 0) :
    WingModels.DnsInternal.read_dns_u32 s off = .ok 0 := by
  simp [WingModels.DnsInternal.read_dns_u32, h, pure, Except.pure]

#guard WingModels.DnsInternal.is_valid_wire_label #[97, 98, 99] == true -- "abc"
#guard WingModels.DnsInternal.is_valid_wire_label #[97, 46, 98] == false -- "a.b"
#guard WingModels.DnsInternal.is_valid_wire_label #[97, 32, 98] == false -- "a b"
#guard WingModels.DnsInternal.validate_svc_params_framing #[0x00, 0x01, 0x00, 0x00] == .ok true
-- Duplicate/unsorted key rejected (RFC 9460 Section 2.2)
#guard WingModels.DnsInternal.validate_svc_params_framing #[0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00] == .ok false
-- Trailing truncated bytes rejected
#guard WingModels.DnsInternal.validate_svc_params_framing #[0x00, 0x01] == .ok false

-- ---- fingerprint/: GREASE generator satisfies RFC 8701, Akamai pseudos -----

theorem grease_u16_from_nibble_is_grease (idx : UInt64) :
    WingModels.RfcTls.is_grease_u16 (WingModels.FpProfile.grease_u16_from_nibble idx) = true := by
  have hcheck : ∀ n : Fin 16,
      WingModels.RfcTls.is_grease_u16 (WingModels.FpProfile.grease_u16_from_nibble (UInt64.ofNat n.val)) = true := by
    decide
  have hmod : (idx &&& 0x0F).toNat < 16 := by
    change idx.toNat &&& 15 < 16
    rw [Nat.and_two_pow_sub_one_eq_mod _ 4]
    exact Nat.mod_lt _ (by omega)
  have heq : WingModels.FpProfile.grease_u16_from_nibble idx =
      WingModels.FpProfile.grease_u16_from_nibble (UInt64.ofNat (idx &&& 0x0F).toNat) := by
    unfold WingModels.FpProfile.grease_u16_from_nibble
    dsimp only [Id.run, pure, Pure.pure]
    have hinner : UInt64.ofNat (idx &&& 0x0F).toNat &&& 0x0F = idx &&& 0x0F := by
      apply UInt64.eq_of_toBitVec_eq; apply BitVec.eq_of_toNat_eq
      change (((idx &&& 0x0F).toNat % 2 ^ 64) &&& 15) = (idx &&& 0x0F).toNat
      have hlt : (idx &&& 0x0F).toNat < 2 ^ 64 := by omega
      rw [Nat.mod_eq_of_lt hlt, Nat.and_two_pow_sub_one_eq_mod _ 4, Nat.mod_eq_of_lt hmod]
    rw [hinner]
  rw [heq]; exact hcheck ⟨(idx &&& 0x0F).toNat, hmod⟩

theorem fp_allows_all_tls13_suites (cs : UInt16)
    (h : WingModels.RfcTls.is_supported_tls13_cipher_suite cs = true) :
    WingModels.FpProfile.is_allowed_tls_cipher cs = true := by
  unfold WingModels.RfcTls.is_supported_tls13_cipher_suite
    WingModels.RfcTls.TLS_CIPHER_AES_128_GCM_SHA256
    WingModels.RfcTls.TLS_CIPHER_CHACHA20_POLY1305_SHA256 at h
  dsimp only [Id.run, pure, Pure.pure] at h
  simp only [Bool.and_eq_true, decide_eq_true_eq] at h
  have h1 : 0x1301 ≤ cs.toNat := UInt16.le_iff_toNat_le.mp h.1
  have h2 : cs.toNat ≤ 0x1303 := UInt16.le_iff_toNat_le.mp h.2
  have hcs : cs = 0x1301 ∨ cs = 0x1302 ∨ cs = 0x1303 := by
    have : cs.toNat = 0x1301 ∨ cs.toNat = 0x1302 ∨ cs.toNat = 0x1303 := by omega
    rcases this with hc | hc | hc
    · exact Or.inl (UInt16.eq_of_toBitVec_eq (BitVec.eq_of_toNat_eq hc))
    · exact Or.inr (Or.inl (UInt16.eq_of_toBitVec_eq (BitVec.eq_of_toNat_eq hc)))
    · exact Or.inr (Or.inr (UInt16.eq_of_toBitVec_eq (BitVec.eq_of_toNat_eq hc)))
  rcases hcs with rfl | rfl | rfl <;> decide

#guard WingModels.FpAkamai.has_all_four_pseudo_headers #[109, 97, 115, 112] == true -- "masp"
#guard WingModels.FpAkamai.has_all_four_pseudo_headers #[109, 109, 115, 112] == false -- dup 'm'
#guard WingModels.FpAkamai.has_all_four_pseudo_headers #[109, 97, 115] == false

theorem akamai_pseudo_header_bit_range (b : UInt8) :
    WingModels.FpAkamai.pseudo_header_bit b = 0 ∨
    WingModels.FpAkamai.pseudo_header_bit b = 1 ∨
    WingModels.FpAkamai.pseudo_header_bit b = 2 ∨
    WingModels.FpAkamai.pseudo_header_bit b = 4 ∨
    WingModels.FpAkamai.pseudo_header_bit b = 8 := by
  unfold WingModels.FpAkamai.pseudo_header_bit
  dsimp only [Id.run, pure, Pure.pure]
  by_cases h1 : b = 109
  · simp [h1]
  · by_cases h2 : b = 97
    · simp [h2]
    · by_cases h3 : b = 115
      · simp [h3]
      · by_cases h4 : b = 112
        · simp [h4]
        · simp [h1, h2, h3, h4]

-- ---- net/: io_uring pbuf ring, AF_XDP UMEM bounds, tunnel host mask --------

theorem uring_pbuf_ring_entries_bounds (n : UInt16)
    (h : WingModels.NetUring.is_valid_pbuf_ring_entries n = true) :
    n ≥ 1 ∧ n ≤ 32768 ∧ ((n &&& (n - 1)) = 0) := by
  unfold WingModels.NetUring.is_valid_pbuf_ring_entries
    WingModels.NetUring.URING_MAX_PBUF_RING_ENTRIES at h
  dsimp only [Id.run, pure, Pure.pure] at h
  simp only [Bool.and_eq_true, decide_eq_true_eq, beq_iff_eq, cast_u16_u32_eq] at h
  refine ⟨h.1.1, h.1.2, ?_⟩
  have h1 : 1 ≤ n.toNat := by
    have := UInt16.le_iff_toNat_le.mp h.1.1
    simpa [show (1 : UInt16).toNat = 1 from rfl] using this
  have hn_lt : n.toNat < 2 ^ 16 := n.toBitVec.isLt
  have hzero := congrArg UInt32.toNat h.2
  have hcast : (UInt32.ofBitVec (n.toBitVec.setWidth 32)).toNat = n.toNat := by
    change (n.toBitVec.setWidth 32).toNat = n.toNat
    rw [BitVec.toNat_setWidth, Nat.mod_eq_of_lt (by omega)]; rfl
  have hsub32 : ((UInt32.ofBitVec (n.toBitVec.setWidth 32)) - 1).toNat = n.toNat - 1 := by
    rw [UInt32.toNat_sub_of_le _ _ (UInt32.le_iff_toNat_le.mpr (by
      rw [hcast, show (1 : UInt32).toNat = 1 from rfl]; omega)), hcast,
      show (1 : UInt32).toNat = 1 from rfl]
  have hsub16 : (n - 1).toNat = n.toNat - 1 := by
    rw [UInt16.toNat_sub_of_le n 1 h.1.1, show (1 : UInt16).toNat = 1 from rfl]
  apply UInt16.eq_of_toBitVec_eq; apply BitVec.eq_of_toNat_eq
  change (n &&& (n - 1)).toNat = 0
  rw [UInt16.toNat_and, hsub16]
  rw [UInt32.toNat_and, hsub32, hcast] at hzero
  exact hzero

theorem uring_cqe_buffer_id_requires_flag (cqe : WingModels.NetUring.UringCqe)
    (h : (cqe.flags &&& WingModels.NetUring.URING_CQE_F_BUFFER) = 0) :
    WingModels.NetUring.extract_uring_cqe_buffer_id cqe = (0, false) := by
  simp [WingModels.NetUring.extract_uring_cqe_buffer_id, h, Id.run, pure, Pure.pure]

theorem xsk_validate_umem_span_zero_len (csz : UInt32) (addr span : UInt64) :
    WingModels.NetAfXdp.xsk_validate_umem_span 0 csz addr span = .ok false := by
  rfl

theorem xsk_validate_fill_offset_zero_len (csz : UInt32) (off : UInt64) :
    WingModels.NetAfXdp.xsk_validate_fill_offset 0 csz off = .ok false := by
  rfl

#guard WingModels.NetTunnel.host_mask_for_rem_bits 0 == 0xFF
#guard WingModels.NetTunnel.host_mask_for_rem_bits 4 == 0x0F
#guard WingModels.NetTunnel.host_mask_for_rem_bits 8 == 0x00
#guard WingModels.NetTunnel.has_zero_host_bits #[192, 168, 1, 0] 24 == true
#guard WingModels.NetTunnel.has_zero_host_bits #[192, 168, 1, 1] 24 == false

theorem net_tunnel_forbidden_connect_udp_ctl (b : UInt8) (h : b ≤ 0x20 ∨ b = 0x7F) :
    WingModels.NetTunnel.is_forbidden_connect_udp_host_byte b = true := by
  unfold WingModels.NetTunnel.is_forbidden_connect_udp_host_byte
  dsimp only [Id.run, pure, Pure.pure]
  rcases h with h1 | rfl
  · simp [h1]
  · decide

-- ---- realtime/, proxy/, cookie/ --------------------------------------------

theorem ws_masking_valid_rfc6455 (role : WingModels.RealtimeWs.WsRole) (masked : Bool) :
    WingModels.RealtimeWs.is_ws_masking_valid role masked = true ↔
      (role = WingModels.RealtimeWs.WsRole.Client ∧ masked = false) ∨
      (role = WingModels.RealtimeWs.WsRole.Server ∧ masked = true) := by
  cases role <;> cases masked <;> decide

#guard WingModels.ProxyHeaders.is_standard_h2_request_pseudo #[58, 109, 101, 116, 104, 111, 100] == true -- ":method"
#guard WingModels.ProxyHeaders.is_standard_h2_request_pseudo #[58, 115, 116, 97, 116, 117, 115] == false -- ":status"
#guard WingModels.ProxyInternal.gcd_positive_i32 12 18 == .ok 6
#guard WingModels.ProxyInternal.gcd_positive_i32 0 (-5) == .ok 1

-- ---- auth/: DPoP asymmetric algorithm whitelist -----------------------------

theorem is_asymmetric_dpop_alg_iff (alg : Array UInt8) :
    WingModels.AuthDpop.is_asymmetric_dpop_alg alg = true ↔
      alg = #[69, 100, 68, 83, 65] ∨
      alg = #[69, 83, 50, 53, 54] ∨
      alg = #[69, 83, 51, 56, 52] ∨
      alg = #[69, 83, 53, 49, 50] ∨
      alg = #[82, 83, 50, 53, 54] ∨
      alg = #[82, 83, 51, 56, 52] ∨
      alg = #[82, 83, 53, 49, 50] ∨
      alg = #[80, 83, 50, 53, 54] ∨
      alg = #[80, 83, 51, 56, 52] ∨
      alg = #[80, 83, 53, 49, 50] := by
  unfold WingModels.AuthDpop.is_asymmetric_dpop_alg
  dsimp only [Id.run, pure, Pure.pure]
  simp only [Bool.or_eq_true, beq_iff_eq, or_assoc]

theorem is_asymmetric_dpop_alg_rejects_symmetric_and_none :
    WingModels.AuthDpop.is_asymmetric_dpop_alg #[110, 111, 110, 101] = false ∧
    WingModels.AuthDpop.is_asymmetric_dpop_alg #[72, 83, 50, 53, 54] = false ∧
    WingModels.AuthDpop.is_asymmetric_dpop_alg #[72, 83, 51, 56, 52] = false ∧
    WingModels.AuthDpop.is_asymmetric_dpop_alg #[72, 83, 53, 49, 50] = false :=
  ⟨by decide, by decide, by decide, by decide⟩

-- ---- h1/: chunk trailing CRLF framing exactness -----------------------------

theorem verify_chunk_trailing_crlf_exact (after_hdr : Array UInt8) (chunk_sz : Int64)
    (hsz : after_hdr.size < 2 ^ 63) :
    let p := chunk_sz.toInt.toNat
    if h : 0 < chunk_sz.toInt ∧ p ≤ after_hdr.size then
      if h2 : p + 2 ≤ after_hdr.size then
        if (after_hdr[p]'(by omega)) = 13 ∧ (after_hdr[p + 1]'(by omega)) = 10 then
          WingModels.H1Wire.verify_chunk_trailing_crlf after_hdr chunk_sz =
            .ok WingModels.H1Wire.ParseStatus.Complete
        else
          WingModels.H1Wire.verify_chunk_trailing_crlf after_hdr chunk_sz =
            .ok WingModels.H1Wire.ParseStatus.BadRequest
      else if h1 : p + 1 ≤ after_hdr.size then
        if (after_hdr[p]'(by omega)) = 13 then
          WingModels.H1Wire.verify_chunk_trailing_crlf after_hdr chunk_sz =
            .ok WingModels.H1Wire.ParseStatus.Incomplete
        else
          WingModels.H1Wire.verify_chunk_trailing_crlf after_hdr chunk_sz =
            .ok WingModels.H1Wire.ParseStatus.BadRequest
      else
        WingModels.H1Wire.verify_chunk_trailing_crlf after_hdr chunk_sz =
          .ok WingModels.H1Wire.ParseStatus.Incomplete
    else
      WingModels.H1Wire.verify_chunk_trailing_crlf after_hdr chunk_sz =
        .ok WingModels.H1Wire.ParseStatus.Incomplete := by
  have hlen_ti : (Hiss.len after_hdr).toInt = (after_hdr.size : Int) :=
    int64_toInt_ofNat_lt hsz
  unfold WingModels.H1Wire.verify_chunk_trailing_crlf
  by_cases h : 0 < chunk_sz.toInt ∧ chunk_sz.toInt.toNat ≤ after_hdr.size
  · rw [dif_pos h]
    have hg1 : chunk_sz > 0 := Int64.lt_iff_toInt_lt.mpr (by change (0 : Int) < _; omega)
    have hg2 : chunk_sz <= Hiss.len after_hdr := Int64.le_iff_toInt_le.mpr (by omega)
    let trail := after_hdr.extract chunk_sz.toInt.toNat after_hdr.size
    have hsl : Hiss.slice after_hdr chunk_sz (Hiss.len after_hdr) = .ok trail := by
      rw [slice_of_bounds after_hdr chunk_sz (Hiss.len after_hdr) (by omega) (by omega) (by omega)]
      have he : (Hiss.len after_hdr).toInt.toNat = after_hdr.size := by omega
      rw [he]
    have htr_sz : trail.size = after_hdr.size - chunk_sz.toInt.toNat := by
      simp [trail, Array.size_extract]
    have htr_ti : (Hiss.len trail).toInt = (trail.size : Int) :=
      int64_toInt_ofNat_lt (by omega)
    simp only [hg1, hg2, decide_true, Bool.and_true, Bool.not_true, Bool.false_eq_true,
      ↓reduceIte, hsl, bind, Except.bind, pure, Except.pure]
    by_cases h2 : chunk_sz.toInt.toNat + 2 ≤ after_hdr.size
    · rw [dif_pos h2]
      have hgt0 : Hiss.len trail > 0 := Int64.lt_iff_toInt_lt.mpr (by change (0 : Int) < _; omega)
      have hge2 : Hiss.len trail >= 2 := Int64.le_iff_toInt_le.mpr (by change (2 : Int) ≤ _; omega)
      have h0 : Hiss.get trail 0 = .ok (after_hdr[chunk_sz.toInt.toNat]'(by omega)) := by
        rw [get_of_bounds trail 0 (by decide) (by change 0 < trail.size; omega)]
        congr 1; simp [trail, Array.getElem_extract]
      have h1 : Hiss.get trail 1 = .ok (after_hdr[chunk_sz.toInt.toNat + 1]'(by omega)) := by
        rw [get_of_bounds trail 1 (by decide) (by change 1 < trail.size; omega)]
        congr 1; simp [trail, Array.getElem_extract]
      simp only [hgt0, hge2, decide_true, Bool.not_true, Bool.false_eq_true, ↓reduceIte, h0, h1]
      by_cases hb0 : (after_hdr[chunk_sz.toInt.toNat]'(by omega)) = 13
      · by_cases hb1 : (after_hdr[chunk_sz.toInt.toNat + 1]'(by omega)) = 10
        · simp only [hb0, hb1, bne_self_eq_false, beq_self_eq_true, and_self,
            Bool.false_eq_true, Bool.not_true, ↓reduceIte, bind, Except.bind, pure, Except.pure]
        · simp only [hb0, hb1, bne_self_eq_false, beq_self_eq_true, beq_false_of_ne hb1,
            and_false, Bool.false_eq_true, Bool.not_false, ↓reduceIte, bind, Except.bind,
            pure, Except.pure]
      · simp only [hb0, bne_iff_ne.mpr hb0, beq_false_of_ne hb0, false_and, ↓reduceIte,
          bind, Except.bind, pure, Except.pure]
    · rw [dite_eq_right h2]
      by_cases h1 : chunk_sz.toInt.toNat + 1 ≤ after_hdr.size
      · rw [dif_pos h1]
        have hgt0 : Hiss.len trail > 0 := Int64.lt_iff_toInt_lt.mpr (by change (0 : Int) < _; omega)
        have hnge2 : ¬(Hiss.len trail >= 2) := by
          intro hle
          have := Int64.le_iff_toInt_le.mp hle
          change (2 : Int) ≤ (Hiss.len trail).toInt at this
          omega
        have h0 : Hiss.get trail 0 = .ok (after_hdr[chunk_sz.toInt.toNat]'(by omega)) := by
          rw [get_of_bounds trail 0 (by decide) (by change 0 < trail.size; omega)]
          congr 1; simp [trail, Array.getElem_extract]
        simp only [hgt0, decide_true, ↓reduceIte, h0,
          show decide (Hiss.len trail >= 2) = false from decide_eq_false hnge2,
          Bool.not_false]
        by_cases hb0 : (after_hdr[chunk_sz.toInt.toNat]'(by omega)) = 13
        · simp only [hb0, bne_self_eq_false, Bool.false_eq_true, ↓reduceIte,
            bind, Except.bind, pure, Except.pure]
        · simp only [hb0, bne_iff_ne.mpr hb0, ↓reduceIte,
            bind, Except.bind, pure, Except.pure]
      · rw [dite_eq_right h1]
        have hngt0 : ¬(Hiss.len trail > 0) := by
          intro hgt
          have := Int64.lt_iff_toInt_lt.mp hgt
          change (0 : Int) < (Hiss.len trail).toInt at this
          omega
        have hnge2 : ¬(Hiss.len trail >= 2) := by
          intro hle
          have := Int64.le_iff_toInt_le.mp hle
          change (2 : Int) ≤ (Hiss.len trail).toInt at this
          omega
        rw [if_neg hngt0]
        simp only [Bool.false_eq_true, ↓reduceIte,
          show decide (Hiss.len trail >= 2) = false from decide_eq_false hnge2,
          Bool.not_false, bind, Except.bind, pure, Except.pure]
  · rw [dite_eq_right h]
    have hf : ((chunk_sz > 0) && (chunk_sz <= Hiss.len after_hdr)) = false := by
      apply Bool.eq_false_iff.mpr
      intro ht
      simp only [Bool.and_eq_true, decide_eq_true_eq] at ht
      have h1 := Int64.lt_iff_toInt_lt.mp ht.1
      have h2 := Int64.le_iff_toInt_le.mp ht.2
      change (0 : Int) < chunk_sz.toInt at h1
      exact h ⟨h1, by omega⟩
    simp only [hf, Bool.not_false, ↓reduceIte, pure, Except.pure]

theorem verify_chunk_trailing_crlf_complete_iff (after_hdr : Array UInt8) (chunk_sz : Int64)
    (hsz : after_hdr.size < 2 ^ 63) :
    WingModels.H1Wire.verify_chunk_trailing_crlf after_hdr chunk_sz =
      .ok WingModels.H1Wire.ParseStatus.Complete ↔
      ∃ (hp : 0 < chunk_sz.toInt) (hb : chunk_sz.toInt.toNat + 2 ≤ after_hdr.size),
        (after_hdr[chunk_sz.toInt.toNat]'(by omega)) = 13 ∧
        (after_hdr[chunk_sz.toInt.toNat + 1]'(by omega)) = 10 := by
  have hex := verify_chunk_trailing_crlf_exact after_hdr chunk_sz hsz
  dsimp only at hex
  by_cases h : 0 < chunk_sz.toInt ∧ chunk_sz.toInt.toNat ≤ after_hdr.size
  · rw [dif_pos h] at hex
    by_cases h2 : chunk_sz.toInt.toNat + 2 ≤ after_hdr.size
    · rw [dif_pos h2] at hex
      by_cases hc : (after_hdr[chunk_sz.toInt.toNat]'(by omega)) = 13 ∧
          (after_hdr[chunk_sz.toInt.toNat + 1]'(by omega)) = 10
      · rw [if_pos hc] at hex
        exact ⟨fun _ => ⟨h.1, h2, hc.1, hc.2⟩, fun _ => hex⟩
      · rw [if_neg hc] at hex
        rw [hex]
        constructor
        · intro he; cases he
        · rintro ⟨_, _, b0, b1⟩; exact absurd ⟨b0, b1⟩ hc
    · rw [dite_eq_right h2] at hex
      constructor
      · intro heq
        by_cases h1 : chunk_sz.toInt.toNat + 1 ≤ after_hdr.size
        · rw [dif_pos h1] at hex
          by_cases hb0 : (after_hdr[chunk_sz.toInt.toNat]'(by omega)) = 13
          · rw [if_pos hb0] at hex; rw [hex] at heq; cases heq
          · rw [if_neg hb0] at hex; rw [hex] at heq; cases heq
        · rw [dite_eq_right h1] at hex; rw [hex] at heq; cases heq
      · rintro ⟨_, hb, _, _⟩; exact absurd hb h2
  · rw [dite_eq_right h] at hex
    rw [hex]
    constructor
    · intro he; cases he
    · rintro ⟨hp, hb, _, _⟩; exact absurd ⟨hp, by omega⟩ h

-- ---- fingerprint/: Akamai HTTP/2 four pseudo-headers exactness --------------

private theorem u8_or_and_distrib (a b c : UInt8) : (a ||| b) &&& c = (a &&& c) ||| (b &&& c) := by
  apply UInt8.eq_of_toBitVec_eq; apply BitVec.eq_of_getLsbD_eq; intro i _
  simp only [UInt8.toBitVec_and, UInt8.toBitVec_or, BitVec.getLsbD_and, BitVec.getLsbD_or]
  cases a.toBitVec.getLsbD i <;> cases b.toBitVec.getLsbD i <;> cases c.toBitVec.getLsbD i <;> simp

private theorem u8_or_ne_zero_iff (a b : UInt8) : (a ||| b) ≠ 0 ↔ a ≠ 0 ∨ b ≠ 0 := by
  constructor
  · intro hne
    by_cases ha : a = 0
    · right; intro hb; exact hne (by subst ha; subst hb; decide)
    · exact Or.inl ha
  · intro hor hz
    have h0 : a = 0 ∧ b = 0 := by
      have ha : a = 0 := by
        apply UInt8.eq_of_toBitVec_eq; apply BitVec.eq_of_getLsbD_eq; intro i _
        have := congrArg (fun u : UInt8 => u.toBitVec.getLsbD i) hz
        simp only [UInt8.toBitVec_or, BitVec.getLsbD_or, show (0 : UInt8).toBitVec = 0#8 from rfl,
          BitVec.getLsbD_zero] at this
        cases h1 : a.toBitVec.getLsbD i <;> simp [h1] at this ⊢
      have hb : b = 0 := by
        apply UInt8.eq_of_toBitVec_eq; apply BitVec.eq_of_getLsbD_eq; intro i _
        have := congrArg (fun u : UInt8 => u.toBitVec.getLsbD i) hz
        simp only [UInt8.toBitVec_or, BitVec.getLsbD_or, show (0 : UInt8).toBitVec = 0#8 from rfl,
          BitVec.getLsbD_zero] at this
        cases h1 : b.toBitVec.getLsbD i <;> simp [h1] at this ⊢
      exact ⟨ha, hb⟩
    rcases hor with ha | hb
    · exact ha h0.1
    · exact hb h0.2

private theorem akamai_step_spec (m b : UInt8) :
    let m' := m ||| WingModels.FpAkamai.pseudo_header_bit b
    ((m' &&& 1) ≠ 0 ↔ (m &&& 1) ≠ 0 ∨ b = 109) ∧
    ((m' &&& 2) ≠ 0 ↔ (m &&& 2) ≠ 0 ∨ b = 97) ∧
    ((m' &&& 4) ≠ 0 ↔ (m &&& 4) ≠ 0 ∨ b = 115) ∧
    ((m' &&& 8) ≠ 0 ↔ (m &&& 8) ≠ 0 ∨ b = 112) ∧
    (m' &&& 0xF0 = m &&& 0xF0) := by
  have hb_spec :
      (((WingModels.FpAkamai.pseudo_header_bit b &&& 1) ≠ 0) ↔ b = 109) ∧
      (((WingModels.FpAkamai.pseudo_header_bit b &&& 2) ≠ 0) ↔ b = 97) ∧
      (((WingModels.FpAkamai.pseudo_header_bit b &&& 4) ≠ 0) ↔ b = 115) ∧
      (((WingModels.FpAkamai.pseudo_header_bit b &&& 8) ≠ 0) ↔ b = 112) ∧
      ((WingModels.FpAkamai.pseudo_header_bit b &&& 0xF0) = 0) := by
    have hp := u8_forall_fin (fun x =>
      let p := WingModels.FpAkamai.pseudo_header_bit x
      (((p &&& 1) != 0) == (x == 109)) &&
      (((p &&& 2) != 0) == (x == 97)) &&
      (((p &&& 4) != 0) == (x == 115)) &&
      (((p &&& 8) != 0) == (x == 112)) &&
      ((p &&& 0xF0) == 0)) (by decide) b
    simp only [Bool.and_eq_true, beq_iff_eq] at hp
    refine ⟨?_, ?_, ?_, ?_, hp.2⟩
    · rw [← bne_iff_ne, hp.1.1.1.1, beq_iff_eq]
    · rw [← bne_iff_ne, hp.1.1.1.2, beq_iff_eq]
    · rw [← bne_iff_ne, hp.1.1.2, beq_iff_eq]
    · rw [← bne_iff_ne, hp.1.2, beq_iff_eq]
  dsimp only
  refine ⟨?_, ?_, ?_, ?_, ?_⟩
  · rw [u8_or_and_distrib, u8_or_ne_zero_iff, hb_spec.1]
  · rw [u8_or_and_distrib, u8_or_ne_zero_iff, hb_spec.2.1]
  · rw [u8_or_and_distrib, u8_or_ne_zero_iff, hb_spec.2.2.1]
  · rw [u8_or_and_distrib, u8_or_ne_zero_iff, hb_spec.2.2.2.1]
  · rw [u8_or_and_distrib, hb_spec.2.2.2.2, UInt8.or_zero]

private theorem akamai_foldl_spec (bs : List UInt8) (m : UInt8) :
    let res := bs.foldl (fun acc b => acc ||| WingModels.FpAkamai.pseudo_header_bit b) m
    ((res &&& 1) ≠ 0 ↔ (m &&& 1) ≠ 0 ∨ 109 ∈ bs) ∧
    ((res &&& 2) ≠ 0 ↔ (m &&& 2) ≠ 0 ∨ 97 ∈ bs) ∧
    ((res &&& 4) ≠ 0 ↔ (m &&& 4) ≠ 0 ∨ 115 ∈ bs) ∧
    ((res &&& 8) ≠ 0 ↔ (m &&& 8) ≠ 0 ∨ 112 ∈ bs) ∧
    (res &&& 0xF0 = m &&& 0xF0) := by
  induction bs generalizing m with
  | nil => simp
  | cons b bs ih =>
    simp only [List.foldl_cons, List.mem_cons]
    have hrec := ih (m ||| WingModels.FpAkamai.pseudo_header_bit b)
    have hstep := akamai_step_spec m b
    dsimp only at hrec hstep ⊢
    refine ⟨?_, ?_, ?_, ?_, hrec.2.2.2.2.trans hstep.2.2.2.2⟩
    · rw [hrec.1, hstep.1, or_assoc]; simp only [eq_comm]
    · rw [hrec.2.1, hstep.2.1, or_assoc]; simp only [eq_comm]
    · rw [hrec.2.2.1, hstep.2.2.1, or_assoc]; simp only [eq_comm]
    · rw [hrec.2.2.2.1, hstep.2.2.2.1, or_assoc]; simp only [eq_comm]

private theorem u8_eq_0f_iff (x : UInt8) :
    x = 0x0F ↔
      (x &&& 1) ≠ 0 ∧ (x &&& 2) ≠ 0 ∧ (x &&& 4) ≠ 0 ∧ (x &&& 8) ≠ 0 ∧ (x &&& 0xF0) = 0 := by
  have hp := u8_forall_fin (fun c =>
    (c == 0x0F) == (((c &&& 1) != 0) && ((c &&& 2) != 0) && ((c &&& 4) != 0) &&
      ((c &&& 8) != 0) && ((c &&& 0xF0) == 0))) (by decide) x
  have he := beq_iff_eq.mp hp
  rw [show (x = 0x0F) ↔ ((x == 0x0F) = true) from beq_iff_eq.symm, he]
  simp only [Bool.and_eq_true, bne_iff_ne, beq_iff_eq, and_assoc]

theorem has_all_four_pseudo_headers_iff (pseudos : Array UInt8) (hsz : pseudos.size < 2 ^ 63) :
    WingModels.FpAkamai.has_all_four_pseudo_headers pseudos = true ↔
      pseudos.size = 4 ∧
      (109 ∈ pseudos) ∧ (97 ∈ pseudos) ∧ (115 ∈ pseudos) ∧ (112 ∈ pseudos) := by
  have hlen4 : (Hiss.len pseudos == 4) = true ↔ pseudos.size = 4 := by
    rw [beq_iff_eq]
    constructor
    · intro he
      have ht := congrArg Int64.toInt he
      change (Int64.ofNat pseudos.size).toInt = (4 : Int64).toInt at ht
      rw [int64_toInt_ofNat_lt hsz] at ht
      change (pseudos.size : Int) = 4 at ht; omega
    · intro hs; rw [Hiss.len, hs]; rfl
  have hrun : ∀ (l : List UInt8) (mask : UInt8),
      (Id.run do
        let mut m := mask
        for b in l do
          m := m ||| WingModels.FpAkamai.pseudo_header_bit b
        return m) =
        l.foldl (fun m b => m ||| WingModels.FpAkamai.pseudo_header_bit b) mask := by
    intro l mask
    induction l generalizing mask with
    | nil => rfl
    | cons b bs ih =>
      simp only [Id.run, List.forIn_cons, List.foldl_cons, bind, pure, Pure.pure]
      exact ih (mask ||| WingModels.FpAkamai.pseudo_header_bit b)
  unfold WingModels.FpAkamai.has_all_four_pseudo_headers
  by_cases h4 : pseudos.size = 4
  · have hbt : (Hiss.len pseudos == 4) = true := hlen4.mpr h4
    simp only [Id.run, hbt, Bool.not_true, Bool.false_eq_true, ↓reduceIte, h4, true_and]
    have hbridge : (forIn (m := Id) pseudos 0 fun b r =>
        pure (ForInStep.yield (r ||| WingModels.FpAkamai.pseudo_header_bit b))).run =
        pseudos.toList.foldl (fun m b => m ||| WingModels.FpAkamai.pseudo_header_bit b) 0 := by
      rw [← Array.forIn_toList (m := Id)]
      exact hrun pseudos.toList 0
    change ((forIn (m := Id) pseudos 0 fun b r =>
        pure (ForInStep.yield (r ||| WingModels.FpAkamai.pseudo_header_bit b))).run == 0x0F) = true ↔ _
    rw [hbridge, beq_iff_eq, u8_eq_0f_iff]
    have hspec := akamai_foldl_spec pseudos.toList 0
    dsimp only at hspec
    rw [hspec.1, hspec.2.1, hspec.2.2.1, hspec.2.2.2.1, hspec.2.2.2.2]
    simp only [show ((0 : UInt8) &&& 1) = 0 from rfl, show ((0 : UInt8) &&& 2) = 0 from rfl,
      show ((0 : UInt8) &&& 4) = 0 from rfl, show ((0 : UInt8) &&& 8) = 0 from rfl,
      show ((0 : UInt8) &&& 0xF0) = 0 from rfl, ne_eq, not_true_eq_false, false_or, and_true,
      Array.mem_toList_iff]
  · have hbf : (Hiss.len pseudos == 4) = false :=
      Bool.eq_false_iff.mpr (fun ht => h4 (hlen4.mp ht))
    simp only [Id.run, hbf, Bool.not_false, ↓reduceIte, h4, false_and]
    refine ⟨?_, False.elim⟩
    intro hc; cases hc

-- ---- net/: AF_XDP UMEM span & fill-offset safety ----------------------------

private theorem emod_u64_ok (a b : UInt64) (hb : b > 0) :
    Hiss.emod a b = .ok (UInt64.ofNat (a.toNat % b.toNat)) := by
  have hpos : 0 < b.toNat := UInt64.lt_iff_toNat_lt.mp hb
  have hne : ((b.toNat : Int) == 0) = false := by apply beq_false_of_ne; omega
  unfold Hiss.emod
  simp only [goose_int_toInt_u64, hne, Bool.false_eq_true, ↓reduceIte]
  congr 1

theorem xsk_validate_umem_span_iff (umem_len : UInt64) (chunk_size : UInt32)
    (addr span_len : UInt64) :
    let csz := (Hiss.cast chunk_size : UInt64)
    let max_frame := if csz > 0 && csz < 2048 then csz else 2048
    WingModels.NetAfXdp.xsk_validate_umem_span umem_len chunk_size addr span_len =
      .ok (decide (
        0 < umem_len.toNat ∧
        span_len.toNat ≤ max_frame.toNat ∧
        addr.toNat + span_len.toNat ≤ umem_len.toNat ∧
        (0 < csz.toNat → addr.toNat % csz.toNat + span_len.toNat ≤ csz.toNat))) := by
  unfold WingModels.NetAfXdp.xsk_validate_umem_span
  dsimp only
  generalize (Hiss.cast chunk_size : UInt64) = csz
  generalize (if csz > 0 && csz < 2048 then csz else 2048) = max_frame
  by_cases hum : umem_len > 0
  · have hupos : 0 < umem_len.toNat := UInt64.lt_iff_toNat_lt.mp hum
    simp only [hum, decide_true, Bool.not_true, Bool.false_eq_true, ↓reduceIte]
    by_cases h1 : (span_len <= max_frame && addr <= umem_len) && span_len <= umem_len - addr
    · simp only [Bool.and_eq_true, decide_eq_true_eq] at h1
      have hsp_mf : span_len.toNat ≤ max_frame.toNat := UInt64.le_iff_toNat_le.mp h1.1.1
      have hsub : (umem_len - addr).toNat = umem_len.toNat - addr.toNat :=
        UInt64.toNat_sub_of_le umem_len addr h1.1.2
      have hsum : addr.toNat + span_len.toNat ≤ umem_len.toNat := by
        have h12 := UInt64.le_iff_toNat_le.mp h1.1.2
        have h2 := UInt64.le_iff_toNat_le.mp h1.2
        omega
      simp only [h1.1.1, h1.1.2, h1.2, decide_true, Bool.and_true, Bool.not_true,
        Bool.false_eq_true, ↓reduceIte]
      by_cases hcsz : csz > 0
      · have hcpos : 0 < csz.toNat := UInt64.lt_iff_toNat_lt.mp hcsz
        have hmod := emod_u64_ok addr csz hcsz
        have hmlt : addr.toNat % csz.toNat < csz.toNat := Nat.mod_lt _ hcpos
        have hoff_nat : (UInt64.ofNat (addr.toNat % csz.toNat)).toNat = addr.toNat % csz.toNat := by
          rw [UInt64.toNat_ofNat', Nat.mod_eq_of_lt (Nat.lt_trans hmlt csz.toBitVec.isLt)]
        have hsubc : (csz - UInt64.ofNat (addr.toNat % csz.toNat)).toNat =
            csz.toNat - addr.toNat % csz.toNat := by
          rw [UInt64.toNat_sub_of_le _ _ (UInt64.le_iff_toNat_le.mpr (by omega)), hoff_nat]
        simp only [hcsz, decide_true, ↓reduceIte, hmod, bind, Except.bind, pure, Except.pure]
        by_cases hcfit : span_len <= csz - UInt64.ofNat (addr.toNat % csz.toNat)
        · have hcf : addr.toNat % csz.toNat + span_len.toNat ≤ csz.toNat := by
            have := UInt64.le_iff_toNat_le.mp hcfit; omega
          simp only [hcfit, decide_true, Bool.not_true, Bool.false_eq_true, ↓reduceIte,
            hupos, hsp_mf, hsum, hcf, implies_true, and_self]
        · have hncf : ¬(addr.toNat % csz.toNat + span_len.toNat ≤ csz.toNat) := by
            intro hle; apply hcfit; exact UInt64.le_iff_toNat_le.mpr (by omega)
          have hfalse : ¬(0 < umem_len.toNat ∧ span_len.toNat ≤ max_frame.toNat ∧
              addr.toNat + span_len.toNat ≤ umem_len.toNat ∧
              (0 < csz.toNat → addr.toNat % csz.toNat + span_len.toNat ≤ csz.toNat)) :=
            fun h => hncf (h.2.2.2 hcpos)
          simp only [show decide (span_len <= csz - UInt64.ofNat (addr.toNat % csz.toNat)) = false
              from decide_eq_false hcfit,
            Bool.not_false, ↓reduceIte, decide_eq_false hfalse]
      · have hc0 : ¬(0 < csz.toNat) := fun hp => hcsz (UInt64.lt_iff_toNat_lt.mpr hp)
        have htrue :
            0 < umem_len.toNat ∧ span_len.toNat ≤ max_frame.toNat ∧
            addr.toNat + span_len.toNat ≤ umem_len.toNat ∧
            (0 < csz.toNat → addr.toNat % csz.toNat + span_len.toNat ≤ csz.toNat) :=
          ⟨hupos, hsp_mf, hsum, fun hp => absurd hp hc0⟩
        rw [if_neg hcsz]
        simp only [pure, Except.pure, decide_eq_true htrue]
    · have hf_bool : ((span_len <= max_frame && addr <= umem_len) && span_len <= umem_len - addr) = false :=
        Bool.eq_false_iff.mpr h1
      have hfalse : ¬(0 < umem_len.toNat ∧ span_len.toNat ≤ max_frame.toNat ∧
          addr.toNat + span_len.toNat ≤ umem_len.toNat ∧
          (0 < csz.toNat → addr.toNat % csz.toNat + span_len.toNat ≤ csz.toNat)) := by
        rintro ⟨_, hmf, hsum, _⟩
        apply h1
        have haddr_le : addr <= umem_len := UInt64.le_iff_toNat_le.mpr (by omega)
        have hsub : (umem_len - addr).toNat = umem_len.toNat - addr.toNat :=
          UInt64.toNat_sub_of_le umem_len addr haddr_le
        simp only [Bool.and_eq_true, decide_eq_true_eq]
        exact ⟨⟨UInt64.le_iff_toNat_le.mpr hmf, haddr_le⟩,
          UInt64.le_iff_toNat_le.mpr (by omega)⟩
      simp only [hf_bool, Bool.not_false, ↓reduceIte, pure, Except.pure, decide_eq_false hfalse]
  · have hu0 : ¬(0 < umem_len.toNat) := fun hp => hum (UInt64.lt_iff_toNat_lt.mpr hp)
    simp only [show decide (umem_len > 0) = false from decide_eq_false hum,
      Bool.not_false, ↓reduceIte, pure, Except.pure, hu0, false_and, decide_false]

theorem xsk_validate_fill_offset_iff (umem_len : UInt64) (chunk_size : UInt32) (offset : UInt64) :
    let csz := (Hiss.cast chunk_size : UInt64)
    WingModels.NetAfXdp.xsk_validate_fill_offset umem_len chunk_size offset =
      .ok (decide (
        0 < umem_len.toNat ∧
        offset.toNat ≤ umem_len.toNat ∧
        (0 < csz.toNat →
          offset.toNat % csz.toNat = 0 ∧
          offset.toNat + csz.toNat ≤ umem_len.toNat))) := by
  unfold WingModels.NetAfXdp.xsk_validate_fill_offset
  rw [xsk_validate_umem_span_iff umem_len chunk_size offset 0]
  dsimp only
  generalize (Hiss.cast chunk_size : UInt64) = csz
  simp only [bind, Except.bind, pure, Except.pure]
  have hz : (0 : UInt64).toNat = 0 := rfl
  by_cases hbase : 0 < umem_len.toNat ∧ offset.toNat ≤ umem_len.toNat
  · have hspan :
        0 < umem_len.toNat ∧
        (0 : UInt64).toNat ≤ (if csz > 0 && csz < 2048 then csz else 2048).toNat ∧
        offset.toNat + (0 : UInt64).toNat ≤ umem_len.toNat ∧
        (0 < csz.toNat → offset.toNat % csz.toNat + (0 : UInt64).toNat ≤ csz.toNat) :=
      ⟨hbase.1, Nat.zero_le _, by omega, fun hp => by
        have := Nat.mod_lt offset.toNat hp; omega⟩
    simp only [decide_eq_true hspan, Bool.not_true, Bool.false_eq_true, ↓reduceIte]
    by_cases hcsz : csz > 0
    · have hcpos : 0 < csz.toNat := UInt64.lt_iff_toNat_lt.mp hcsz
      have hmod := emod_u64_ok offset csz hcsz
      have hmlt : offset.toNat % csz.toNat < csz.toNat := Nat.mod_lt _ hcpos
      have hoff_nat : (UInt64.ofNat (offset.toNat % csz.toNat)).toNat = offset.toNat % csz.toNat := by
        rw [UInt64.toNat_ofNat', Nat.mod_eq_of_lt (Nat.lt_trans hmlt csz.toBitVec.isLt)]
      simp only [hcsz, decide_true, ↓reduceIte, hmod]
      by_cases hok :
          (((UInt64.ofNat (offset.toNat % csz.toNat) == 0) && (csz <= umem_len)) &&
            (offset <= umem_len - csz)) = true
      · simp only [Bool.and_eq_true, beq_iff_eq, decide_eq_true_eq] at hok
        have hrem0 : offset.toNat % csz.toNat = 0 := by
          have := congrArg UInt64.toNat hok.1.1; rw [hoff_nat] at this; exact this
        have hsub : (umem_len - csz).toNat = umem_len.toNat - csz.toNat :=
          UInt64.toNat_sub_of_le umem_len csz hok.1.2
        have hfit : offset.toNat + csz.toNat ≤ umem_len.toNat := by
          have h12 := UInt64.le_iff_toNat_le.mp hok.1.2
          have h2 := UInt64.le_iff_toNat_le.mp hok.2
          omega
        have htrue : 0 < umem_len.toNat ∧ offset.toNat ≤ umem_len.toNat ∧
            (0 < csz.toNat → offset.toNat % csz.toNat = 0 ∧
              offset.toNat + csz.toNat ≤ umem_len.toNat) :=
          ⟨hbase.1, hbase.2, fun _ => ⟨hrem0, hfit⟩⟩
        simp only [hok.1.1, hok.1.2, hok.2, beq_self_eq_true, decide_true, Bool.and_true,
          Bool.not_true, Bool.false_eq_true, ↓reduceIte, decide_eq_true htrue]
      · have hf_b := Bool.eq_false_iff.mpr hok
        have hfalse : ¬(0 < umem_len.toNat ∧ offset.toNat ≤ umem_len.toNat ∧
            (0 < csz.toNat → offset.toNat % csz.toNat = 0 ∧
              offset.toNat + csz.toNat ≤ umem_len.toNat)) := by
          rintro ⟨_, _, hc⟩
          obtain ⟨hrem0, hfit⟩ := hc hcpos
          apply hok
          have hcu : csz <= umem_len := UInt64.le_iff_toNat_le.mpr (by omega)
          have hsub : (umem_len - csz).toNat = umem_len.toNat - csz.toNat :=
            UInt64.toNat_sub_of_le umem_len csz hcu
          have hb0 : UInt64.ofNat (offset.toNat % csz.toNat) = 0 := by
            apply UInt64.eq_of_toBitVec_eq; apply BitVec.eq_of_toNat_eq
            change (UInt64.ofNat (offset.toNat % csz.toNat)).toNat = 0
            rw [hoff_nat, hrem0]
          simp only [Bool.and_eq_true, beq_iff_eq, decide_eq_true_eq]
          exact ⟨⟨hb0, hcu⟩, UInt64.le_iff_toNat_le.mpr (by omega)⟩
        simp only [hf_b, Bool.not_false, ↓reduceIte, decide_eq_false hfalse]
    · have hc0 : ¬(0 < csz.toNat) := fun hp => hcsz (UInt64.lt_iff_toNat_lt.mpr hp)
      have htrue : 0 < umem_len.toNat ∧ offset.toNat ≤ umem_len.toNat ∧
          (0 < csz.toNat → offset.toNat % csz.toNat = 0 ∧
            offset.toNat + csz.toNat ≤ umem_len.toNat) :=
        ⟨hbase.1, hbase.2, fun hp => absurd hp hc0⟩
      rw [if_neg hcsz]
      simp only [decide_eq_true htrue]
  · have hnspan : ¬(
        0 < umem_len.toNat ∧
        (0 : UInt64).toNat ≤ (if csz > 0 && csz < 2048 then csz else 2048).toNat ∧
        offset.toNat + (0 : UInt64).toNat ≤ umem_len.toNat ∧
        (0 < csz.toNat → offset.toNat % csz.toNat + (0 : UInt64).toNat ≤ csz.toNat)) :=
      fun h => hbase ⟨h.1, by omega⟩
    have hnfill : ¬(0 < umem_len.toNat ∧ offset.toNat ≤ umem_len.toNat ∧
        (0 < csz.toNat → offset.toNat % csz.toNat = 0 ∧
          offset.toNat + csz.toNat ≤ umem_len.toNat)) :=
      fun h => hbase ⟨h.1, h.2.1⟩
    simp only [decide_eq_false hnspan, Bool.not_false, ↓reduceIte,
      decide_eq_false hnfill]

-- ---- net/tunnel_internal.goose: CIDR zero host bits -------------------------

private def hostBitsOk : List UInt8 → Int64 → Bool
  | [], _ => true
  | b :: bs, rem =>
    if (b &&& WingModels.NetTunnel.host_mask_for_rem_bits rem) == 0 then
      hostBitsOk bs (if rem > 8 then rem - 8 else 0)
    else false

private theorem int_bmod_64_self (x : Int) (h1 : -(2 ^ 63 : Int) ≤ x) (h2 : x < (2 ^ 63 : Int)) :
    Int.bmod x (2 ^ 64 : Nat) = x := by
  have hp : ((2 ^ 64 : Nat) : Int) = 18446744073709551616 := rfl
  have hh : (2 ^ 63 : Int) = 9223372036854775808 := rfl
  unfold Int.bmod; dsimp only; rw [hp]
  by_cases hn : x < 0
  · have hm : x % 18446744073709551616 = x + 18446744073709551616 := by
      rw [← Int.add_emod_right x 18446744073709551616, Int.emod_eq_of_lt (by omega) (by omega)]
    rw [hm, ite_eq_right (by omega)]; omega
  · rw [Int.emod_eq_of_lt (by omega) (by omega), ite_eq_left (by omega)]

private theorem hostBitsOk_iff (bs : List UInt8) (r : Nat) (hr : r < 256) :
    hostBitsOk bs (Int64.ofNat r) = true ↔
      ∀ (i : Nat) (hi : i < bs.length),
        (bs[i]'hi &&& WingModels.NetTunnel.host_mask_for_rem_bits (Int64.ofNat (r - 8 * i))) = 0 := by
  induction bs generalizing r with
  | nil => simp [hostBitsOk]
  | cons b bs ih =>
    unfold hostBitsOk
    have hnext : (if Int64.ofNat r > 8 then Int64.ofNat r - 8 else 0) = Int64.ofNat (r - 8) := by
      have hrt : (Int64.ofNat r).toInt = (r : Int) := int64_toInt_ofNat_lt (by omega)
      by_cases hgt : 8 < r
      · have hgt' : Int64.ofNat r > 8 := Int64.lt_iff_toInt_lt.mpr (by
          change (8 : Int) < (Int64.ofNat r).toInt; omega)
        rw [if_pos hgt']
        apply Int64.toBitVec_inj.mp; apply BitVec.eq_of_toInt_eq
        change (Int64.ofNat r - 8).toInt = (Int64.ofNat (r - 8)).toInt
        rw [Int64.toInt_sub, hrt, show (8 : Int64).toInt = 8 from rfl,
          int_bmod_64_self _ (by omega) (by omega), int64_toInt_ofNat_lt (by omega)]
        omega
      · have hngt' : ¬(Int64.ofNat r > 8) := fun hh => by
          have := Int64.lt_iff_toInt_lt.mp hh
          change (8 : Int) < (Int64.ofNat r).toInt at this; omega
        rw [if_neg hngt', show r - 8 = 0 by omega]; rfl
    rw [hnext]
    by_cases hb : (b &&& WingModels.NetTunnel.host_mask_for_rem_bits (Int64.ofNat r)) = 0
    · simp only [hb, beq_self_eq_true, ↓reduceIte, ih (r - 8) (by omega)]
      constructor
      · intro h i hi
        cases i with
        | zero => simpa using hb
        | succ k =>
          have hk : k < bs.length := by simp at hi; omega
          simpa [show r - 8 - 8 * k = r - 8 * (k + 1) by omega] using h k hk
      · intro h k hk
        have hkp := h (k + 1) (by simp only [List.length_cons]; omega)
        simp only [List.getElem_cons_succ, show r - 8 * (k + 1) = r - 8 - 8 * k by omega] at hkp
        exact hkp
    · simp only [beq_false_of_ne hb, Bool.false_eq_true, ↓reduceIte]
      constructor
      · intro hc; cases hc
      · intro h
        exact absurd (by simpa using h 0 (Nat.zero_lt_succ _)) hb

theorem has_zero_host_bits_iff (ip : Array UInt8) (prefix_len : UInt8) :
    WingModels.NetTunnel.has_zero_host_bits ip prefix_len = true ↔
      ∀ (i : Nat) (hi : i < ip.size),
        (ip[i]'hi &&&
          WingModels.NetTunnel.host_mask_for_rem_bits (Int64.ofNat (prefix_len.toNat - 8 * i))) = 0 := by
  have hcast : (Hiss.cast prefix_len : Int64) = Int64.ofNat prefix_len.toNat := by
    apply Int64.toBitVec_inj.mp; apply BitVec.eq_of_toInt_eq
    change (BitVec.ofInt 64 (prefix_len.toNat : Int)).toInt = (Int64.ofNat prefix_len.toNat).toInt
    rw [BitVec.ofInt_natCast]; rfl
  have hfor : ∀ (l : List UInt8) (rem : Int64),
      (Id.run do
        let mut r := rem
        for b in l do
          let mask := WingModels.NetTunnel.host_mask_for_rem_bits r
          if !((b &&& mask) == 0) then
            return false
          r := (if r > 8 then r - 8 else 0)
        return true) = hostBitsOk l rem := by
    intro l rem
    induction l generalizing rem with
    | nil => rfl
    | cons b bs ih =>
      unfold hostBitsOk
      cases h : ((b &&& WingModels.NetTunnel.host_mask_for_rem_bits rem) == 0)
      · simp only [Id.run, List.forIn_cons, bind, pure, Pure.pure, h, Bool.not_false,
          Bool.false_eq_true, ↓reduceIte]
      · simp only [Id.run, List.forIn_cons, bind, pure, Pure.pure, h, Bool.not_true,
          Bool.false_eq_true, ↓reduceIte]
        exact ih (if rem > 8 then rem - 8 else 0)
  unfold WingModels.NetTunnel.has_zero_host_bits
  rw [hcast]
  have hbridge : (Id.run do
      let mut rem := Int64.ofNat prefix_len.toNat
      for b in ip do
        let mask := WingModels.NetTunnel.host_mask_for_rem_bits rem
        if !((b &&& mask) == 0) then
          return false
        rem := (if rem > 8 then rem - 8 else 0)
      return true) = hostBitsOk ip.toList (Int64.ofNat prefix_len.toNat) := by
    rw [← hfor ip.toList (Int64.ofNat prefix_len.toNat)]
    simp only [Id.run]
    rw [← Array.forIn_toList (m := Id)]
  change (Id.run do
      let mut rem := Int64.ofNat prefix_len.toNat
      for b in ip do
        let mask := WingModels.NetTunnel.host_mask_for_rem_bits rem
        if !((b &&& mask) == 0) then
          return false
        rem := (if rem > 8 then rem - 8 else 0)
      return true) = true ↔ _
  rw [hbridge, hostBitsOk_iff ip.toList prefix_len.toNat prefix_len.toBitVec.isLt]
  constructor
  · intro h i hi
    have := h i (by simpa using hi)
    simpa [Array.getElem_toList] using this
  · intro h i hi
    have := h i (by simpa using hi)
    simpa [Array.getElem_toList] using this

-- ---- proxy/headers_internal.goose: standard H2 request pseudo whitelist -----

theorem is_standard_h2_request_pseudo_iff (name : Array UInt8) :
    WingModels.ProxyHeaders.is_standard_h2_request_pseudo name = true ↔
      name = #[58, 109, 101, 116, 104, 111, 100] ∨
      name = #[58, 115, 99, 104, 101, 109, 101] ∨
      name = #[58, 97, 117, 116, 104, 111, 114, 105, 116, 121] ∨
      name = #[58, 112, 97, 116, 104] ∨
      name = #[58, 112, 114, 111, 116, 111, 99, 111, 108] := by
  unfold WingModels.ProxyHeaders.is_standard_h2_request_pseudo
  dsimp only [Id.run, pure, Pure.pure]
  simp only [Bool.or_eq_true, beq_iff_eq, or_assoc]

theorem is_standard_h2_request_pseudo_rejects_invalid :
    WingModels.ProxyHeaders.is_standard_h2_request_pseudo #[58, 115, 116, 97, 116, 117, 115] = false ∧
    WingModels.ProxyHeaders.is_standard_h2_request_pseudo #[99, 111, 110, 110, 101, 99, 116, 105, 111, 110] = false ∧
    WingModels.ProxyHeaders.is_standard_h2_request_pseudo #[104, 111, 115, 116] = false ∧
    WingModels.ProxyHeaders.is_standard_h2_request_pseudo #[] = false :=
  ⟨by decide, by decide, by decide, by decide⟩

-- ---- dns/internal.goose: validate_svc_params_framing (RFC 9460 §2.1) ------

private theorem res_forIn_loop_ind {β : Type}
    (init : β) (f : Unit → β → Res (ForInStep β))
    (inv : β → Prop) (post : β → Prop) (var : β → Nat)
    (hinit : inv init)
    (hstep : ∀ b, inv b →
      ∃ r, f () b = Except.ok r ∧
        match r with
        | ForInStep.yield b' => inv b' ∧ var b' < var b
        | ForInStep.done b' => post b') :
    ∃ b, forIn Lean.Loop.mk init f = Except.ok b ∧ post b := by
  let linv : Std.Do.WhileInvariant β β
      (Std.Do.PostShape.except Hiss.Abort Std.Do.PostShape.pure) :=
    Std.Do.PostCond.noThrow fun
      | Sum.inl b => Std.Do.SPred.pure (inv b)
      | Sum.inr b => Std.Do.SPred.pure (post b)
  let meas : Std.Do.WhileVariant β
      (Std.Do.PostShape.except Hiss.Abort Std.Do.PostShape.pure) :=
    fun b => ⟨var b⟩
  have htriple : Std.Do.Triple (forIn Lean.Loop.mk init f)
      (linv.fst (Sum.inl init))
      (Std.Do.PostCond.noThrow fun b => Std.Do.SPred.pure (post b)) := by
    apply Std.Do.Spec.forIn_loop (inv := linv) (measure := meas)
    intro b mb
    dsimp only [Std.Do.Triple, linv, meas, Std.Do.WhileInvariant, Std.Do.WhileVariant,
      Std.Do.PostCond.noThrow, Std.Do.SPred.pure, Std.Do.wp, Std.Do.WP.wp]
    rintro ⟨hmb, hinv⟩
    obtain ⟨r, hr, hrm⟩ := hstep b hinv
    rw [hr]
    cases r with
    | yield b' =>
      have hmb' : var b = mb := by simpa [meas] using hmb.symm
      exact ⟨var b', rfl, hmb' ▸ hrm.2, hrm.1⟩
    | done b' =>
      exact hrm
  dsimp only [Std.Do.Triple, linv, Std.Do.PostCond.noThrow, Std.Do.SPred.pure,
    Std.Do.wp, Std.Do.WP.wp] at htriple
  have hrun := htriple hinit
  cases hres : forIn Lean.Loop.mk init f with
  | error e =>
    rw [hres] at hrun
    exact False.elim hrun
  | ok b =>
    rw [hres] at hrun
    exact ⟨b, rfl, hrun⟩

private theorem res_forIn_loop_bind_prop {β γ : Type}
    {init : β} {f : Unit → β → Res (ForInStep β)}
    {k : β → Res γ} {P : Res γ → Prop}
    (inv : β → Prop) (post : β → Prop) (var : β → Nat)
    (hinit : inv init)
    (hstep : ∀ b, inv b →
      ∃ r, f () b = Except.ok r ∧
        match r with
        | ForInStep.yield b' => inv b' ∧ var b' < var b
        | ForInStep.done b' => post b')
    (hcont : ∀ b, post b → P (k b)) :
    P (forIn Lean.Loop.mk init f >>= k) := by
  obtain ⟨b, hb, hpost⟩ := res_forIn_loop_ind init f inv post var hinit hstep
  rw [hb]
  dsimp only [bind, Bind.bind, Except.bind]
  exact hcont b hpost

private def readBeU16Nat (s : Array UInt8) (off : Nat) : Nat :=
  if h : off + 1 < s.size then
    (s[off]'(by omega)).toNat * 256 + (s[off + 1]'h).toNat
  else
    0

private theorem readBeU16Nat_lt (s : Array UInt8) (off : Nat) :
    readBeU16Nat s off < 65536 := by
  unfold readBeU16Nat
  split
  · next h =>
    have h0 : (s[off]'(by omega)).toNat < 256 := (s[off]'(by omega)).toBitVec.isLt
    have h1 : (s[off + 1]'h).toNat < 256 := (s[off + 1]'h).toBitVec.isLt
    omega
  · omega

private theorem uint16_be_pack_eq (b0 b1 : UInt8) :
    ((Hiss.shl (Hiss.cast b0 : UInt16) 8) ||| (Hiss.cast b1 : UInt16)) =
      UInt16.ofNat (b0.toNat * 256 + b1.toNat) := by
  have h0 : b0.toNat < 256 := b0.toBitVec.isLt
  have h1 : b1.toNat < 256 := b1.toBitVec.isLt
  have hc0 : (Hiss.cast b0 : UInt16).toNat = b0.toNat := by
    change (BitVec.ofInt 16 (b0.toNat : Int)).toNat = b0.toNat
    rw [BitVec.toNat_ofInt, show ((2 ^ 16 : Nat) : Int) = ((65536 : Nat) : Int) from rfl,
      ← Int.natCast_emod, Int.toNat_natCast]
    exact Nat.mod_eq_of_lt (by omega)
  have hc1 : (Hiss.cast b1 : UInt16).toNat = b1.toNat := by
    change (BitVec.ofInt 16 (b1.toNat : Int)).toNat = b1.toNat
    rw [BitVec.toNat_ofInt, show ((2 ^ 16 : Nat) : Int) = ((65536 : Nat) : Int) from rfl,
      ← Int.natCast_emod, Int.toNat_natCast]
    exact Nat.mod_eq_of_lt (by omega)
  have hs0 : (Hiss.shl (Hiss.cast b0 : UInt16) 8).toNat = b0.toNat * 256 := by
    change (BitVec.ofInt 16
      ((Hiss.cast b0 : UInt16).toNat * (2 ^ (Int.emod 8 16).toNat : Nat))).toNat =
      b0.toNat * 256
    rw [hc0, show (Int.emod 8 16).toNat = 8 by decide, show (2 ^ 8 : Nat) = 256 by decide,
      BitVec.toNat_ofInt, show ((2 ^ 16 : Nat) : Int) = ((65536 : Nat) : Int) from rfl]
    simp only [Int.ofNat_eq_natCast, ← Int.natCast_mul, ← Int.natCast_emod, Int.toNat_natCast]
    exact Nat.mod_eq_of_lt (by omega)
  apply UInt16.eq_of_toBitVec_eq; apply BitVec.eq_of_toNat_eq
  change ((Hiss.shl (Hiss.cast b0 : UInt16) 8).toBitVec ||| (Hiss.cast b1 : UInt16).toBitVec).toNat =
    (BitVec.ofNat 16 (b0.toNat * 256 + b1.toNat)).toNat
  rw [BitVec.toNat_or, BitVec.toNat_ofNat]
  change (Hiss.shl (Hiss.cast b0 : UInt16) 8).toNat ||| (Hiss.cast b1 : UInt16).toNat =
    (b0.toNat * 256 + b1.toNat) % 2 ^ 16
  rw [hs0, hc1, Nat.mod_eq_of_lt (by omega)]
  apply Nat.eq_of_testBit_eq
  intro i
  rw [Nat.testBit_or]
  by_cases hi : i < 8
  · have hdiv : (b0.toNat * 256) / 2 ^ i = b0.toNat * 2 ^ (8 - i) := by
      have hpow : (256 : Nat) = 2 ^ i * 2 ^ (8 - i) := by
        rw [show (256 : Nat) = 2 ^ 8 by decide, ← Nat.pow_add]; congr 1; omega
      rw [hpow, show b0.toNat * (2 ^ i * 2 ^ (8 - i)) = (b0.toNat * 2 ^ (8 - i)) * 2 ^ i by
          rw [Nat.mul_comm (2 ^ i), ← Nat.mul_assoc],
        Nat.mul_div_cancel _ (Nat.pow_pos (by omega))]
    have hlo : (b0.toNat * 256).testBit i = false := by
      rw [Nat.testBit_eq_decide_div_mod_eq, hdiv,
        show 2 ^ (8 - i) = 2 * 2 ^ (7 - i) by rw [← Nat.pow_succ']; congr 1; omega]
      have hmod0 : b0.toNat * (2 * 2 ^ (7 - i)) % 2 = 0 := by
        rw [Nat.mul_left_comm, Nat.mul_mod_right]
      simp [hmod0]
    have hmod : (b0.toNat * 256 + b1.toNat) % 2 ^ 8 = b1.toNat := by
      rw [Nat.add_comm, show (256 : Nat) = 2 ^ 8 by decide,
        Nat.add_mul_mod_self_right, Nat.mod_eq_of_lt h1]
    have hm := Nat.testBit_mod_two_pow (b0.toNat * 256 + b1.toNat) 8 i
    rw [hmod, decide_eq_true hi, Bool.true_and] at hm
    rw [hlo, Bool.false_or, hm]
  · have hhi1 : b1.toNat.testBit i = false :=
      Nat.testBit_lt_two_pow (Nat.lt_of_lt_of_le (show b1.toNat < 2 ^ 8 from h1)
        (Nat.pow_le_pow_right (by omega) (by omega)))
    rw [hhi1, Bool.or_false, Nat.testBit_eq_decide_div_mod_eq, Nat.testBit_eq_decide_div_mod_eq]
    rw [show 2 ^ i = 2 ^ 8 * 2 ^ (i - 8) by rw [← Nat.pow_add]; congr 1; omega,
      ← Nat.div_div_eq_div_mul, ← Nat.div_div_eq_div_mul,
      Nat.add_comm (b0.toNat * 256) b1.toNat, show (256 : Nat) = 2 ^ 8 by decide,
      Nat.add_mul_div_right _ _ (by decide), Nat.div_eq_of_lt h1, Nat.zero_add,
      Nat.mul_div_cancel _ (by decide)]

private theorem read_dns_u16_spec (s : Array UInt8) (off : Int64)
    (hs : s.size < 2 ^ 63) (h0 : 0 ≤ off.toInt) (h2 : off.toInt.toNat + 2 ≤ s.size) :
    WingModels.DnsInternal.read_dns_u16 s off =
      Except.ok (UInt16.ofNat (readBeU16Nat s off.toInt.toNat)) := by
  unfold WingModels.DnsInternal.read_dns_u16
  have hlt_s : (Hiss.len s).toInt = (s.size : Int) := int64_toInt_ofNat_lt hs
  have hnot_neg : ¬(off < 0) := by
    intro hlt; have := Int64.lt_iff_toInt_lt.mp hlt; change off.toInt < 0 at this; omega
  have hnot_gt : ¬(off > Hiss.len s) := by
    intro hgt; have := Int64.lt_iff_toInt_lt.mp hgt; omega
  have hsl : Hiss.slice s off (Hiss.len s) =
      Except.ok (s.extract off.toInt.toNat s.size) := by
    rw [slice_of_bounds s off (Hiss.len s) h0 (by omega) (by omega)]
    have hb_eq : (Hiss.len s).toInt.toNat = s.size := by omega
    rw [hb_eq]
  let tail := s.extract off.toInt.toNat s.size
  have htsz : tail.size = s.size - off.toInt.toNat := by
    dsimp [tail]; simp [Array.size_extract]
  have hnot_short : ¬(Hiss.len tail < 2) := by
    intro hlt
    have ht := Int64.lt_iff_toInt_lt.mp hlt
    change (Int64.ofNat tail.size).toInt < 2 at ht
    rw [int64_toInt_ofNat_lt (by omega)] at ht
    omega
  have hg0 : Hiss.get tail 0 = Except.ok (s[off.toInt.toNat]'(by omega)) := by
    rw [get_of_bounds tail 0 (by decide) (by change 0 < tail.size; omega)]
    congr 1
    dsimp [tail]
    rw [Array.getElem_extract]
    simp
  have hg1 : Hiss.get tail 1 = Except.ok (s[off.toInt.toNat + 1]'(by omega)) := by
    rw [get_of_bounds tail 1 (by decide) (by change 1 < tail.size; omega)]
    congr 1
    dsimp [tail]
    rw [Array.getElem_extract]
  simp only [show decide (off < 0) = false from decide_eq_false hnot_neg,
    show decide (off > Hiss.len s) = false from decide_eq_false hnot_gt,
    Bool.or_false, ↓reduceIte, hsl, bind, Bind.bind, Except.bind,
    pure, Pure.pure, Except.pure]
  change (do
    if Hiss.len tail < 2 then pure (0 : UInt16)
    else pure ((Hiss.shl (Hiss.cast (← Hiss.get tail 0) : UInt16) 8) |||
      (Hiss.cast (← Hiss.get tail 1) : UInt16))) = _
  rw [if_neg hnot_short]
  simp only [hg0, hg1, bind, Bind.bind, Except.bind, pure, Pure.pure, Except.pure]
  unfold readBeU16Nat
  rw [dite_eq_left (by omega)]
  exact congrArg Except.ok (uint16_be_pack_eq _ _)

private theorem int32_cast_u16_toInt (u : UInt16) :
    (Hiss.cast u : Int32).toInt = (u.toNat : Int) := by
  have hlt : u.toNat < 2 ^ 16 := u.toBitVec.isLt
  have hbv : (Hiss.cast u : Int32).toBitVec = BitVec.ofInt 32 (u.toNat : Int) := rfl
  have h232 : ((2 ^ 32 : Nat) : Int) = (4294967296 : Int) := rfl
  rw [Int32.toInt, hbv, BitVec.toInt_eq_toNat_bmod, BitVec.toNat_ofInt, h232,
    Int.emod_eq_of_lt (by omega) (by omega), Int.toNat_natCast]
  unfold Int.bmod; dsimp only
  rw [h232, Int.emod_eq_of_lt (by omega) (by omega), ite_eq_left (by omega)]

private theorem int64_cast_u16_toInt (u : UInt16) :
    (Hiss.cast u : Int64).toInt = (u.toNat : Int) := by
  have hlt : u.toNat < 2 ^ 16 := u.toBitVec.isLt
  have hbv : (Hiss.cast u : Int64).toBitVec = BitVec.ofInt 64 (u.toNat : Int) := rfl
  have h264 : ((2 ^ 64 : Nat) : Int) = (18446744073709551616 : Int) := rfl
  rw [Int64.toInt, hbv, BitVec.toInt_eq_toNat_bmod, BitVec.toNat_ofInt, h264,
    Int.emod_eq_of_lt (by omega) (by omega), Int.toNat_natCast]
  unfold Int.bmod; dsimp only
  rw [h264, Int.emod_eq_of_lt (by omega) (by omega), ite_eq_left (by omega)]

inductive SvcParamsParse (rdata : Array UInt8) : Nat → Int → Prop where
  | done (off : Nat) (lastKey : Int) (heq : off = rdata.size) :
      SvcParamsParse rdata off lastKey
  | cons (off : Nat) (lastKey : Int)
      (h4 : off + 4 ≤ rdata.size)
      (hgt : (readBeU16Nat rdata off : Int) ≥ lastKey + 1)
      (hlt : (readBeU16Nat rdata off : Int) ≤ 65535 - 1)
      (hbound : off + 4 + readBeU16Nat rdata (off + 2) ≤ rdata.size)
      (hrest : SvcParamsParse rdata (off + 4 + readBeU16Nat rdata (off + 2))
        (readBeU16Nat rdata off)) :
      SvcParamsParse rdata off lastKey

private def svcParamsOk (rdata : Array UInt8) (off : Nat) (lastKey : Int) : Bool :=
  if off + 4 ≤ rdata.size then
    let key : Int := readBeU16Nat rdata off
    let valLen : Nat := readBeU16Nat rdata (off + 2)
    if key > lastKey ∧ key < 65535 ∧ off + 4 + valLen ≤ rdata.size then
      svcParamsOk rdata (off + 4 + valLen) key
    else
      false
  else
    off == rdata.size
termination_by rdata.size - off

private theorem svcParamsOk_iff_parse (rdata : Array UInt8) (off : Nat) (lastKey : Int) :
    svcParamsOk rdata off lastKey = true ↔ SvcParamsParse rdata off lastKey := by
  constructor
  · intro hok
    unfold svcParamsOk at hok
    by_cases h4 : off + 4 ≤ rdata.size
    · rw [if_pos h4] at hok
      dsimp only at hok
      by_cases hcond :
          (readBeU16Nat rdata off : Int) > lastKey ∧
          (readBeU16Nat rdata off : Int) < 65535 ∧
          off + 4 + readBeU16Nat rdata (off + 2) ≤ rdata.size
      · rw [if_pos hcond] at hok
        exact SvcParamsParse.cons off lastKey h4 (by omega) (by omega) hcond.2.2
          ((svcParamsOk_iff_parse rdata (off + 4 + readBeU16Nat rdata (off + 2))
            (readBeU16Nat rdata off)).mp hok)
      · rw [if_neg hcond] at hok; exact Bool.noConfusion hok
    · rw [if_neg h4] at hok
      exact SvcParamsParse.done off lastKey (beq_iff_eq.mp hok)
  · intro hp
    induction hp with
    | done off lastKey heq =>
      unfold svcParamsOk
      rw [if_neg (by omega)]
      exact beq_iff_eq.mpr heq
    | cons off lastKey h4 hgt hlt hbound _ ih =>
      unfold svcParamsOk
      rw [if_pos h4]
      dsimp only
      rw [if_pos ⟨by omega, by omega, hbound⟩]
      exact ih
termination_by rdata.size - off

theorem validate_svc_params_framing_spec (rdata : Array UInt8)
    (hsz : rdata.size + 65540 < 2 ^ 63) :
    WingModels.DnsInternal.validate_svc_params_framing rdata =
      Except.ok (svcParamsOk rdata 0 (-1)) := by
  unfold WingModels.DnsInternal.validate_svc_params_framing
  have hlen : (Hiss.len rdata).toInt = (rdata.size : Int) := int64_toInt_ofNat_lt (by omega)
  let inv : Option Bool × Int64 × Int32 → Prop := fun st =>
    st.1 = none ∧
    0 ≤ st.2.1.toInt ∧
    st.2.1.toInt.toNat ≤ rdata.size ∧
    -1 ≤ st.2.2.toInt ∧
    st.2.2.toInt < 65535 ∧
    svcParamsOk rdata st.2.1.toInt.toNat st.2.2.toInt = svcParamsOk rdata 0 (-1)
  let post : Option Bool × Int64 × Int32 → Prop := fun st =>
    match st.1 with
    | some b => b = svcParamsOk rdata 0 (-1)
    | none => (st.2.1 == Hiss.len rdata) = svcParamsOk rdata 0 (-1)
  let var : Option Bool × Int64 × Int32 → Nat := fun st =>
    rdata.size - st.2.1.toInt.toNat
  have hinit : inv (none, (0 : Int64), (-1 : Int32)) := by
    refine ⟨rfl, by decide, by show (0 : Nat) ≤ rdata.size; exact Nat.zero_le _,
      by decide, by decide, rfl⟩
  dsimp only
  apply res_forIn_loop_bind_prop (inv := inv) (post := post) (var := var)
    (P := fun res => res = Except.ok (svcParamsOk rdata 0 (-1))) hinit
  · intro st hst
    rcases hst with ⟨hret, hoff0, hoff_le, hlk0, hlk_lt, hok_eq⟩
    let off : Int64 := st.2.1
    let last_key : Int32 := st.2.2
    let p : Nat := off.toInt.toNat
    have hoff0' : 0 ≤ off.toInt := hoff0
    have hoff_le' : p ≤ rdata.size := hoff_le
    have hlk0' : -1 ≤ last_key.toInt := hlk0
    have hlk_lt' : last_key.toInt < 65535 := hlk_lt
    have hp_eq : off.toInt = (p : Int) := by dsimp [p]; omega
    have hoff4 : (off + (4 : Int64)).toInt = (p : Int) + 4 := by
      rw [Int64.toInt_add, hp_eq, show (4 : Int64).toInt = 4 from rfl,
        int_bmod_64_self _ (by omega) (by omega)]
    by_cases hloop : (off + (4 : Int64)) <= Hiss.len rdata
    · have hp4 : p + 4 ≤ rdata.size := by
        have ht := Int64.le_iff_toInt_le.mp hloop; omega
      have hoff2 : (off + (2 : Int64)).toInt = (p : Int) + 2 := by
        rw [Int64.toInt_add, hp_eq, show (2 : Int64).toInt = 2 from rfl,
          int_bmod_64_self _ (by omega) (by omega)]
      have hkey_read := read_dns_u16_spec rdata off (by omega) hoff0' (by omega)
      have hval_read := read_dns_u16_spec rdata (off + 2) (by omega) (by omega) (by omega)
      let keyNat := readBeU16Nat rdata p
      let valNat := readBeU16Nat rdata (p + 2)
      have hkey_lt : keyNat < 65536 := readBeU16Nat_lt rdata p
      have hval_lt : valNat < 65536 := readBeU16Nat_lt rdata (p + 2)
      have hkey_cast : (Hiss.cast (UInt16.ofNat keyNat) : Int32).toInt = (keyNat : Int) := by
        rw [int32_cast_u16_toInt]
        change ((keyNat % 65536 : Nat) : Int) = (keyNat : Int)
        rw [Nat.mod_eq_of_lt hkey_lt]
      have hval_cast : (Hiss.cast (UInt16.ofNat valNat) : Int64).toInt = (valNat : Int) := by
        rw [int64_cast_u16_toInt]
        change ((valNat % 65536 : Nat) : Int) = (valNat : Int)
        rw [Nat.mod_eq_of_lt hval_lt]
      let key32 : Int32 := Hiss.cast (UInt16.ofNat keyNat)
      let val64 : Int64 := Hiss.cast (UInt16.ofNat valNat)
      have hkey32_toInt : key32.toInt = (keyNat : Int) := hkey_cast
      have hval64_toInt : val64.toInt = (valNat : Int) := hval_cast
      have hoff_val : ((off + (4 : Int64)) + val64).toInt = (p : Int) + 4 + (valNat : Int) := by
        rw [Int64.toInt_add, hoff4, hval64_toInt, int_bmod_64_self _ (by omega) (by omega)]
      have hstep_ok :
          (((key32 > last_key) && (key32 < (65535 : Int32))) &&
            (((off + (4 : Int64)) + val64) <= Hiss.len rdata)) = true ↔
          ((keyNat : Int) > last_key.toInt ∧ (keyNat : Int) < 65535 ∧
            p + 4 + valNat ≤ rdata.size) := by
        simp only [Bool.and_eq_true, decide_eq_true_eq, gt_iff_lt,
          Int32.lt_iff_toInt_lt, Int64.le_iff_toInt_le]
        change ((last_key.toInt < key32.toInt ∧ key32.toInt < 65535) ∧
          ((off + 4) + val64).toInt ≤ (Hiss.len rdata).toInt) ↔ _
        omega
      have hp2_nat : (off + (2 : Int64)).toInt.toNat = p + 2 := by omega
      have hloop_st : (st.2.1 + (4 : Int64)) <= Hiss.len rdata := hloop
      by_cases hcond : (keyNat : Int) > last_key.toInt ∧ (keyNat : Int) < 65535 ∧
          p + 4 + valNat ≤ rdata.size
      · have hct : (((key32 > last_key) && (key32 < (65535 : Int32))) &&
            (((off + (4 : Int64)) + val64) <= Hiss.len rdata)) = true :=
          hstep_ok.mpr hcond
        refine ⟨ForInStep.yield (none, (off + (4 : Int64)) + val64, key32), ?_, ?_⟩
        · dsimp only [off, last_key, p, key32, val64, keyNat, valNat] at hkey_read hval_read hp2_nat hct
          simp only [hloop_st, ↓reduceIte, bind, Bind.bind, Except.bind, pure, Pure.pure, Except.pure]
          rw [hkey_read, hval_read]
          simp only [hp2_nat, hct, Bool.not_true, Bool.false_eq_true, ↓reduceIte,
            bind, Bind.bind, Except.bind, pure, Pure.pure, Except.pure]
          rfl
        · refine ⟨⟨rfl, by change 0 ≤ ((off + (4 : Int64)) + val64).toInt; omega,
            by change ((off + (4 : Int64)) + val64).toInt.toNat ≤ rdata.size; omega,
            by change -1 ≤ key32.toInt; omega,
            by change key32.toInt < 65535; omega, ?_⟩,
            by dsimp [var]; change rdata.size - ((off + (4 : Int64)) + val64).toInt.toNat <
                rdata.size - p; omega⟩
          have hoff_next : ((off + (4 : Int64)) + val64).toInt.toNat = p + 4 + valNat := by omega
          change svcParamsOk rdata ((off + (4 : Int64)) + val64).toInt.toNat key32.toInt = _
          rw [hoff_next, hkey32_toInt, ← hok_eq]
          have hok_step : svcParamsOk rdata p last_key.toInt =
              svcParamsOk rdata (p + 4 + valNat) keyNat := by
            rw [svcParamsOk, if_pos hp4]
            dsimp only
            rw [if_pos hcond]
          exact hok_step.symm
      · have hcf : (((key32 > last_key) && (key32 < (65535 : Int32))) &&
            (((off + (4 : Int64)) + val64) <= Hiss.len rdata)) = false :=
          Bool.eq_false_iff.mpr (fun h => hcond (hstep_ok.mp h))
        refine ⟨ForInStep.done (some false, off + (4 : Int64), last_key), ?_, ?_⟩
        · dsimp only [off, last_key, p, key32, val64, keyNat, valNat] at hkey_read hval_read hp2_nat hcf
          simp only [hloop_st, ↓reduceIte, bind, Bind.bind, Except.bind, pure, Pure.pure, Except.pure]
          rw [hkey_read, hval_read]
          simp only [hp2_nat, hcf, Bool.not_false, ↓reduceIte,
            bind, Bind.bind, Except.bind, pure, Pure.pure, Except.pure]
          rfl
        · dsimp [post]
          rw [← hok_eq]
          symm
          unfold svcParamsOk
          rw [if_pos hp4]
          dsimp only
          rw [if_neg hcond]
    · have hnot4 : ¬(p + 4 ≤ rdata.size) := by
        intro hp4; exact hloop (Int64.le_iff_toInt_le.mpr (by omega))
      have hnot_loop_st : ¬((st.2.1 + (4 : Int64)) <= Hiss.len rdata) := hloop
      refine ⟨ForInStep.done (none, off, last_key), ?_, ?_⟩
      · simp only [hnot_loop_st, ↓reduceIte, bind, Bind.bind, Except.bind,
          pure, Pure.pure, Except.pure]
        rfl
      · dsimp [post]
        rw [← hok_eq]
        unfold svcParamsOk
        rw [if_neg hnot4]
        change (off == Hiss.len rdata) = (p == rdata.size)
        by_cases heq : p = rdata.size
        · have hoff_len : off = Hiss.len rdata := by
            apply Int64.toBitVec_inj.mp; apply BitVec.eq_of_toInt_eq
            change off.toInt = (Hiss.len rdata).toInt; omega
          rw [beq_iff_eq.mpr hoff_len, beq_iff_eq.mpr heq]
        · have hoff_ne : off ≠ Hiss.len rdata := by
            intro h; have := congrArg Int64.toInt h; omega
          rw [Bool.eq_false_iff.mpr (fun h => hoff_ne (beq_iff_eq.mp h)),
            Bool.eq_false_iff.mpr (fun h => heq (beq_iff_eq.mp h))]
  · intro r hpost
    rcases r with ⟨rv, roff, rlk⟩
    cases rv with
    | some b =>
      dsimp [post] at hpost
      exact congrArg Except.ok hpost
    | none =>
      dsimp [post] at hpost
      exact congrArg Except.ok hpost

theorem validate_svc_params_framing_iff (rdata : Array UInt8)
    (hsz : rdata.size + 65540 < 2 ^ 63) :
    WingModels.DnsInternal.validate_svc_params_framing rdata = Except.ok true ↔
      SvcParamsParse rdata 0 (-1) := by
  rw [validate_svc_params_framing_spec rdata hsz]
  constructor
  · intro h; injection h with hok; exact (svcParamsOk_iff_parse rdata 0 (-1)).mp hok
  · intro hp; exact congrArg Except.ok ((svcParamsOk_iff_parse rdata 0 (-1)).mpr hp)

theorem validate_svc_params_framing_rejects_reserved_key (rdata : Array UInt8)
    (hsz : rdata.size + 65540 < 2 ^ 63) (h4 : 4 ≤ rdata.size)
    (hk : readBeU16Nat rdata 0 = 65535) :
    WingModels.DnsInternal.validate_svc_params_framing rdata = Except.ok false := by
  rw [validate_svc_params_framing_spec rdata hsz]
  unfold svcParamsOk
  rw [if_pos (by omega)]
  dsimp only
  rw [if_neg (by omega)]

theorem validate_svc_params_framing_rejects_truncated_val (rdata : Array UInt8)
    (hsz : rdata.size + 65540 < 2 ^ 63) (h4 : 4 ≤ rdata.size)
    (htrunc : 4 + readBeU16Nat rdata 2 > rdata.size) :
    WingModels.DnsInternal.validate_svc_params_framing rdata = Except.ok false := by
  rw [validate_svc_params_framing_spec rdata hsz]
  unfold svcParamsOk
  rw [if_pos (by omega)]
  dsimp only
  simp only [Nat.zero_add]
  rw [if_neg (by omega)]

theorem validate_svc_params_framing_rejects_trailing_bytes (rdata : Array UInt8)
    (hpos : 0 < rdata.size) (hlt : rdata.size < 4) :
    WingModels.DnsInternal.validate_svc_params_framing rdata = Except.ok false := by
  rw [validate_svc_params_framing_spec rdata (by omega)]
  unfold svcParamsOk
  rw [if_neg (by omega)]
  simp [show 0 ≠ rdata.size by omega]

theorem validate_svc_params_framing_rejects_nonincreasing_keys (rdata : Array UInt8)
    (hsz : rdata.size + 65540 < 2 ^ 63) (h4 : 4 ≤ rdata.size)
    (hnext : 4 + readBeU16Nat rdata 2 + 4 ≤ rdata.size)
    (hbad : readBeU16Nat rdata (4 + readBeU16Nat rdata 2) ≤ readBeU16Nat rdata 0) :
    WingModels.DnsInternal.validate_svc_params_framing rdata = Except.ok false := by
  rw [validate_svc_params_framing_spec rdata hsz]
  unfold svcParamsOk
  rw [if_pos (by omega)]
  dsimp only
  simp only [Nat.zero_add]
  split
  · unfold svcParamsOk
    rw [if_pos (by omega)]
    dsimp only
    rw [if_neg (by omega)]
  · rfl

-- ---- tls/record.goose: quic_extract_hp_sample (RFC 9001 §5.4.2) ------------

private theorem int64_cast_u32_toInt (u : UInt32) :
    (Hiss.cast u : Int64).toInt = (u.toNat : Int) := by
  have hlt : u.toNat < 2 ^ 32 := u.toBitVec.isLt
  have hbv : (Hiss.cast u : Int64).toBitVec = BitVec.ofInt 64 (u.toNat : Int) := rfl
  have h264 : ((2 ^ 64 : Nat) : Int) = (18446744073709551616 : Int) := rfl
  rw [Int64.toInt, hbv, BitVec.toInt_eq_toNat_bmod, BitVec.toNat_ofInt, h264,
    Int.emod_eq_of_lt (by omega) (by omega), Int.toNat_natCast]
  unfold Int.bmod; dsimp only
  rw [h264, Int.emod_eq_of_lt (by omega) (by omega), ite_eq_left (by omega)]

theorem quic_extract_hp_sample_spec (pkt : Array UInt8) (pn_offset : UInt32)
    (hpkt : pkt.size < 2 ^ 63) :
    WingModels.TlsRecord.quic_extract_hp_sample pkt pn_offset =
      if 1 ≤ pn_offset.toNat ∧ pn_offset.toNat + 20 ≤ pkt.size then
        Except.ok (pkt.extract (pn_offset.toNat + 4) (pn_offset.toNat + 20), true)
      else
        Except.ok (#[], false) := by
  unfold WingModels.TlsRecord.quic_extract_hp_sample
  have hpn_lt : pn_offset.toNat < 2 ^ 32 := pn_offset.toBitVec.isLt
  have hlen_p : (Hiss.len pkt).toInt = (pkt.size : Int) := int64_toInt_ofNat_lt hpkt
  have hsl0 : Hiss.slice pkt 0 0 = Except.ok (#[] : Array UInt8) := by
    rw [slice_of_bounds pkt 0 0 (by decide) (by decide)
      (by change (0 : Nat) ≤ pkt.size; exact Nat.zero_le _)]
    congr 1; apply Array.ext'; simp
  let sample_offset : Int64 := (Hiss.cast pn_offset : Int64) + (4 : Int64)
  have hso : sample_offset.toInt = (pn_offset.toNat : Int) + 4 := by
    change ((Hiss.cast pn_offset : Int64) + (4 : Int64)).toInt = _
    rw [Int64.toInt_add, int64_cast_u32_toInt, show (4 : Int64).toInt = 4 from rfl,
      int_bmod_64_self _ (by omega) (by omega)]
  have hso_ge0 : sample_offset >= 0 :=
    Int64.le_iff_toInt_le.mpr (by change (0 : Int) ≤ sample_offset.toInt; omega)
  by_cases hpos : 1 ≤ pn_offset.toNat
  · have hpn_gt0 : pn_offset > 0 :=
      UInt32.lt_iff_toNat_lt.mpr (by change 0 < pn_offset.toNat; omega)
    by_cases hbound : pn_offset.toNat + 4 ≤ pkt.size
    · have hso_le : sample_offset <= Hiss.len pkt :=
        Int64.le_iff_toInt_le.mpr (by omega)
      have hsl_tail : Hiss.slice pkt sample_offset (Hiss.len pkt) =
          Except.ok (pkt.extract (pn_offset.toNat + 4) pkt.size) := by
        rw [slice_of_bounds pkt sample_offset (Hiss.len pkt) (by omega) (by omega) (by omega)]
        have ha_eq : sample_offset.toInt.toNat = pn_offset.toNat + 4 := by omega
        have hb_eq : (Hiss.len pkt).toInt.toNat = pkt.size := by omega
        rw [ha_eq, hb_eq]
      let tail := pkt.extract (pn_offset.toNat + 4) pkt.size
      have htsz : tail.size = pkt.size - (pn_offset.toNat + 4) := by
        dsimp [tail]; simp [Array.size_extract]
      have hlen_t : (Hiss.len tail).toInt = (tail.size : Int) :=
        int64_toInt_ofNat_lt (by omega)
      by_cases h16 : pn_offset.toNat + 20 ≤ pkt.size
      · have htail_ge16 : Hiss.len tail >= (16 : Int64) :=
          Int64.le_iff_toInt_le.mpr (by change (16 : Int) ≤ (Hiss.len tail).toInt; omega)
        have hsl16 : Hiss.slice tail 0 16 = Except.ok (tail.extract 0 16) := by
          rw [slice_of_bounds tail 0 16 (by decide) (by decide)
            (by change (16 : Nat) ≤ tail.size; omega)]
          rfl
        have hslice_eq : tail.extract 0 16 =
            pkt.extract (pn_offset.toNat + 4) (pn_offset.toNat + 20) := by
          dsimp [tail]
          apply Array.ext
          · simp only [Array.size_extract]; omega
          · intro i hi1 hi2
            simp only [Array.getElem_extract, Nat.zero_add]
        rw [if_pos (⟨hpos, h16⟩ : 1 ≤ pn_offset.toNat ∧ pn_offset.toNat + 20 ≤ pkt.size)]
        dsimp only [sample_offset] at hso_ge0 hso_le hsl_tail
        simp only [show decide (pn_offset > 0) = true from decide_eq_true hpn_gt0,
          Bool.not_true, Bool.false_eq_true, ↓reduceIte,
          show decide ((Hiss.cast pn_offset : Int64) + (4 : Int64) >= 0) = true from
            decide_eq_true hso_ge0,
          show decide ((Hiss.cast pn_offset : Int64) + (4 : Int64) <= Hiss.len pkt) = true from
            decide_eq_true hso_le,
          Bool.and_true, bind, Bind.bind, Except.bind, pure, Pure.pure, Except.pure]
        rw [hsl_tail]
        dsimp only [tail] at htail_ge16 hsl16 hslice_eq
        simp only [show decide (Hiss.len (pkt.extract (pn_offset.toNat + 4) pkt.size) >= (16 : Int64)) = true from decide_eq_true htail_ge16,
          Bool.not_true, Bool.false_eq_true, ↓reduceIte,
          bind, Bind.bind, Except.bind, pure, Pure.pure, Except.pure]
        rw [hsl16]
        simp only [hslice_eq, bind, Bind.bind, Except.bind, pure, Pure.pure, Except.pure]
      · have htail_lt16 : ¬(Hiss.len tail >= (16 : Int64)) := by
          intro hge
          have ht := Int64.le_iff_toInt_le.mp hge
          change (16 : Int) ≤ (Hiss.len tail).toInt at ht
          omega
        rw [if_neg (show ¬(1 ≤ pn_offset.toNat ∧ pn_offset.toNat + 20 ≤ pkt.size) by omega)]
        dsimp only [sample_offset] at hso_ge0 hso_le hsl_tail
        simp only [show decide (pn_offset > 0) = true from decide_eq_true hpn_gt0,
          Bool.not_true, Bool.false_eq_true, ↓reduceIte,
          show decide ((Hiss.cast pn_offset : Int64) + (4 : Int64) >= 0) = true from
            decide_eq_true hso_ge0,
          show decide ((Hiss.cast pn_offset : Int64) + (4 : Int64) <= Hiss.len pkt) = true from
            decide_eq_true hso_le,
          Bool.and_true, bind, Bind.bind, Except.bind, pure, Pure.pure, Except.pure]
        rw [hsl_tail]
        dsimp only [tail] at htail_lt16
        simp only [show decide (Hiss.len (pkt.extract (pn_offset.toNat + 4) pkt.size) >= (16 : Int64)) = false from decide_eq_false htail_lt16,
          Bool.not_false, ↓reduceIte, hsl0, bind, Bind.bind, Except.bind, pure, Pure.pure, Except.pure]
    · have hso_gt : ¬(sample_offset <= Hiss.len pkt) := by
        intro hle
        have ht := Int64.le_iff_toInt_le.mp hle
        omega
      rw [if_neg (show ¬(1 ≤ pn_offset.toNat ∧ pn_offset.toNat + 20 ≤ pkt.size) by omega)]
      dsimp only [sample_offset] at hso_ge0 hso_gt
      simp only [show decide (pn_offset > 0) = true from decide_eq_true hpn_gt0,
        Bool.not_true, Bool.false_eq_true, ↓reduceIte,
        show decide ((Hiss.cast pn_offset : Int64) + (4 : Int64) >= 0) = true from
          decide_eq_true hso_ge0,
        show decide ((Hiss.cast pn_offset : Int64) + (4 : Int64) <= Hiss.len pkt) = false from
          decide_eq_false hso_gt,
        Bool.and_false, Bool.not_false, hsl0,
        bind, Bind.bind, Except.bind, pure, Pure.pure, Except.pure]
  · have hpn_ng : ¬(pn_offset > 0) := by
      intro hgt
      have ht := UInt32.lt_iff_toNat_lt.mp hgt
      change 0 < pn_offset.toNat at ht
      omega
    rw [if_neg (show ¬(1 ≤ pn_offset.toNat ∧ pn_offset.toNat + 20 ≤ pkt.size) by omega)]
    simp only [show decide (pn_offset > 0) = false from decide_eq_false hpn_ng,
      Bool.not_false, ↓reduceIte, hsl0,
      bind, Bind.bind, Except.bind, pure, Pure.pure, Except.pure]

theorem quic_extract_hp_sample_ok_iff (pkt sample : Array UInt8) (pn_offset : UInt32)
    (hpkt : pkt.size < 2 ^ 63) :
    WingModels.TlsRecord.quic_extract_hp_sample pkt pn_offset = Except.ok (sample, true) ↔
      1 ≤ pn_offset.toNat ∧
      pn_offset.toNat + 20 ≤ pkt.size ∧
      sample = pkt.extract (pn_offset.toNat + 4) (pn_offset.toNat + 20) := by
  rw [quic_extract_hp_sample_spec pkt pn_offset hpkt]
  by_cases h : 1 ≤ pn_offset.toNat ∧ pn_offset.toNat + 20 ≤ pkt.size
  · rw [if_pos h]
    constructor
    · intro hok
      injection hok with hp
      have hs : pkt.extract (pn_offset.toNat + 4) (pn_offset.toNat + 20) = sample :=
        congrArg Prod.fst hp
      exact ⟨h.1, h.2, hs.symm⟩
    · intro hr
      rw [hr.2.2]
  · rw [if_neg h]
    constructor
    · intro hok
      injection hok with hp
      exact Bool.noConfusion (congrArg Prod.snd hp)
    · intro hr
      exact False.elim (h ⟨hr.1, hr.2.1⟩)

theorem quic_extract_hp_sample_len_16 (pkt sample : Array UInt8) (pn_offset : UInt32)
    (hpkt : pkt.size < 2 ^ 63)
    (hok : WingModels.TlsRecord.quic_extract_hp_sample pkt pn_offset = Except.ok (sample, true)) :
    sample.size = 16 ∧ 1 ≤ pn_offset.toNat ∧ pn_offset.toNat + 20 ≤ pkt.size := by
  have ⟨h1, h2, hs⟩ := (quic_extract_hp_sample_ok_iff pkt sample pn_offset hpkt).mp hok
  refine ⟨?_, h1, h2⟩
  rw [hs, Array.size_extract]
  omega

end WingVerify.AuthTlsH1Net
