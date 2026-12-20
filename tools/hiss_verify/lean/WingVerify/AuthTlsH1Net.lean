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

end WingVerify.AuthTlsH1Net
