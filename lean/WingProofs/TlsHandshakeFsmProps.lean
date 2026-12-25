-- SPDX-License-Identifier: Apache-2.0
-- Copyright (c) 2026 Lemon4ksan

-- Formal proofs over `WingProofs.Gen.TlsHandshakeFsm` (generated from tls/handshake_internal.goose).
-- Covers RFC 8446 TLS 1.3 client & server handshake state-machine transitions, auth-bypass
-- impossibility, RFC 8879 CompressedCertificate gating, RFC 8446 §4.2.6 Post-Handshake Auth
-- gating, RFC 7301 ALPN selection, RFC 6066 §3 SNI hostname validation, and RFC 8701 GREASE.
-- Pure kernel proofs (zero bv_decide / native axioms).
import WingProofs.Gen.TlsHandshakeFsm

namespace WingProofs.TlsHandshakeFsmProps

open Hiss
open WingProofs.Gen.TlsHandshakeFsm

#guard client_wait_pre_transition HsState.ClientWaitSH TLS_HS_SERVER_HELLO true == (HsState.ClientWaitSH, true)
#guard client_wait_pre_transition HsState.ClientWaitSH TLS_HS_SERVER_HELLO false == (HsState.ClientWaitEE, true)
#guard client_wait_cert_cr_transition TLS_HS_FINISHED false CertCompressionOffer.NotOffered == (HsState.Closed, false)
#guard client_wait_cert_cr_transition TLS_HS_FINISHED true CertCompressionOffer.NotOffered == (HsState.Connected, true)
#guard server_wait_cv_step TLS_HS_CERTIFICATE_VERIFY true == (HsState.Closed, false)
#guard select_alpn_result { is_quic := true, has_h3 := true, has_h2 := true } == NegotiatedAlpn.H3
#guard select_alpn_result { is_quic := true, has_h3 := false, has_h2 := true } == NegotiatedAlpn.None
#guard validate_sni_host_bytes #[101, 120, 97, 109, 112, 108, 101, 46, 99, 111, 109] == .ok true
#guard validate_sni_host_bytes #[49, 50, 55, 46, 48, 46, 48, 46, 49] == .ok false

private theorem u8_forall_fin (p : UInt8 → Bool)
    (h : ∀ hi : Fin 16, ∀ lo : Fin 16, p (UInt8.ofNat (hi.val * 16 + lo.val)) = true)
    (b : UInt8) : p b = true := by
  have hlt : b.toNat < 256 := b.toBitVec.isLt
  have hb : UInt8.ofNat ((b.toNat / 16) * 16 + b.toNat % 16) = b := by
    apply UInt8.eq_of_toBitVec_eq; apply BitVec.eq_of_toNat_eq
    change ((b.toNat / 16) * 16 + b.toNat % 16) % 256 = b.toNat
    rw [show (b.toNat / 16) * 16 + b.toNat % 16 = b.toNat by omega, Nat.mod_eq_of_lt hlt]
  rw [← hb]; exact h ⟨b.toNat / 16, by omega⟩ ⟨b.toNat % 16, by omega⟩

-- ---- Fail-Closed Invariant Across ALL 8 TLS 1.3 FSM Transition Functions ---

theorem client_wait_pre_fail_closed (st : HsState) (msg : UInt8) (is_hrr : Bool)
    (hf : (client_wait_pre_transition st msg is_hrr).2 = false) :
    (client_wait_pre_transition st msg is_hrr).1 = HsState.Closed := by
  have hp := u8_forall_fin (fun m =>
    let r := client_wait_pre_transition st m is_hrr
    r.2 || (r.1 == HsState.Closed))
    (by cases st <;> cases is_hrr <;> decide) msg
  dsimp only at hp
  rw [hf, Bool.false_or, beq_iff_eq] at hp
  exact hp

theorem client_wait_cert_cr_fail_closed (msg : UInt8) (is_psk : Bool) (cc : CertCompressionOffer)
    (hf : (client_wait_cert_cr_transition msg is_psk cc).2 = false) :
    (client_wait_cert_cr_transition msg is_psk cc).1 = HsState.Closed := by
  have hp := u8_forall_fin (fun m =>
    let r := client_wait_cert_cr_transition m is_psk cc
    r.2 || (r.1 == HsState.Closed))
    (by cases is_psk <;> cases cc <;> decide) msg
  dsimp only at hp
  rw [hf, Bool.false_or, beq_iff_eq] at hp
  exact hp

theorem client_wait_cert_or_cv_fail_closed (st : HsState) (msg : UInt8) (cc : CertCompressionOffer)
    (hf : (client_wait_cert_or_cv_transition st msg cc).2 = false) :
    (client_wait_cert_or_cv_transition st msg cc).1 = HsState.Closed := by
  have hp := u8_forall_fin (fun m =>
    let r := client_wait_cert_or_cv_transition st m cc
    r.2 || (r.1 == HsState.Closed))
    (by cases st <;> cases cc <;> decide) msg
  dsimp only at hp
  rw [hf, Bool.false_or, beq_iff_eq] at hp
  exact hp

theorem client_wait_post_fail_closed (st : HsState) (msg : UInt8) (pha : PostHandshakeAuth)
    (hf : (client_wait_post_transition st msg pha).2 = false) :
    (client_wait_post_transition st msg pha).1 = HsState.Closed := by
  have hp := u8_forall_fin (fun m =>
    let r := client_wait_post_transition st m pha
    r.2 || (r.1 == HsState.Closed))
    (by cases st <;> cases pha <;> decide) msg
  dsimp only at hp
  rw [hf, Bool.false_or, beq_iff_eq] at hp
  exact hp

theorem server_wait_initial_fail_closed (st : HsState) (msg : UInt8)
    (ca : Bool) (ed : EarlyDataAccepted)
    (hf : (server_wait_initial_transition st msg ca ed).2 = false) :
    (server_wait_initial_transition st msg ca ed).1 = HsState.Closed := by
  have hp := u8_forall_fin (fun m =>
    let r := server_wait_initial_transition st m ca ed
    r.2 || (r.1 == HsState.Closed))
    (by cases st <;> cases ca <;> cases ed <;> decide) msg
  dsimp only at hp
  rw [hf, Bool.false_or, beq_iff_eq] at hp
  exact hp

theorem server_wait_cert_fail_closed (msg : UInt8) (empty : Bool) (cc : CertCompressionOffer)
    (hf : (server_wait_cert_step msg empty cc).2 = false) :
    (server_wait_cert_step msg empty cc).1 = HsState.Closed := by
  have hp := u8_forall_fin (fun m =>
    let r := server_wait_cert_step m empty cc
    r.2 || (r.1 == HsState.Closed))
    (by cases empty <;> cases cc <;> decide) msg
  dsimp only at hp
  rw [hf, Bool.false_or, beq_iff_eq] at hp
  exact hp

theorem server_wait_cv_fail_closed (msg : UInt8) (empty : Bool)
    (hf : (server_wait_cv_step msg empty).2 = false) :
    (server_wait_cv_step msg empty).1 = HsState.Closed := by
  have hp := u8_forall_fin (fun m =>
    let r := server_wait_cv_step m empty
    r.2 || (r.1 == HsState.Closed))
    (by cases empty <;> decide) msg
  dsimp only at hp
  rw [hf, Bool.false_or, beq_iff_eq] at hp
  exact hp

theorem server_wait_done_fail_closed (st : HsState) (msg : UInt8)
    (ca : ClientAuthMode) (empty : Bool) (cc : CertCompressionOffer)
    (hf : (server_wait_done_transition st msg ca empty cc).2 = false) :
    (server_wait_done_transition st msg ca empty cc).1 = HsState.Closed := by
  have hp := u8_forall_fin (fun m =>
    let r := server_wait_done_transition st m ca empty cc
    r.2 || (r.1 == HsState.Closed))
    (by cases st <;> cases ca <;> cases empty <;> cases cc <;> decide) msg
  dsimp only at hp
  rw [hf, Bool.false_or, beq_iff_eq] at hp
  exact hp

-- ---- RFC 8446 Security Invariants (Auth Bypass, CompressedCert, PHA, Empty Cert) ---

-- Non-PSK client CANNOT reach `Connected` from `ClientWaitCertCr` (Finished before Cert/CV rejected).
theorem client_non_psk_cannot_skip_cert_verification (msg : UInt8) (cc : CertCompressionOffer) :
    (client_wait_cert_cr_transition msg false cc).1 ≠ HsState.Connected ∧
    client_wait_cert_cr_transition TLS_HS_FINISHED false cc = (HsState.Closed, false) := by
  constructor
  · have hp := u8_forall_fin (fun m =>
      (client_wait_cert_cr_transition m false cc).1 != HsState.Connected)
      (by cases cc <;> decide) msg
    exact bne_iff_ne.mp hp
  · cases cc <;> decide

-- PSK client accepts ONLY `Finished` in `ClientWaitCertCr`, transitioning directly to `Connected`.
theorem client_psk_accepts_only_finished (msg : UInt8) (cc : CertCompressionOffer) :
    (client_wait_cert_cr_transition msg true cc).2 = true ↔ msg = TLS_HS_FINISHED := by
  have hp := u8_forall_fin (fun m =>
    (client_wait_cert_cr_transition m true cc).2 == (m == TLS_HS_FINISHED))
    (by cases cc <;> decide) msg
  rw [beq_iff_eq.mp hp, beq_iff_eq]

-- RFC 8879 §4: `CompressedCertificate` MUST be rejected in every cert state unless advertised.
theorem compressed_cert_rejected_unless_offered (st : HsState) (is_psk empty : Bool) (ca : ClientAuthMode) :
    client_wait_cert_cr_transition TLS_HS_COMPRESSED_CERTIFICATE is_psk CertCompressionOffer.NotOffered =
      (HsState.Closed, false) ∧
    client_wait_cert_or_cv_transition st TLS_HS_COMPRESSED_CERTIFICATE CertCompressionOffer.NotOffered =
      (HsState.Closed, false) ∧
    server_wait_cert_step TLS_HS_COMPRESSED_CERTIFICATE empty CertCompressionOffer.NotOffered =
      (HsState.Closed, false) ∧
    server_wait_done_transition st TLS_HS_COMPRESSED_CERTIFICATE ca empty CertCompressionOffer.NotOffered =
      (HsState.Closed, false) := by
  cases st <;> cases is_psk <;> cases empty <;> cases ca <;> decide

-- RFC 8446 §4.2.6: Post-handshake CertificateRequest is accepted in `Connected` iff PHA was offered.
theorem client_post_hs_cert_req_requires_pha (pha : PostHandshakeAuth) :
    (client_wait_post_transition HsState.Connected TLS_HS_CERTIFICATE_REQUEST pha).2 = true ↔
      pha = PostHandshakeAuth.Offered := by
  cases pha <;> decide

-- RFC 8446 §4.4.2: Client MUST NOT send CertificateVerify if Certificate was empty.
theorem server_rejects_cv_on_empty_client_cert (msg : UInt8) :
    server_wait_cv_step msg true = (HsState.Closed, false) := by
  unfold server_wait_cv_step
  simp [Id.run, pure, Pure.pure]

-- RFC 8446 §4.4.2: Server only accepts post-handshake Certificate when ClientAuthMode.Requested.
theorem server_post_hs_cert_requires_client_auth (empty : Bool) (cc : CertCompressionOffer) :
    server_wait_done_transition HsState.Connected TLS_HS_CERTIFICATE ClientAuthMode.Disabled empty cc =
      (HsState.Closed, false) ∧
    server_wait_done_transition HsState.Connected TLS_HS_COMPRESSED_CERTIFICATE ClientAuthMode.Disabled empty cc =
      (HsState.Closed, false) := by
  cases empty <;> cases cc <;> decide

-- RFC 8446 §4.2.10: Server enters `ServerWaitEOED` from `ServerWaitCH` iff 0-RTT early data accepted.
theorem server_eoed_iff_early_data_accepted (ca : Bool) (ed : EarlyDataAccepted) :
    (server_wait_initial_transition HsState.ServerWaitCH TLS_HS_CLIENT_HELLO ca ed).1 = HsState.ServerWaitEOED ↔
      ed = EarlyDataAccepted.Accepted := by
  cases ca <;> cases ed <;> decide

-- ---- RFC 7301 ALPN Selection Priority & Transport Isolation ----------------

-- QUIC transport NEVER negotiates HTTP/2, HTTP/1.1, or Other; only H3 or None.
theorem select_alpn_quic_only_h3_or_none (c : AlpnCandidates) (hq : c.is_quic = true) :
    select_alpn_result c = if c.has_h3 then NegotiatedAlpn.H3 else NegotiatedAlpn.None := by
  rcases c with ⟨iq, h3, h2, h11, hany⟩
  subst hq
  cases h3 <;> cases h2 <;> cases h11 <;> cases hany <;> decide

-- Non-QUIC (TCP) transport NEVER negotiates H3 and strictly prefers H2 > Http11 > Other > None.
theorem select_alpn_tcp_never_h3_and_prefers_h2 (c : AlpnCandidates) (htcp : c.is_quic = false) :
    select_alpn_result c ≠ NegotiatedAlpn.H3 ∧
    (c.has_h2 = true → select_alpn_result c = NegotiatedAlpn.H2) := by
  rcases c with ⟨iq, h3, h2, h11, hany⟩
  subst htcp
  cases h3 <;> cases h2 <;> cases h11 <;> cases hany <;> decide

-- ---- RFC 6066 §3 SNI Validation Bounds -------------------------------------

theorem validate_sni_host_bytes_rejects_empty :
    validate_sni_host_bytes #[] = .ok false := rfl

theorem validate_sni_host_bytes_rejects_oversize (raw : Array UInt8)
    (h : 253 < raw.size) (hsz : raw.size < 2 ^ 63) :
    validate_sni_host_bytes raw = .ok false := by
  have hlen := Hiss.int64_len_toInt raw hsz
  have h253 : (253 : Int64).toInt = 253 := by decide
  have hnot : ¬(Hiss.len raw <= 253) := by
    intro hh; have := Int64.le_iff_toInt_le.mp hh; omega
  unfold validate_sni_host_bytes
  simp [hnot, pure, Except.pure]

theorem validate_sni_host_bytes_rejects_leading_dot (tail : Array UInt8)
    (hsz : tail.size + 1 < 2 ^ 63) :
    validate_sni_host_bytes (#[46] ++ tail) = .ok false := by
  have hsz_eq : (#[46] ++ tail).size = 1 + tail.size := by simp
  have hlen := Hiss.int64_len_toInt (#[46] ++ tail) (by omega)
  by_cases hle : (#[46] ++ tail).size ≤ 253
  · have hg0 : Hiss.get (#[46] ++ tail) 0 = .ok 46 := by
      rw [Hiss.get_of_bounds (#[46] ++ tail) 0 (by decide) (by change 0 < _; omega)]
      simp
    unfold validate_sni_host_bytes
    have hge1 : Hiss.len (#[46] ++ tail) >= 1 :=
      Int64.le_iff_toInt_le.mpr (by change (1 : Int) ≤ _; omega)
    have hle253 : Hiss.len (#[46] ++ tail) <= 253 :=
      Int64.le_iff_toInt_le.mpr (by change _ ≤ (253 : Int); omega)
    simp only [hge1, hle253, decide_true, Bool.and_true, Bool.not_true, Bool.false_eq_true,
      ↓reduceIte, hg0, bind, Except.bind, pure, Except.pure, bne_self_eq_false, Bool.not_false]
  · exact validate_sni_host_bytes_rejects_oversize (#[46] ++ tail) (by omega) (by omega)

-- ---- RFC 8701 TLS GREASE Exact Characterization ----------------------------

theorem is_tls_grease_u16_iff (v : UInt16) :
    is_tls_grease_u16 v = true ↔
      v = 0x0A0A ∨ v = 0x1A1A ∨ v = 0x2A2A ∨ v = 0x3A3A ∨
      v = 0x4A4A ∨ v = 0x5A5A ∨ v = 0x6A6A ∨ v = 0x7A7A ∨
      v = 0x8A8A ∨ v = 0x9A9A ∨ v = 0xAAAA ∨ v = 0xBABA ∨
      v = 0xCACA ∨ v = 0xDADA ∨ v = 0xEAEA ∨ v = 0xFAFA := by
  constructor
  · intro h
    unfold is_tls_grease_u16 at h
    dsimp only [Id.run, pure, Pure.pure] at h
    simp only [Bool.and_eq_true, beq_iff_eq] at h
    rcases h with ⟨hmask, heq⟩
    have hv : v.toNat < 65536 := v.toBitVec.isLt
    have hlo : (v &&& 0xFF).toNat = v.toNat % 256 := by
      rw [UInt16.toNat_and, show (0xFF : UInt16).toNat = 2 ^ 8 - 1 from rfl,
        Nat.and_two_pow_sub_one_eq_mod v.toNat 8]
    have hhi : (Hiss.shr v 8).toNat = v.toNat / 256 := by
      rw [Hiss.shr_u16_nat_eq, show UInt16.ofNat (8 % 16) = 8 from rfl,
        UInt16.toNat_shiftRight, show (8 : UInt16).toNat % 16 = 8 from rfl,
        Nat.shiftRight_eq_div_pow]
    have hbyte_eq : v.toNat / 256 = v.toNat % 256 := by
      have ht := congrArg UInt16.toNat heq; rw [hhi, hlo] at ht; exact ht
    have hmul : (v.toNat % 256) * 257 = v.toNat := by
      have h1 : (v.toNat % 256) * 257 = (v.toNat % 256) * 256 + v.toNat % 256 := Nat.mul_succ _ 256
      have h2 : (v.toNat % 256) * 256 = (v.toNat / 256) * 256 := congrArg (· * 256) hbyte_eq.symm
      rw [h1, h2]
      exact Nat.div_add_mod' v.toNat 256
    have hv_eq : v = UInt16.ofNat ((v.toNat % 256) * 257) := by
      apply UInt16.eq_of_toBitVec_eq; apply BitVec.eq_of_toNat_eq
      change v.toNat = ((v.toNat % 256) * 257) % 65536
      rw [hmul, Nat.mod_eq_of_lt hv]
    have hlow_nib : v &&& 0x0F = 0x0A := by
      have hsub : v &&& 0x0F = (v &&& 0x0F0F) &&& 0x0F := by
        apply UInt16.eq_of_toBitVec_eq
        rw [UInt16.toBitVec_and, UInt16.toBitVec_and, UInt16.toBitVec_and, BitVec.and_assoc,
          show (0x0F0F : UInt16).toBitVec &&& (0x0F : UInt16).toBitVec = (0x0F : UInt16).toBitVec by decide]
      rw [hsub, hmask]
      decide
    have hmod16 : v.toNat % 16 = 10 := by
      have ht := congrArg UInt16.toNat hlow_nib
      rw [UInt16.toNat_and, show (0x0F : UInt16).toNat = 2 ^ 4 - 1 from rfl,
        Nat.and_two_pow_sub_one_eq_mod v.toNat 4] at ht
      exact ht
    have hb_eq : v.toNat % 256 = ((v.toNat % 256) / 16) * 16 + 10 := by omega
    rw [hv_eq, hb_eq]
    generalize hq : (v.toNat % 256) / 16 = q
    have hq_lt : q < 16 := by omega
    match q with
    | 0 => exact Or.inl rfl
    | 1 => exact Or.inr (Or.inl rfl)
    | 2 => exact Or.inr (Or.inr (Or.inl rfl))
    | 3 => exact Or.inr (Or.inr (Or.inr (Or.inl rfl)))
    | 4 => exact Or.inr (Or.inr (Or.inr (Or.inr (Or.inl rfl))))
    | 5 => exact Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inl rfl)))))
    | 6 => exact Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inl rfl))))))
    | 7 => exact Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inl rfl)))))))
    | 8 => exact Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inl rfl))))))))
    | 9 => exact Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inl rfl)))))))))
    | 10 => exact Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inl rfl))))))))))
    | 11 => exact Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inl rfl)))))))))))
    | 12 => exact Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inl rfl))))))))))))
    | 13 => exact Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inl rfl)))))))))))))
    | 14 => exact Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inl rfl))))))))))))))
    | 15 => exact Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr rfl))))))))))))))
    | k + 16 => omega
  · intro h
    rcases h with rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl |
      rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl <;> decide

end WingProofs.TlsHandshakeFsmProps
