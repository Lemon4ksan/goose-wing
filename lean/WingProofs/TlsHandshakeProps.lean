-- SPDX-License-Identifier: Apache-2.0
-- Copyright (c) 2026 Lemon4ksan

-- Formal proofs over `WingProofs.Gen.TlsHandshake` (generated from tls/handshake.goose).
-- Covers RFC 8446 §4.4.1 `message_hash` wire rejection, full client handshake FSM fail-closed
-- safety, RFC 8446 §4.1.3 HRR magic random & TLS 1.2/1.1 downgrade sentinel protection,
-- and RFC 8446 §4.6.3 KeyUpdate payload exact characterization.
-- Pure kernel proofs (zero bv_decide / native axioms).
import WingProofs.Gen.TlsHandshake

namespace WingProofs.TlsHandshakeProps

open Hiss
open WingProofs.Gen.TlsHandshake

#guard validate_client_handshake_transition HsState.ClientWaitSH TLS_HS_MESSAGE_HASH HandshakeMode.Full false PostHandshakeAuth.Disabled CertCompressionOffer.NotOffered == (HsState.Closed, false)
#guard validate_client_handshake_transition HsState.ClientWaitSH TLS_HS_SERVER_HELLO HandshakeMode.Full false PostHandshakeAuth.Disabled CertCompressionOffer.NotOffered == (HsState.ClientWaitEE, true)
#guard is_hello_retry_request HRR_RANDOM == .ok true
#guard is_hello_retry_request (Array.replicate 32 0) == .ok false
#guard validate_server_random_downgrade (Array.replicate 24 0 ++ DOWNGRADE_SENTINEL_TLS12) TLS_VERSION_1_3 true == .ok false
#guard validate_server_random_downgrade (Array.replicate 24 0 ++ DOWNGRADE_SENTINEL_TLS12) TLS_LEGACY_VERSION_1_2 true == .ok false
#guard validate_server_random_downgrade (Array.replicate 24 0 ++ DOWNGRADE_SENTINEL_TLS11) TLS_LEGACY_VERSION_1_2 true == .ok false
#guard validate_server_random_downgrade (Array.replicate 24 0 ++ DOWNGRADE_SENTINEL_TLS12) TLS_LEGACY_VERSION_1_2 false == .ok true
#guard parse_key_update #[0] == .ok (0, true)
#guard parse_key_update #[1] == .ok (1, true)
#guard parse_key_update #[2] == .ok (0, false)
#guard parse_key_update #[] == .ok (0, false)

private theorem u8_forall_fin (p : UInt8 → Bool)
    (h : ∀ hi : Fin 16, ∀ lo : Fin 16, p (UInt8.ofNat (hi.val * 16 + lo.val)) = true)
    (b : UInt8) : p b = true := by
  have hlt : b.toNat < 256 := b.toBitVec.isLt
  have hb : UInt8.ofNat ((b.toNat / 16) * 16 + b.toNat % 16) = b := by
    apply UInt8.eq_of_toBitVec_eq; apply BitVec.eq_of_toNat_eq
    change ((b.toNat / 16) * 16 + b.toNat % 16) % 256 = b.toNat
    rw [show (b.toNat / 16) * 16 + b.toNat % 16 = b.toNat by omega, Nat.mod_eq_of_lt hlt]
  rw [← hb]; exact h ⟨b.toNat / 16, by omega⟩ ⟨b.toNat % 16, by omega⟩

-- RFC 8446 §4.4.1: Synthetic `message_hash` (254) MUST NEVER be accepted on the wire in ANY state.
theorem client_fsm_rejects_message_hash (st : HsState) (mode : HandshakeMode)
    (is_hrr : Bool) (pha : PostHandshakeAuth) (cc : CertCompressionOffer) :
    validate_client_handshake_transition st TLS_HS_MESSAGE_HASH mode is_hrr pha cc =
      (HsState.Closed, false) := by
  unfold validate_client_handshake_transition
  simp [Id.run, pure, Pure.pure]

-- Full client handshake FSM is universally fail-closed: every rejected transition moves to `Closed`.
theorem client_fsm_universally_fail_closed (st : HsState) (msg : UInt8)
    (mode : HandshakeMode) (is_hrr : Bool) (pha : PostHandshakeAuth) (cc : CertCompressionOffer)
    (hf : (validate_client_handshake_transition st msg mode is_hrr pha cc).2 = false) :
    (validate_client_handshake_transition st msg mode is_hrr pha cc).1 = HsState.Closed := by
  have hp := u8_forall_fin (fun m =>
    let r := validate_client_handshake_transition st m mode is_hrr pha cc
    r.2 || (r.1 == HsState.Closed))
    (by cases st <;> cases mode <;> cases is_hrr <;> cases pha <;> cases cc <;> decide) msg
  dsimp only at hp
  rw [hf, Bool.false_or, beq_iff_eq] at hp
  exact hp

-- RFC 8446 §4.1.3: `is_hello_retry_request` identifies the exact 32-byte SHA-256("HelloRetryRequest") random.
theorem is_hello_retry_request_hrr_true :
    is_hello_retry_request HRR_RANDOM = .ok true := by
  decide

-- RFC 8446 §4.1.3: TLS 1.3 MUST reject both downgrade sentinels in `server_random[24..32]`,
-- and TLS ≤ 1.2 MUST reject both downgrade sentinels whenever `client_supports_tls13 = true`.
theorem downgrade_protection_enforced (prefix24 : Array UInt8) (hp : prefix24.size = 24)
    (ver : UInt16) (hver : ver = TLS_VERSION_1_3 ∨ ver ≤ TLS_LEGACY_VERSION_1_2) :
    validate_server_random_downgrade (prefix24 ++ DOWNGRADE_SENTINEL_TLS12) ver true = .ok false ∧
    validate_server_random_downgrade (prefix24 ++ DOWNGRADE_SENTINEL_TLS11) ver true = .ok false := by
  have hsl : ∀ s : Array UInt8, s.size = 8 →
      Hiss.slice (prefix24 ++ s) 24 32 = .ok s := by
    intro s hs
    rw [Hiss.slice_of_bounds (prefix24 ++ s) 24 32 (by decide) (by decide)
      (by simp [hp, hs])]
    congr 1
    apply Array.ext
    · simp [hp, hs]
    · intro i h1 h2
      have hge : prefix24.size ≤ 24 + i := by omega
      simp only [show (24 : Int64).toInt.toNat = 24 from rfl,
        show (32 : Int64).toInt.toNat = 32 from rfl,
        Array.getElem_extract, Array.getElem_append_right hge]
      congr 1; omega
  have hhas12 : has_downgrade_sentinel (prefix24 ++ DOWNGRADE_SENTINEL_TLS12) = .ok true := by
    unfold has_downgrade_sentinel
    rw [hsl DOWNGRADE_SENTINEL_TLS12 rfl]
    decide
  have hhas11 : has_downgrade_sentinel (prefix24 ++ DOWNGRADE_SENTINEL_TLS11) = .ok true := by
    unfold has_downgrade_sentinel
    rw [hsl DOWNGRADE_SENTINEL_TLS11 rfl]
    decide
  unfold validate_server_random_downgrade
  rw [hhas12, hhas11]
  rcases hver with rfl | hle
  · simp [bind, Except.bind, pure, Except.pure]
  · have hne : ver ≠ TLS_VERSION_1_3 := fun e => by
      subst e; exact absurd hle (by decide)
    simp [beq_false_of_ne hne, hle, bind, Except.bind, pure, Except.pure]

-- RFC 8446 §4.6.3: `parse_key_update` accepts iff `payload = #[0]` or `payload = #[1]`.
theorem parse_key_update_iff (payload : Array UInt8) (hsz : payload.size < 2 ^ 63) :
    ((parse_key_update payload = .ok (0, true)) ↔ payload = #[0]) ∧
    ((parse_key_update payload = .ok (1, true)) ↔ payload = #[1]) ∧
    ((payload ≠ #[0] ∧ payload ≠ #[1]) → parse_key_update payload = .ok (0, false)) := by
  have hlen := Hiss.int64_len_toInt payload hsz
  have h1i : (1 : Int64).toInt = 1 := rfl
  by_cases hs1 : payload.size = 1
  · have hpeq : payload = #[payload[0]] := by
      apply Array.ext
      · simp [hs1]
      · intro i hi1 hi2
        have hi0 : i = 0 := by simp at hi2; omega
        subst hi0; rfl
    by_cases h0 : payload[0] = 0
    · rw [h0] at hpeq; rw [hpeq]; decide
    · by_cases h1 : payload[0] = 1
      · rw [h1] at hpeq; rw [hpeq]; decide
      · have hti : (Hiss.len payload).toBitVec.toInt = (Hiss.len payload).toInt := rfl
        have h1ti : (1 : Int64).toBitVec.toInt = 1 := rfl
        have hl1 : Hiss.len payload = 1 := Int64.toBitVec_inj.mp (BitVec.eq_of_toInt_eq (by omega))
        have hget : Hiss.get payload 0 = .ok payload[0] := by
          rw [Hiss.get_of_bounds payload 0 (by decide) (by change (0 : Int).toNat < _; omega)]; rfl
        unfold parse_key_update
        rw [hl1, hget]
        simp only [beq_self_eq_true, Bool.not_true, Bool.false_eq_true, ↓reduceIte,
          bind, Except.bind, pure, Except.pure,
          show (payload[0] == KEY_UPDATE_NOT_REQUESTED) = false from beq_false_of_ne h0,
          show (payload[0] == KEY_UPDATE_REQUESTED) = false from beq_false_of_ne h1,
          Bool.or_false, Bool.not_false]
        refine ⟨⟨(fun h => nomatch h), fun h => by subst h; exact absurd rfl h0⟩,
          ⟨(fun h => nomatch h), fun h => by subst h; exact absurd rfl h1⟩,
          fun _ => trivial⟩
  · have hnl1 : Hiss.len payload ≠ 1 := fun e => hs1 (by have := congrArg Int64.toInt e; omega)
    unfold parse_key_update
    simp only [beq_false_of_ne hnl1, Bool.not_false, ↓reduceIte, pure, Except.pure]
    refine ⟨⟨(fun h => nomatch h), fun h => by subst h; exact absurd rfl hs1⟩,
      ⟨(fun h => nomatch h), fun h => by subst h; exact absurd rfl hs1⟩,
      fun _ => trivial⟩

end WingProofs.TlsHandshakeProps
