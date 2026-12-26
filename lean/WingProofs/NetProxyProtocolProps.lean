-- SPDX-License-Identifier: Apache-2.0
-- Copyright (c) 2026 Lemon4ksan

-- Formal proofs over `WingProofs.Gen.NetProxyProtocol` (generated from net/proxy_protocol_internal.goose).
-- Covers HAProxy PROXY protocol v2 preamble/command/family+transport wire classification,
-- IPv4/IPv6 zero and IPv4-mapped detection, and saturating sub-TLV length bounds.
-- Pure kernel proofs (zero bv_decide / native axioms).
import WingProofs.Gen.NetProxyProtocol

namespace WingProofs.NetProxyProtocolProps

open Hiss
open WingProofs.Gen.NetProxyProtocol

#guard parse_proxy_v2_command 0x20 == (ProxyCommand.Local, true)
#guard parse_proxy_v2_command 0x21 == (ProxyCommand.Proxy, true)
#guard parse_proxy_v2_command 0x22 == (ProxyCommand.Local, false)
#guard parse_proxy_v2_command 0x10 == (ProxyCommand.Local, false)
#guard parse_proxy_v2_family_transport 0x11 == (ProxyAddressFamily.Inet4, ProxyTransportProtocol.Stream, true)
#guard parse_proxy_v2_family_transport 0x22 == (ProxyAddressFamily.Inet6, ProxyTransportProtocol.Datagram, true)
#guard parse_proxy_v2_family_transport 0x33 == (ProxyAddressFamily.Unspec, ProxyTransportProtocol.Unspec, false)
#guard validate_proxy_v2_preamble (PROXY_V2_PREAMBLE ++ #[0x21, 0x11, 0x00, 0x00]) == .ok true
#guard validate_proxy_v2_preamble PROXY_V2_PREAMBLE == .ok false
#guard calc_proxy_v2_sub_tlv_len #[] == 0
#guard calc_proxy_v2_sub_tlv_len #[1, 2, 3, 4] == 7

private theorem u8_forall_fin (p : UInt8 → Bool)
    (h : ∀ hi : Fin 16, ∀ lo : Fin 16, p (UInt8.ofNat (hi.val * 16 + lo.val)) = true)
    (b : UInt8) : p b = true := by
  have hlt : b.toNat < 256 := b.toBitVec.isLt
  have hb : UInt8.ofNat ((b.toNat / 16) * 16 + b.toNat % 16) = b := by
    apply UInt8.eq_of_toBitVec_eq; apply BitVec.eq_of_toNat_eq
    change ((b.toNat / 16) * 16 + b.toNat % 16) % 256 = b.toNat
    rw [show (b.toNat / 16) * 16 + b.toNat % 16 = b.toNat by omega, Nat.mod_eq_of_lt hlt]
  rw [← hb]; exact h ⟨b.toNat / 16, by omega⟩ ⟨b.toNat % 16, by omega⟩

-- PROXY protocol v2 §2.1: ONLY `0x20` (v2 LOCAL) and `0x21` (v2 PROXY) are accepted.
theorem parse_proxy_v2_command_iff (b : UInt8) :
    ((parse_proxy_v2_command b).2 = true ↔ (b = 0x20 ∨ b = 0x21)) ∧
    (parse_proxy_v2_command b = (ProxyCommand.Proxy, true) ↔ b = 0x21) ∧
    ((parse_proxy_v2_command b).2 = false → parse_proxy_v2_command b = (ProxyCommand.Local, false)) := by
  have h1 := u8_forall_fin (fun x =>
    (parse_proxy_v2_command x).2 == ((x == 0x20) || (x == 0x21))) (by decide) b
  have h2 := u8_forall_fin (fun x =>
    decide (parse_proxy_v2_command x = (ProxyCommand.Proxy, true)) == (x == 0x21)) (by decide) b
  have h3 := u8_forall_fin (fun x =>
    (parse_proxy_v2_command x).2 || decide (parse_proxy_v2_command x = (ProxyCommand.Local, false)))
    (by decide) b
  refine ⟨?_, ?_, ?_⟩
  · rw [beq_iff_eq.mp h1]; simp [Bool.or_eq_true, beq_iff_eq]
  · have h2' : decide (parse_proxy_v2_command b = (ProxyCommand.Proxy, true)) = (b == 0x21) :=
      beq_iff_eq.mp h2
    constructor
    · intro heq
      rw [heq] at h2'
      have ht : decide ((ProxyCommand.Proxy, true) = (ProxyCommand.Proxy, true)) = true := rfl
      rw [ht] at h2'
      exact beq_iff_eq.mp h2'.symm
    · rintro rfl; decide
  · intro hf; rw [hf, Bool.false_or] at h3; exact decide_eq_true_eq.mp h3

-- PROXY protocol v2 §2.1: EXACT 7 valid family/transport byte codes; all other 249 rejected.
theorem parse_proxy_v2_family_transport_iff (b : UInt8) :
    ((parse_proxy_v2_family_transport b).2.2 = true ↔
      b = 0x00 ∨ b = 0x11 ∨ b = 0x12 ∨ b = 0x21 ∨ b = 0x22 ∨ b = 0x31 ∨ b = 0x32) ∧
    ((parse_proxy_v2_family_transport b).2.2 = false →
      parse_proxy_v2_family_transport b = (ProxyAddressFamily.Unspec, ProxyTransportProtocol.Unspec, false)) := by
  have h1 := u8_forall_fin (fun x =>
    (parse_proxy_v2_family_transport x).2.2 ==
      (x == 0x00 || x == 0x11 || x == 0x12 || x == 0x21 || x == 0x22 || x == 0x31 || x == 0x32))
    (by decide) b
  have h2 := u8_forall_fin (fun x =>
    (parse_proxy_v2_family_transport x).2.2 ||
      decide (parse_proxy_v2_family_transport x =
        (ProxyAddressFamily.Unspec, ProxyTransportProtocol.Unspec, false)))
    (by decide) b
  constructor
  · rw [beq_iff_eq.mp h1]; simp [Bool.or_eq_true, beq_iff_eq, or_assoc]
  · intro hf; rw [hf, Bool.false_or] at h2; exact decide_eq_true_eq.mp h2

-- Minimum PROXY v2 fixed header is 16 bytes; any shorter buffer is rejected cleanly.
theorem validate_proxy_v2_preamble_rejects_short (wire : Array UInt8)
    (hshort : wire.size < 16) :
    validate_proxy_v2_preamble wire = .ok false := by
  have hlen := Hiss.int64_len_toInt wire (by omega)
  have hnot : ¬(Hiss.len wire >= 16) := by
    intro hge
    have := Int64.le_iff_toInt_le.mp hge
    have h16 : (16 : Int64).toInt = 16 := by decide
    omega
  unfold validate_proxy_v2_preamble
  simp [hnot, pure, Except.pure]

theorem pp2_is_zero_4_iff (a b c d : UInt8) :
    pp2_is_zero_4 #[a, b, c, d] = .ok true ↔ a = 0 ∧ b = 0 ∧ c = 0 ∧ d = 0 := by
  unfold pp2_is_zero_4
  by_cases ha : a = 0
  · subst ha
    by_cases hb : b = 0
    · subst hb
      by_cases hc : c = 0
      · subst hc
        simp [bind, Except.bind, pure, Except.pure]
      · simp [beq_false_of_ne hc, hc, bind, Except.bind, pure, Except.pure]
    · simp [beq_false_of_ne hb, hb, bind, Except.bind, pure, Except.pure]
  · simp [beq_false_of_ne ha, ha, bind, Except.bind, pure, Except.pure]

-- `pp2_is_ipv4_mapped_16` depends ONLY on the 12-byte `::ffff:0:0/96` prefix, never the IPv4 octets.
theorem pp2_is_ipv4_mapped_16_valid_prefix (v0 v1 v2 v3 : UInt8) :
    pp2_is_ipv4_mapped_16 #[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xFF, v0, v1, v2, v3] = .ok true := by
  unfold pp2_is_ipv4_mapped_16
  rw [show Hiss.rangeCount 0 10 = 10 from rfl, Std.Legacy.Range.forIn_eq_forIn_range']
  simp only [Std.Legacy.Range.size, Nat.sub_zero, Nat.add_sub_cancel, Nat.div_one,
    List.range', List.forIn_cons, List.forIn_nil]
  rfl

-- `calc_proxy_v2_sub_tlv_len`: empty value yields 0; non-empty yields `3 + val.len` (non-overflowing).
theorem calc_proxy_v2_sub_tlv_len_empty :
    calc_proxy_v2_sub_tlv_len #[] = 0 := rfl

theorem calc_proxy_v2_sub_tlv_len_nonempty (val : Array UInt8)
    (hne : 0 < val.size) (hbound : val.size < 2 ^ 63 - 3) :
    (calc_proxy_v2_sub_tlv_len val).toInt = 3 + (val.size : Int) := by
  have hlen := Hiss.int64_len_toInt val (by omega)
  have hgt : Hiss.len val > 0 := Int64.lt_iff_toInt_lt.mpr (by
    have h0 : (0 : Int64).toInt = 0 := rfl; omega)
  unfold calc_proxy_v2_sub_tlv_len
  simp only [Id.run, pure, Pure.pure, hgt, ↓reduceIte]
  have h3 : (3 : Int64).toInt = 3 := rfl
  have hadd : (add_sat_i64 3 (Hiss.len val)).toInt = 3 + (Hiss.len val).toInt := by
    unfold add_sat_i64 sat_mask_u64 ct_select_u64
    dsimp only [Id.run, pure, Pure.pure]
    have hl_nat : (Hiss.cast (Hiss.len val) : UInt64).toNat = val.size := by
      rw [Hiss.cast_i64_u64_eq]
      change ((Hiss.len val).toBitVec).toNat = val.size
      have hti : (Hiss.len val).toBitVec.toInt = (Hiss.len val).toInt := rfl
      have hlt2 : (Hiss.len val).toBitVec.toNat < 2 ^ 63 := by
        have hi := BitVec.toInt_eq_toNat_cond (Hiss.len val).toBitVec
        split at hi <;> omega
      have hi := BitVec.toInt_eq_toNat_cond (Hiss.len val).toBitVec
      rw [ite_eq_left (by omega)] at hi
      omega
    have hsum_nat : ((3 : UInt64) + (Hiss.cast (Hiss.len val) : UInt64)).toNat = 3 + val.size := by
      rw [UInt64.toNat_add, hl_nat, show (3 : UInt64).toNat = 3 from rfl,
        Nat.mod_eq_of_lt (by omega)]
    have h3_cast : (Hiss.cast (3 : Int64) : UInt64) = 3 := rfl
    rw [h3_cast]
    have hovf0 : (Hiss.shr (((3 : UInt64) ^^^ (3 + (Hiss.cast (Hiss.len val) : UInt64))) &&&
        ((Hiss.cast (Hiss.len val) : UInt64) ^^^ (3 + (Hiss.cast (Hiss.len val) : UInt64)))) 63) &&& 1 = 0 := by
      apply UInt64.eq_of_toBitVec_eq; apply BitVec.eq_of_toNat_eq
      rw [UInt64.toBitVec_and, BitVec.toNat_and, Hiss.shr_u64_nat_eq,
        show UInt64.ofNat (63 % 64) = 63 from rfl]
      change (((((3 : UInt64) ^^^ (3 + (Hiss.cast (Hiss.len val) : UInt64))) &&&
        ((Hiss.cast (Hiss.len val) : UInt64) ^^^ (3 + (Hiss.cast (Hiss.len val) : UInt64)))) >>> (63 : UInt64)).toNat &&& 1) = 0
      have hbit : (((3 : UInt64) ^^^ (3 + (Hiss.cast (Hiss.len val) : UInt64))) &&&
        ((Hiss.cast (Hiss.len val) : UInt64) ^^^ (3 + (Hiss.cast (Hiss.len val) : UInt64)))).toNat < 2 ^ 63 := by
        have hlt1 : ((3 : UInt64) ^^^ (3 + (Hiss.cast (Hiss.len val) : UInt64))).toNat < 2 ^ 63 := by
          rw [UInt64.toNat_xor, show (3 : UInt64).toNat = 3 from rfl, hsum_nat]
          exact Nat.xor_lt_two_pow (by omega) (by omega)
        have hle : (((3 : UInt64) ^^^ (3 + (Hiss.cast (Hiss.len val) : UInt64))) &&&
          ((Hiss.cast (Hiss.len val) : UInt64) ^^^ (3 + (Hiss.cast (Hiss.len val) : UInt64)))).toNat ≤
          ((3 : UInt64) ^^^ (3 + (Hiss.cast (Hiss.len val) : UInt64))).toNat := by
          rw [UInt64.toNat_and]; exact Nat.and_le_left
        omega
      rw [UInt64.toNat_shiftRight, show (63 : UInt64).toNat % 64 = 63 from rfl,
        Nat.shiftRight_eq_div_pow, Nat.div_eq_of_lt hbit]
      rfl
    rw [hovf0]
    have hmask0 : (0 : UInt64) - (0 &&& 1) = 0 := rfl
    rw [hmask0]
    have hsel : ∀ x y : UInt64, (y &&& ~~~(0 : UInt64)) ||| (x &&& (0 : UInt64)) = y := fun x y => by
      apply UInt64.eq_of_toBitVec_eq; apply BitVec.eq_of_getLsbD_eq; intro i _; simp
    rw [hsel, Hiss.cast_u64_i64_eq]
    change ((3 + (Hiss.cast (Hiss.len val) : UInt64)).toBitVec).toInt = 3 + (Hiss.len val).toInt
    rw [BitVec.toInt_eq_toNat_cond, ite_eq_left (by change 2 * ((3 : UInt64) + _).toNat < 2 ^ 64; omega)]
    change ((3 + (Hiss.cast (Hiss.len val) : UInt64)).toNat : Int) = 3 + (Hiss.len val).toInt
    omega
  omega

end WingProofs.NetProxyProtocolProps
