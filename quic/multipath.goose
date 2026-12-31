// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Multipath QUIC (draft-ietf-quic-multipath-21) wire codecs, 96-bit PPN AEAD nonce
// calculation, per-path packet number spaces, and path lifecycle state management.
// ============================================================================
// Multipath QUIC (quic/multipath.goose, draft-ietf-quic-multipath-21)
// ----------------------------------------------------------------------------
//   Nonce: compute_multipath_nonce (IV XOR path_id + 0b00 + pn)
//   Codecs: encode_{path_ack,path_abandon,path_status,path_*_conn_id}_frame
//     -> encode_{max_path_id,paths_blocked,path_cids_blocked}_frame
//   Slots: mp_{ensure,find}_path_slot / mp_record_path_{rx_pn,tx_packet}
//     -> mp_apply_path_{ack,status} / mp_detect_lost_path_packets / abandon
//
// Usage:
//   let nonce = quic::compute_multipath_nonce(iv, path_id, pn);
// ============================================================================
namespace wing_quic;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.2";
import core;
import rfc.h3_quic;
import .packet;
import .packet_internal;
import .AckFrame;
import .bbr;
import .frames;
import .internal;

namespace core = wing_core;
namespace quic_internal = wing_quic_internal;
namespace rfc = wing_rfc;

const QUIC_MP_MAX_TRACKED_PATHS: i64 = 6;
const QUIC_MP_INITIAL_CWND:      u64 = 14720;
const QUIC_MP_MIN_CWND:          u64 = 2400;

// QuicPathStatus represents the endpoint's scheduling preference for a multipath path
// (draft-ietf-quic-multipath-21 Section 4.3). Encoded on the wire as PATH_STATUS_AVAILABLE
// (0x3e77) or PATH_STATUS_BACKUP (0x3e76). Default in QuicPathSlot and QuicPathInfo is Available.
enum QuicPathStatus {
    // Path is eligible for normal packet scheduling (PATH_STATUS_AVAILABLE, 0x3e77).
    Available,
    // Path should be avoided unless no Available paths remain (PATH_STATUS_BACKUP, 0x3e76).
    Backup,
}

// QuicMpPathLifecycle tracks the local lifecycle of a QuicMpPathSlot in QuicMultipathState
// (draft-ietf-quic-multipath-21). Distinct from PathValidationState (migration.goose), which
// only tracks single-path PATH_CHALLENGE/RESPONSE validation. Default is Unused.
enum QuicMpPathLifecycle {
    // Slot has no provisioned CID or path state yet.
    Unused,
    // Local or peer CID is provisioned for this path_id, but no PATH_CHALLENGE has opened it.
    CidReady,
    // Path validation is in progress (peer challenge received or local open_path initiated).
    Opening,
    // Path is active for traffic. Normally entered after a matching PATH_RESPONSE, except
    // `init_ep_conn_dgram_and_mp` sets path 0 to `Active` directly without PATH_RESPONSE; check
    // the `validated` flag instead of inferring address validation from lifecycle state.
    Active,
    // Path abandonment started (mp_begin_slot_drain); waits for drain_deadline_ns before release.
    Draining,
    // Drain window expired; CID retired, secrets wiped, and slot marked inactive.
    Abandoned,
}

struct QuicPathInfo {
    path_id:           u64            = 0,
    active:            bool           = false,
    validated:         bool           = false,
    abandoned:         bool           = false,
    local_status:      QuicPathStatus = QuicPathStatus.Available,
    remote_status:     QuicPathStatus = QuicPathStatus.Available,
    has_remote_status: bool           = false,
    peer_ip:           u8[..64]       = [],
    peer_port:         u16            = 0,
    bytes_tx:          u64            = 0,
    bytes_rx:          u64            = 0,
    srtt_us:           u64            = 0,
    cwnd_bytes:        u64            = 0,
    abandon_error:     u64            = 0,
}

struct QuicMpPathSlot {
    active:                  bool                 = false,
    path_id:                 u64                  = 0,
    lifecycle:               QuicMpPathLifecycle  = QuicMpPathLifecycle.Unused,
    local_status:            QuicPathStatus       = QuicPathStatus.Available,
    local_status_seq:        u64                  = 0,
    remote_status:           QuicPathStatus       = QuicPathStatus.Available,
    has_remote_status:       bool                 = false,
    status_event_pending:    bool                 = false,
    remote_status_seq:       u64                  = 0,
    local_abandoned:         bool                 = false,
    remote_abandoned:        bool                 = false,
    abandon_event_pending:   bool                 = false,
    abandon_error:           u64                  = 0,
    abandon_tx_pending:      bool                 = false,
    status_tx_pending:       bool                 = false,
    drain_deadline_ns:       u64                  = 0,
    last_activity_ns:        u64                  = 0,
    peer_ip:                 u8[..64]             = [],
    peer_port:               u16                  = 0,
    validated:               bool                 = false,
    has_challenge:           bool                 = false,
    challenge_data:          u8[8]                = [0; 8],
    challenge_tx_pending:    bool                 = false,
    has_resp:                bool                 = false,
    resp_data:               u8[8]                = [0; 8],
    local_cid:               u8[..20]             = [],
    local_cid_seq:           u64                  = 0,
    local_cid_retired:       bool                 = false,
    local_cid_tx_pending:    bool                 = false,
    local_reset_token:       u8[16]               = [0; 16],
    peer_dcid:               u8[..20]             = [],
    peer_dcid_seq:           u64                  = 0,
    has_peer_dcid:           bool                 = false,
    peer_reset_token:        u8[16]               = [0; 16],
    peer_retire_prior_to:    u64                  = 0,
    cids_blocked_tx_pending: bool                 = false,
    cids_blocked_seq:        u64                  = 0,
    retire_cid_tx_pending:   bool                 = false,
    retire_cid_seq:          u64                  = 0,
    next_tx_pn:              u64                  = 0,
    tx_encrypted_packets:    u64                  = 0,
    rx_largest_pn:           u64                  = 0,
    rx_has_packets:          bool                 = false,
    rx_recv_ranges:          AckInterval[..64]    = [],
    rx_min_tracked_pn:       u64                  = 0,
    rx_has_min_tracked_pn:   bool                 = false,
    largest_recv_time_us:    u64                  = 0,
    needs_ack:               bool                 = false,
    tx_largest_sent_pn:      u64                  = 0,
    tx_has_sent:             bool                 = false,
    tx_largest_acked_pn:     u64                  = 0,
    tx_has_acked:            bool                 = false,
    tx_skipped_pns:          u64[..16]            = [],
    tx_sent_packets:         SentPacketMeta[..32] = [],
    rtt:                     RttState             = RttState { .. },
    cwnd_bytes:              u64                  = QUIC_MP_INITIAL_CWND,
    bytes_in_flight:         u64                  = 0,
    bytes_tx:                u64                  = 0,
    bytes_rx:                u64                  = 0,
    pacer:                   Pacer                = Pacer { .. },
    phase_highest_pn:        u64                  = 0,
    phase_lowest_pn:         u64                  = 0,
    has_phase_lowest_pn:     bool                 = false,
    bounds_key_gen:          u64                  = 0,
    tx_phase_lowest_pn:      u64                  = 0,
    tx_has_phase_lowest_pn:  bool                 = false,
    tx_key_phase_gen:        u64                  = 0,
}

struct QuicMpPathRange {
    start: u64 = 0,
    end:   u64 = 0,
}

struct QuicMultipathState {
    local_enabled:             bool                  = false,
    peer_enabled:              bool                  = false,
    negotiated:                bool                  = false,
    local_max_path_id:         u64                   = 0,
    remote_initial_max_path:   u64                   = 0,
    remote_max_path_id:        u64                   = 0,
    effective_max_path_id:     u64                   = 0,
    max_path_id_tx_pending:    bool                  = false,
    paths_blocked_tx_pending:  bool                  = false,
    paths_blocked_val:         u64                   = 0,
    cids_provisioned:          bool                  = false,
    tx_path_rr:                i64                   = 0,
    no_path_grace_deadline_ns: u64                   = 0,
    abandoned_mask_low:        u64                   = 0,
    abandoned_ranges:          QuicMpPathRange[..32] = [],
    abandoned_floor:           u64                   = 0,
    has_abandoned_floor:       bool                  = false,
    paths:                     QuicMpPathSlot[..6]   = [],
}

// ---- Nonce & Wire Frame Codecs (draft-ietf-quic-multipath-21 §2.4, §4) -----

// Computes 96-bit Multipath QUIC AEAD nonce (draft-ietf-quic-multipath-21 §2.4):
// N = IV XOR (path_id[32] || 0b00 || pn[62]).
abortfree fn compute_multipath_nonce(
    iv:      const u8[12]&,
    path_id: u64,
    pn:      u64,
) -> u8[12], bool {
    var nonce: u8[12] = [0; 12];
    guard path_id <= rfc::QUIC_MAX_PATH_ID && pn <= rfc::QUIC_VARINT_MAX else {
        return nonce, false;
    }
    for i in 12 { nonce[i] = iv[i]; }
    nonce[0] ^= ((path_id >> 24) & 0xFF) as u8;
    nonce[1] ^= ((path_id >> 16) & 0xFF) as u8;
    nonce[2] ^= ((path_id >> 8) & 0xFF) as u8;
    nonce[3] ^= (path_id & 0xFF) as u8;
    nonce[4] ^= ((pn >> 56) & 0xFF) as u8;
    nonce[5] ^= ((pn >> 48) & 0xFF) as u8;
    nonce[6] ^= ((pn >> 40) & 0xFF) as u8;
    nonce[7] ^= ((pn >> 32) & 0xFF) as u8;
    nonce[8] ^= ((pn >> 24) & 0xFF) as u8;
    nonce[9] ^= ((pn >> 16) & 0xFF) as u8;
    nonce[10] ^= ((pn >> 8) & 0xFF) as u8;
    nonce[11] ^= (pn & 0xFF) as u8;
    return nonce, true;
}

// Encodes a PATH_ACK (0x3e) or PATH_ACK_ECN (0x3f) frame (draft-ietf-quic-multipath-21 §4.1).
fn encode_path_ack_frame<B>(path_id: u64, ack: const AckFrame&, out: B&) -> bool {
    guard path_id <= rfc::QUIC_MAX_PATH_ID && ack.largest_acked >= ack.first_ack_range else {
        return false;
    }
    let orig_len = out.len;
    var committed = false;
    defer if !committed { out.resize(orig_len, 0); };
    let ftype = if ack.is_ecn { rfc::QUIC_FRAME_PATH_ACK_ECN } else { rfc::QUIC_FRAME_PATH_ACK };
    guard rfc::encode_varint(ftype, out)
        && rfc::encode_varint(path_id, out)
        && encode_ack_body(ack, out) else {
        return false;
    }
    committed = true;
    return true;
}

// Encodes a PATH_ABANDON frame (0x3e75) (draft-ietf-quic-multipath-21 §4.2).
fn encode_path_abandon_frame<B>(path_id: u64, error_code: u64, out: B&) -> bool {
    guard path_id <= rfc::QUIC_MAX_PATH_ID && error_code <= rfc::QUIC_VARINT_MAX else {
        return false;
    }
    let orig_len = out.len;
    var committed = false;
    defer if !committed { out.resize(orig_len, 0); };
    guard rfc::encode_varint(rfc::QUIC_FRAME_PATH_ABANDON, out)
        && rfc::encode_varint(path_id, out)
        && rfc::encode_varint(error_code, out) else {
        return false;
    }
    committed = true;
    return true;
}

// Encodes a PATH_STATUS_AVAILABLE (0x3e77) or PATH_STATUS_BACKUP (0x3e76) frame (§4.3).
fn encode_path_status_frame<B>(
    path_id: u64,
    status:  QuicPathStatus,
    seq_no:  u64,
    out:     B&,
) -> bool {
    guard path_id <= rfc::QUIC_MAX_PATH_ID && seq_no <= rfc::QUIC_VARINT_MAX else {
        return false;
    }
    let orig_len = out.len;
    var committed = false;
    defer if !committed { out.resize(orig_len, 0); };
    let ftype = if status == QuicPathStatus.Available {
        rfc::QUIC_FRAME_PATH_STATUS_AVAILABLE
    } else {
        rfc::QUIC_FRAME_PATH_STATUS_BACKUP
    };
    guard rfc::encode_varint(ftype, out)
        && rfc::encode_varint(path_id, out)
        && rfc::encode_varint(seq_no, out) else {
        return false;
    }
    committed = true;
    return true;
}

// Encodes a PATH_NEW_CONNECTION_ID frame (0x3e78) (draft-ietf-quic-multipath-21 §4.4).
fn encode_path_new_conn_id_frame<B>(
    path_id:         u64,
    seq:             u64,
    retire_prior_to: u64,
    conn_id:         const u8[:],
    reset_token:     const u8[16]&,
    out:             B&,
) -> bool {
    guard path_id <= rfc::QUIC_MAX_PATH_ID
        && seq <= rfc::QUIC_VARINT_MAX
        && retire_prior_to <= seq
        && conn_id.len >= 1
        && conn_id.len <= 20 else {
        return false;
    }
    let orig_len = out.len;
    var committed = false;
    defer if !committed { out.resize(orig_len, 0); };
    guard rfc::encode_varint(rfc::QUIC_FRAME_PATH_NEW_CONNECTION_ID, out)
        && rfc::encode_varint(path_id, out)
        && rfc::encode_varint(seq, out)
        && rfc::encode_varint(retire_prior_to, out)
        && out.try_push(conn_id.len as u8)
        && out.try_append(conn_id)
        && out.try_append(reset_token[..]) else {
        return false;
    }
    committed = true;
    return true;
}

// Encodes a PATH_RETIRE_CONNECTION_ID frame (0x3e79) (draft-ietf-quic-multipath-21 §4.5).
fn encode_path_retire_conn_id_frame<B>(path_id: u64, seq: u64, out: B&) -> bool {
    guard path_id <= rfc::QUIC_MAX_PATH_ID && seq <= rfc::QUIC_VARINT_MAX else {
        return false;
    }
    let orig_len = out.len;
    var committed = false;
    defer if !committed { out.resize(orig_len, 0); };
    guard rfc::encode_varint(rfc::QUIC_FRAME_PATH_RETIRE_CONNECTION_ID, out)
        && rfc::encode_varint(path_id, out)
        && rfc::encode_varint(seq, out) else {
        return false;
    }
    committed = true;
    return true;
}

// Encodes a MAX_PATH_ID frame (0x3e7a) (draft-ietf-quic-multipath-21 §4.6).
fn encode_max_path_id_frame<B>(max_path_id: u64, out: B&) -> bool {
    guard max_path_id <= rfc::QUIC_MAX_PATH_ID else { return false; }
    let orig_len = out.len;
    var committed = false;
    defer if !committed { out.resize(orig_len, 0); };
    guard rfc::encode_varint(rfc::QUIC_FRAME_MAX_PATH_ID, out)
        && rfc::encode_varint(max_path_id, out) else {
        return false;
    }
    committed = true;
    return true;
}

// Encodes a PATHS_BLOCKED frame (0x3e7b) (draft-ietf-quic-multipath-21 §4.7).
fn encode_paths_blocked_frame<B>(max_path_id: u64, out: B&) -> bool {
    guard max_path_id <= rfc::QUIC_MAX_PATH_ID else { return false; }
    let orig_len = out.len;
    var committed = false;
    defer if !committed { out.resize(orig_len, 0); };
    guard rfc::encode_varint(rfc::QUIC_FRAME_PATHS_BLOCKED, out)
        && rfc::encode_varint(max_path_id, out) else {
        return false;
    }
    committed = true;
    return true;
}

// Encodes a PATH_CIDS_BLOCKED frame (0x3e7c) (draft-ietf-quic-multipath-21 §4.7).
fn encode_path_cids_blocked_frame<B>(path_id: u64, next_seq: u64, out: B&) -> bool {
    guard path_id <= rfc::QUIC_MAX_PATH_ID && next_seq <= rfc::QUIC_VARINT_MAX else {
        return false;
    }
    let orig_len = out.len;
    var committed = false;
    defer if !committed { out.resize(orig_len, 0); };
    guard rfc::encode_varint(rfc::QUIC_FRAME_PATH_CIDS_BLOCKED, out)
        && rfc::encode_varint(path_id, out)
        && rfc::encode_varint(next_seq, out) else {
        return false;
    }
    committed = true;
    return true;
}

// ---- Path Registry, Per-Path PN Space & Recovery Helpers -------------------

fn mp_is_path_abandoned(mp: const QuicMultipathState&, path_id: u64) -> bool {
    if path_id < 64 {
        return (mp.abandoned_mask_low & ((1 as u64) << path_id)) != 0;
    }
    for i in mp.paths.len {
        let p .= mp.paths[i];
        if p.active && p.path_id == path_id {
            return p.local_abandoned || p.remote_abandoned;
        }
    }
    if mp.has_abandoned_floor && path_id <= mp.abandoned_floor {
        return true;
    }
    for &r in mp.abandoned_ranges {
        if path_id >= r.start && path_id <= r.end {
            return true;
        }
    }
    return false;
}

inline fn mp_sweep_contiguous_abandoned_floor(mp: QuicMultipathState&) {
    let n = mp.abandoned_ranges.len;
    for _ in n {
        guard mp.abandoned_ranges.len > 0 && mp.abandoned_floor < 0xFFFFFFFFFFFFFFFF else { return; }
        let next_floor = mp.abandoned_floor + 1;
        guard mp.abandoned_ranges[0].start <= next_floor else { return; }
        if mp.abandoned_ranges[0].end > mp.abandoned_floor {
            mp.abandoned_floor = mp.abandoned_ranges[0].end;
        }
        quic_internal::quic_shift_remove_at(mp.abandoned_ranges, 0);
    }
}

inline fn mp_merge_next_abandoned_range(mp: QuicMultipathState&, idx: i64, path_id: u64) {
    guard idx >= 0 && idx < mp.abandoned_ranges.len - 1 && path_id < 0xFFFFFFFFFFFFFFFF else {
        return;
    }
    let next_i = idx + 1;
    guard mp.abandoned_ranges[next_i].start == path_id + 1 else {
        return;
    }
    let next_end = mp.abandoned_ranges[next_i].end;
    mp.abandoned_ranges[idx].end = next_end;
    quic_internal::quic_shift_remove_at(mp.abandoned_ranges, next_i);
}

fn mp_try_extend_abandoned_range(mp: QuicMultipathState&, path_id: u64) -> i64, bool {
    let n = mp.abandoned_ranges.len;
    for i in n {
        guard i >= 0 && i < mp.abandoned_ranges.len else { return n, false; }
        let r_start = mp.abandoned_ranges[i].start;
        let r_end = mp.abandoned_ranges[i].end;
        if path_id >= r_start && path_id <= r_end {
            return i, true;
        }
        if r_end < 0xFFFFFFFFFFFFFFFF && path_id == r_end + 1 {
            mp.abandoned_ranges[i].end = path_id;
            mp_merge_next_abandoned_range(mp, i, path_id);
            return i, true;
        }
        if r_start > 0 && path_id < 0xFFFFFFFFFFFFFFFF && path_id + 1 == r_start {
            mp.abandoned_ranges[i].start = path_id;
            return i, true;
        }
        if path_id < r_start {
            return i, false;
        }
    }
    return n, false;
}

fn mp_mark_path_abandoned(mp: QuicMultipathState&, path_id: u64) -> bool {
    if path_id < 64 {
        mp.abandoned_mask_low |= (1 as u64) << path_id;
        return true;
    }
    guard !mp.has_abandoned_floor || path_id > mp.abandoned_floor else { return true; }
    let next_floor = if mp.has_abandoned_floor { mp.abandoned_floor + 1 } else { 64 };
    if path_id == next_floor {
        mp.abandoned_floor = path_id;
        mp.has_abandoned_floor = true;
        mp_sweep_contiguous_abandoned_floor(mp);
        return true;
    }
    let ins_idx, handled = mp_try_extend_abandoned_range(mp, path_id);
    if handled { return true; }
    guard ins_idx >= 0 && ins_idx <= mp.abandoned_ranges.len &&
        mp.abandoned_ranges.len < mp.abandoned_ranges.cap else {
        return false;
    }
    mp.abandoned_ranges.insert_at(ins_idx, QuicMpPathRange { start: path_id, end: path_id });
    return true;
}

// Returns the slot index for an active `path_id`, or -1 if missing.
// Unlike mp_ensure_path_slot, this never allocates a slot or checks abandoned state.
fn mp_find_path_slot(mp: const QuicMultipathState&, path_id: u64) -> i64 {
    for i in mp.paths.len {
        if mp.paths[i].active && mp.paths[i].path_id == path_id {
            return i;
        }
    }
    return -1;
}

// Returns the slot index for `path_id`, activating an unused slot if absent.
// Returns -1 if `path_id` is already abandoned or all QUIC_MP_MAX_TRACKED_PATHS slots are busy.
fn mp_ensure_path_slot(mp: QuicMultipathState&, path_id: u64) -> i64 {
    guard !mp_is_path_abandoned(mp, path_id) else { return -1; }
    let existing = mp_find_path_slot(mp, path_id);
    if existing >= 0 {
        return existing;
    }
    for &p, i in mp.paths {
        if !p.active {
            p = QuicMpPathSlot { active: true, path_id: path_id, .. };
            return i;
        }
    }
    guard mp.paths.len < mp.paths.cap else { return -1; }
    let idx = mp.paths.len;
    guard mp.paths.try_push(QuicMpPathSlot { active: true, path_id: path_id, .. }) else {
        return -1;
    }
    return idx;
}

fn mp_count_open_paths(mp: const QuicMultipathState&) -> i64 {
    var open_cnt: i64 = 0;
    for i in mp.paths.len {
        let p .= mp.paths[i];
        if p.active && !p.local_abandoned
            && (p.lifecycle == QuicMpPathLifecycle.Opening || p.lifecycle == QuicMpPathLifecycle.Active) {
            open_cnt += 1;
        }
    }
    return open_cnt;
}

// Returns an existing open (Opening or Active, non-abandoned) path_id other than skip_path_id
// that is ready to send (path 0 or has_peer_dcid). Distinct from mp_find_next_open_path_id,
// which computes the next fresh path_id >= 1 to allocate for a new path.
fn mp_next_open_path_id(mp: const QuicMultipathState&, skip_path_id: u64) -> u64, bool {
    for i in mp.paths.len {
        let p .= mp.paths[i];
        if p.active && p.path_id != skip_path_id && !p.local_abandoned
            && (p.lifecycle == QuicMpPathLifecycle.Active || p.lifecycle == QuicMpPathLifecycle.Opening)
            && (p.path_id == 0 || p.has_peer_dcid) {
            return p.path_id, true;
        }
    }
    return 0, false;
}

inline fn mp_is_path_id_busy_in_slots(mp: const QuicMultipathState&, path_id: u64) -> bool {
    for &p in mp.paths {
        if p.active && p.path_id == path_id && p.lifecycle != QuicMpPathLifecycle.CidReady {
            return true;
        }
    }
    return false;
}

inline fn mp_skip_abandoned_ranges(mp: const QuicMultipathState&, start_id: u64) -> u64 {
    var candidate = start_id;
    for &r in mp.abandoned_ranges {
        if candidate >= r.start && candidate <= r.end {
            candidate = if r.end < 0xFFFFFFFFFFFFFFFF { r.end + 1 } else { 0xFFFFFFFFFFFFFFFF };
        }
    }
    return candidate;
}

inline fn mp_advance_past_busy_slot(mp: const QuicMultipathState&, start_id: u64) -> u64 {
    var candidate = start_id;
    for &p in mp.paths {
        if p.active && p.path_id == candidate && p.lifecycle != QuicMpPathLifecycle.CidReady {
            candidate = if p.path_id < 0xFFFFFFFFFFFFFFFF { p.path_id + 1 } else { 0xFFFFFFFFFFFFFFFF };
        }
    }
    return candidate;
}

// Returns the lowest path_id >= 1 that is neither abandoned nor busy in a non-CidReady slot.
// Distinct from mp_next_open_path_id, which picks an already-open path for routing/fallback.
fn mp_find_next_open_path_id(mp: const QuicMultipathState&) -> u64 {
    for cid_i in 1..64 {
        let cid = cid_i as u64;
        let bit = (mp.abandoned_mask_low & ((1 as u64) << cid)) != 0;
        if !bit && !mp_is_path_id_busy_in_slots(mp, cid) {
            return cid;
        }
    }
    var candidate = 64 as u64;
    if mp.has_abandoned_floor && candidate <= mp.abandoned_floor {
        guard mp.abandoned_floor < 0xFFFFFFFFFFFFFFFF else { return 0xFFFFFFFFFFFFFFFF; }
        candidate = mp.abandoned_floor + 1;
    }
    let max_hops = mp.paths.len + 1;
    for _ in max_hops {
        let prev = candidate;
        candidate = mp_skip_abandoned_ranges(mp, candidate);
        candidate = mp_advance_past_busy_slot(mp, candidate);
        if candidate == prev { break; }
    }
    return candidate;
}

fn mp_record_path_rx_pn(slot: QuicMpPathSlot&, pn: u64) {
    slot.rx_has_packets = true;
    if pn > slot.rx_largest_pn || slot.rx_recv_ranges.len == 0 {
        slot.rx_largest_pn = pn;
    }
    record_tracked_received_pn(
        slot.rx_recv_ranges, slot.rx_has_min_tracked_pn, slot.rx_min_tracked_pn, pn,
    );
}

fn mp_record_path_tx_packet(
    slot:          QuicMpPathSlot&,
    pn:            u64,
    size_bytes:    u64,
    ack_eliciting: bool,
    now_us:        u64,
    tx_key_gen:    u64 = 0,
) {
    slot.bytes_tx = goose_core::add_sat_u64(slot.bytes_tx, size_bytes);
    slot.tx_encrypted_packets = goose_core::add_sat_u64(slot.tx_encrypted_packets, 1);
    if !slot.tx_has_phase_lowest_pn || slot.tx_key_phase_gen != tx_key_gen {
        slot.tx_key_phase_gen = tx_key_gen;
        slot.tx_phase_lowest_pn = pn;
        slot.tx_has_phase_lowest_pn = true;
    }
    let first_sent = !slot.tx_has_sent;
    slot.tx_has_sent = true;
    if pn > slot.tx_largest_sent_pn || first_sent {
        slot.tx_largest_sent_pn = pn;
    }
    let meta = SentPacketMeta {
        pn:            pn,
        time_sent_us:  now_us,
        size_bytes:    size_bytes,
        ack_eliciting: ack_eliciting,
        in_flight:     ack_eliciting,
        ..
    };
    let _ = slot.tx_sent_packets.try_push(meta);
    if ack_eliciting {
        slot.bytes_in_flight = goose_core::add_sat_u64(slot.bytes_in_flight, size_bytes);
    }
}

inline fn mp_is_pn_acked(ranges: const AckInterval[..65]&, pn: u64) -> bool {
    for j in ranges.len {
        if pn >= ranges[j].smallest && pn <= ranges[j].largest {
            return true;
        }
    }
    return false;
}

fn mp_match_ack_ranges_in_path(
    slot:           QuicMpPathSlot&,
    ranges:         const AckInterval[..65]&,
    now_us:         u64,
    out_acked:      u64&,
    out_latest_rtt: u64&,
) -> bool {
    out_acked = 0;
    out_latest_rtt = 0;
    guard ranges.len > 0 else { return false; }
    let largest_acked = ranges[0].largest;
    let is_new_largest = !slot.tx_has_acked || largest_acked >= slot.tx_largest_acked_pn;
    if is_new_largest {
        slot.tx_largest_acked_pn = largest_acked;
        slot.tx_has_acked = true;
    }
    var write_idx: i64 = 0;
    var rem_in_flight = 0 as u64;
    var any_ack_el = false;
    for i in slot.tx_sent_packets.len {
        let pkt = slot.tx_sent_packets[i];
        let pkt_bytes = if pkt.in_flight { pkt.size_bytes } else { 0 };
        if !mp_is_pn_acked(ranges, pkt.pn) {
            rem_in_flight = if pkt_bytes > 0xFFFFFFFFFFFFFFFF - rem_in_flight {
                0xFFFFFFFFFFFFFFFF
            } else {
                rem_in_flight + pkt_bytes
            };
            slot.tx_sent_packets[write_idx] = pkt;
            write_idx += 1;
            continue;
        }
        out_acked = if pkt_bytes > 0xFFFFFFFFFFFFFFFF - out_acked {
            0xFFFFFFFFFFFFFFFF
        } else {
            out_acked + pkt_bytes
        };
        any_ack_el = any_ack_el || pkt.ack_eliciting;
        if is_new_largest && pkt.pn == largest_acked && now_us > pkt.time_sent_us {
            out_latest_rtt = now_us - pkt.time_sent_us;
        }
    }
    slot.tx_sent_packets.resize(write_idx, SentPacketMeta { .. });
    if write_idx == 0 && slot.tx_has_sent && slot.tx_largest_acked_pn >= slot.tx_largest_sent_pn {
        slot.bytes_in_flight = 0;
    } else {
        slot.bytes_in_flight = max(goose_core::sub_sat_u64(slot.bytes_in_flight, out_acked), rem_in_flight);
    }
    return any_ack_el;
}

fn mp_apply_path_ack(
    slot:          QuicMpPathSlot&,
    ack_frame:     const AckFrame&,
    now_us:        u64,
    ack_delay_exp: u64 = 3,
) -> bool {
    var ranges: AckInterval[..65] = [];
    guard parse_and_validate_ack_bounds(
        slot.tx_has_sent, slot.tx_largest_sent_pn, slot.tx_skipped_pns, ack_frame, ranges,
    ) else {
        return false;
    }
    var acked_bytes = 0 as u64;
    var latest_rtt_us = 0 as u64;
    let any_ack_el = mp_match_ack_ranges_in_path(slot, ranges, now_us, acked_bytes, latest_rtt_us);
    if any_ack_el && latest_rtt_us > 0 {
        let exp = (if ack_delay_exp <= 20 { ack_delay_exp } else { 3 }) as u32;
        let ack_delay_us = goose_core::shl_sat_u64(ack_frame.ack_delay, exp);
        update_rtt(slot.rtt, latest_rtt_us, ack_delay_us, true, now_us);
    }
    if acked_bytes > 0 {
        slot.cwnd_bytes = min(goose_core::add_sat_u64(slot.cwnd_bytes, acked_bytes), 262144);
    }
    return true;
}

fn mp_detect_lost_path_packets(slot: QuicMpPathSlot&, now_us: u64) -> bool {
    guard slot.tx_has_acked else { return false; }
    let loss_delay = quic_internal::calc_space_loss_delay(slot.rtt);
    let lost_send_time = goose_core::sub_sat_u64(now_us, loss_delay);
    var write_idx: i64 = 0;
    var rem_in_flight = 0 as u64;
    var lost_in_flight = 0 as u64;
    var any_lost = false;
    for i in slot.tx_sent_packets.len {
        let pkt = slot.tx_sent_packets[i];
        let pkt_thresh = pkt.pn <= rfc::QUIC_MAX_PN && (pkt.pn + 3) <= slot.tx_largest_acked_pn;
        let time_thresh = now_us > 0 && pkt.time_sent_us <= lost_send_time;
        if pkt_thresh || time_thresh {
            any_lost = true;
            if pkt.in_flight {
                let sz = pkt.size_bytes;
                let rem = 0xFFFFFFFFFFFFFFFF - lost_in_flight;
                lost_in_flight = if sz > rem { 0xFFFFFFFFFFFFFFFF } else { lost_in_flight + sz };
            }
            continue;
        }
        let inc = if pkt.in_flight { pkt.size_bytes } else { 0 };
        let cap_rem = 0xFFFFFFFFFFFFFFFF - rem_in_flight;
        rem_in_flight = if inc > cap_rem { 0xFFFFFFFFFFFFFFFF } else { rem_in_flight + inc };
        if write_idx < slot.tx_sent_packets.len {
            slot.tx_sent_packets[write_idx] = pkt;
        }
        write_idx += 1;
    }
    slot.tx_sent_packets.resize(write_idx, SentPacketMeta { .. });
    if write_idx == 0 && slot.tx_has_sent && slot.tx_largest_acked_pn >= slot.tx_largest_sent_pn {
        slot.bytes_in_flight = 0;
    } else {
        slot.bytes_in_flight = max(goose_core::sub_sat_u64(slot.bytes_in_flight, lost_in_flight), rem_in_flight);
    }
    if any_lost {
        let reduced = goose_core::mul_sat_u64(slot.cwnd_bytes, 7) / 10;
        slot.cwnd_bytes = max(reduced, QUIC_MP_MIN_CWND);
    }
    return any_lost;
}

fn mp_apply_path_status(
    mp:      QuicMultipathState&,
    path_id: u64,
    status:  QuicPathStatus,
    seq_no:  u64,
) -> bool {
    let p_idx = mp_find_path_slot(mp, path_id);
    guard p_idx >= 0 && p_idx < mp.paths.len else { return false; }
    let slot .= mp.paths[p_idx];
    guard !mp_is_slot_abandoned(slot) else { return false; }
    if slot.has_remote_status && seq_no <= slot.remote_status_seq {
        return false;
    }
    let changed = !slot.has_remote_status || slot.remote_status != status;
    slot.has_remote_status = true;
    slot.remote_status_seq = seq_no;
    slot.remote_status = status;
    if changed {
        slot.status_event_pending = true;
    }
    return changed;
}

inline fn mp_is_slot_abandoned(slot: const QuicMpPathSlot&) -> bool {
    return slot.local_abandoned
        || slot.remote_abandoned
        || slot.lifecycle == QuicMpPathLifecycle.Draining
        || slot.lifecycle == QuicMpPathLifecycle.Abandoned;
}

fn mp_begin_slot_drain(slot: QuicMpPathSlot&, err_code: u64) {
    slot.abandon_error = err_code;
    slot.local_abandoned = true;
    slot.abandon_tx_pending = true;
    slot.lifecycle = QuicMpPathLifecycle.Draining;
    slot.has_peer_dcid = false;
    slot.peer_dcid.clear();
    slot.has_challenge = false;
    slot.challenge_tx_pending = false;
    slot.has_resp = false;
    slot.status_tx_pending = false;
    slot.status_event_pending = false;
    core::secure_zeroize_slice(slot.challenge_data[..]);
    core::secure_zeroize_slice(slot.resp_data[..]);
}
