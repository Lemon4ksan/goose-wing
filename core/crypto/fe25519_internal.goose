// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Pure-Goose 0-BCE radix-2^28.33 (Fe9, 3-way Karatsuba) Curve25519 arithmetic,
// Ed25519 (RFC 8032), and X25519 (RFC 7748) engine.
// === Pure-Goose Curve25519 Fe9 Engine (core/crypto/fe25519_internal.goose) ===
//
//   Fe9 (9 limbs: 29,28,28 x 3 = 255 bits; 3-way Karatsuba: 54M mul, 36M sqr)
//     -> GeP2 / GeP3 / GeP1P1 / GeCached / GePrecomp
//     -> CT 32x8 radix-16 signed comb (ed25519_public_key, ed25519_sign*, x25519_base)
//     -> Straus wNAF w=8/w=5 double-scalar mult (ed25519_verify, strict E[8] reject)
//     -> CT 16-bit Montgomery scalar arithmetic mod L (sc_reduce, sc_muladd)
//
// Usage:
//   let pk = ed25519_public_key_fe9(seed);
// ===
namespace wing_core;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.2";
import core.crypto.ct;
import core.crypto.sha;

// ---- Field Element Fe9 (p = 2^255 - 19) ------------------------------------
// Limb widths: [29, 28, 28, 29, 28, 28, 29, 28, 28] (3 identical 85-bit blocks).
// Canonical bounds: l[0,3,6] < 2^29, l[1,2,4,5,7,8] < 2^28.

struct Fe9 {
    l: u64[9] = [0; 9],
}

const FE9_M29: u64 = 0x1FFFFFFF;
const FE9_M28: u64 = 0x0FFFFFFF;

// 4 * p in Fe9 representation: keeps a + 4p - b strictly positive for b < 4 * 2^{w_i}.
const FE9_4P0:  u64 = 0x7FFFFFB4;
const FE9_4P29: u64 = 0x7FFFFFFC;
const FE9_4P28: u64 = 0x3FFFFFFC;

const FE9_ZERO: const Fe9 = Fe9 { l: [0, 0, 0, 0, 0, 0, 0, 0, 0] };
const FE9_ONE:  const Fe9 = Fe9 { l: [1, 0, 0, 0, 0, 0, 0, 0, 0] };

// RFC 8032 Section 5.1: d = -121665/121666 mod p, 2*d mod p, and sqrt(-1) mod p.
const FE9_D: const Fe9 = Fe9 {
    l: [324630691, 257584720, 15488442, 5401098, 170262556, 31841767, 484651472, 207020028, 171994525],
};
const FE9_D2: const Fe9 = Fe9 {
    l: [112390489, 246733985, 30976885, 10802196, 72089656, 63683535, 432432032, 145604601, 75553595],
};
const FE9_SQRT_M1: const Fe9 = Fe9 {
    l: [168730800, 124836154, 133315682, 415249769, 99208144, 40171503, 46846784, 10453950, 91251856],
};

// RFC 7748 Section 5: a24 = (486662 - 2) / 4 = 121665.
const X25519_A24: u64 = 121665;

// RFC 8032 / C2SP CCTV: 5 canonical y-coordinates covering all 8 small-order E[8] torsion points.
const ED25519_TORSION_Y8A: const u8[32] = [
    0x26, 0xe8, 0x95, 0x8f, 0xc2, 0xb2, 0x27, 0xb0,
    0x45, 0xc3, 0xf4, 0x89, 0xf2, 0xef, 0x98, 0xf0,
    0xd5, 0xdf, 0xac, 0x05, 0xd3, 0xc6, 0x33, 0x39,
    0xb1, 0x38, 0x02, 0x88, 0x6d, 0x53, 0xfc, 0x05,
];
const ED25519_TORSION_Y8B: const u8[32] = [
    0xc7, 0x17, 0x6a, 0x70, 0x3d, 0x4d, 0xd8, 0x4f,
    0xba, 0x3c, 0x0b, 0x76, 0x0d, 0x10, 0x67, 0x0f,
    0x2a, 0x20, 0x53, 0xfa, 0x2c, 0x39, 0xcc, 0xc6,
    0x4e, 0xc7, 0xfd, 0x77, 0x92, 0xac, 0x03, 0x7a,
];

// RFC 8032 Section 5.1: Group order L = 2^252 + 27742317777372353535851937790883648493
// in 16-bit limbs, with Montgomery constants R1 = 2^256 mod L, R2 = 2^512 mod L, L_INV16 = -L[0]^-1 mod 2^16.
const SC_L_INV16: u64 = 0x7e1b;
const SC_L: const u64[16] = [
    0xd3ed, 0x5cf5, 0x631a, 0x5812, 0x9cd6, 0xa2f7, 0xf9de, 0x14de,
    0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x1000,
];
const SC_R1: const u64[16] = [
    0x951d, 0x8d98, 0x3174, 0xd6ec, 0xcf70, 0x737d, 0x5bf4, 0xc6ef,
    0xfffe, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0x0fff,
];
const SC_R2: const u64[16] = [
    0x0f01, 0x449c, 0x11e3, 0xa406, 0x9347, 0x6885, 0x1ba7, 0xd00e,
    0xbe65, 0x17f5, 0x73d2, 0xceec, 0x9a3d, 0x7c30, 0x411b, 0x0399,
];

// ---- Point coordinate types ------------------------------------------------

struct GeP2 {
    x: Fe9 = Fe9 { .. },
    y: Fe9 = Fe9 { .. },
    z: Fe9 = Fe9 { .. },
}

struct GeP3 {
    x: Fe9 = Fe9 { .. },
    y: Fe9 = Fe9 { .. },
    z: Fe9 = Fe9 { .. },
    t: Fe9 = Fe9 { .. },
}

struct GeP1P1 {
    x: Fe9 = Fe9 { .. },
    y: Fe9 = Fe9 { .. },
    z: Fe9 = Fe9 { .. },
    t: Fe9 = Fe9 { .. },
}

struct GeCached {
    ypx: Fe9 = Fe9 { .. },
    ymx: Fe9 = Fe9 { .. },
    z:   Fe9 = Fe9 { .. },
    t2d: Fe9 = Fe9 { .. },
}

struct GePrecomp {
    ypx:  Fe9 = Fe9 { .. },
    ymx:  Fe9 = Fe9 { .. },
    xy2d: Fe9 = Fe9 { .. },
}

// ---- Fe9 field operations (0-BCE, branchless, pure u64) --------------------

abortfree inline fn fe9_add(a: Fe9, b: Fe9) -> Fe9 {
    return Fe9 {
        l: [
            a.l[0] + b.l[0], a.l[1] + b.l[1], a.l[2] + b.l[2],
            a.l[3] + b.l[3], a.l[4] + b.l[4], a.l[5] + b.l[5],
            a.l[6] + b.l[6], a.l[7] + b.l[7], a.l[8] + b.l[8],
        ],
    };
}

// Computes (a - b) mod p with 1-pass carry propagation so output limbs remain canonical (< 1.001 * 2^{w_i}).
abortfree inline fn fe9_sub(a: Fe9, b: Fe9) -> Fe9 {
    var r = Fe9 { .. };
    var v = a.l[0] + FE9_4P0 - b.l[0];
    r.l[0] = v & FE9_M29;
    var c = v >> 29;
    v = a.l[1] + FE9_4P28 - b.l[1] + c;
    r.l[1] = v & FE9_M28;
    c = v >> 28;
    v = a.l[2] + FE9_4P28 - b.l[2] + c;
    r.l[2] = v & FE9_M28;
    c = v >> 28;
    v = a.l[3] + FE9_4P29 - b.l[3] + c;
    r.l[3] = v & FE9_M29;
    c = v >> 29;
    v = a.l[4] + FE9_4P28 - b.l[4] + c;
    r.l[4] = v & FE9_M28;
    c = v >> 28;
    v = a.l[5] + FE9_4P28 - b.l[5] + c;
    r.l[5] = v & FE9_M28;
    c = v >> 28;
    v = a.l[6] + FE9_4P29 - b.l[6] + c;
    r.l[6] = v & FE9_M29;
    c = v >> 29;
    v = a.l[7] + FE9_4P28 - b.l[7] + c;
    r.l[7] = v & FE9_M28;
    c = v >> 28;
    v = a.l[8] + FE9_4P28 - b.l[8] + c;
    r.l[8] = v & FE9_M28;
    r.l[0] += 19 * (v >> 28);
    return r;
}

abortfree inline fn fe9_neg(a: Fe9) -> Fe9 {
    return fe9_sub(FE9_ZERO, a);
}

// Multiplies a canonical Fe9 element by a small constant (e.g. X25519_A24 = 121665) in 9 muls.
abortfree inline fn fe9_mul_small(a: Fe9, k: u64) -> Fe9 {
    var r = Fe9 { .. };
    var v = a.l[0] * k;
    r.l[0] = v & FE9_M29;
    var c = v >> 29;
    v = a.l[1] * k + c;
    r.l[1] = v & FE9_M28;
    c = v >> 28;
    v = a.l[2] * k + c;
    r.l[2] = v & FE9_M28;
    c = v >> 28;
    v = a.l[3] * k + c;
    r.l[3] = v & FE9_M29;
    c = v >> 29;
    v = a.l[4] * k + c;
    r.l[4] = v & FE9_M28;
    c = v >> 28;
    v = a.l[5] * k + c;
    r.l[5] = v & FE9_M28;
    c = v >> 28;
    v = a.l[6] * k + c;
    r.l[6] = v & FE9_M29;
    c = v >> 29;
    v = a.l[7] * k + c;
    r.l[7] = v & FE9_M28;
    c = v >> 28;
    v = a.l[8] * k + c;
    r.l[8] = v & FE9_M28;
    v = r.l[0] + 19 * (v >> 28);
    r.l[0] = v & FE9_M29;
    r.l[1] += v >> 29;
    return r;
}

// Reduces the 17-limb Karatsuba product t[0..16] mod (2^255 - 19) into canonical Fe9.
abortfree inline fn fe9_reduce_17(t: const u64[17]&) -> Fe9 {
    var h0 = t[9];
    var h1 = t[10] + (h0 >> 29);
    h0 &= FE9_M29;
    var h2 = t[11] + (h1 >> 28);
    h1 &= FE9_M28;
    var h3 = t[12] + (h2 >> 28);
    h2 &= FE9_M28;
    var h4 = t[13] + (h3 >> 29);
    h3 &= FE9_M29;
    var h5 = t[14] + (h4 >> 28);
    h4 &= FE9_M28;
    var h6 = t[15] + (h5 >> 28);
    h5 &= FE9_M28;
    var h7 = t[16] + (h6 >> 29);
    h6 &= FE9_M29;
    let hc = h7 >> 28;
    h7 &= FE9_M28;

    var r = Fe9 { .. };
    var v = t[0] + 19 * h0;
    r.l[0] = v & FE9_M29;
    var c = v >> 29;
    v = t[1] + 19 * h1 + c;
    r.l[1] = v & FE9_M28;
    c = v >> 28;
    v = t[2] + 19 * h2 + c;
    r.l[2] = v & FE9_M28;
    c = v >> 28;
    v = t[3] + 19 * h3 + c;
    r.l[3] = v & FE9_M29;
    c = v >> 29;
    v = t[4] + 19 * h4 + c;
    r.l[4] = v & FE9_M28;
    c = v >> 28;
    v = t[5] + 19 * h5 + c;
    r.l[5] = v & FE9_M28;
    c = v >> 28;
    v = t[6] + 19 * h6 + c;
    r.l[6] = v & FE9_M29;
    c = v >> 29;
    v = t[7] + 19 * h7 + c;
    r.l[7] = v & FE9_M28;
    c = v >> 28;
    v = t[8] + 19 * hc + c;
    r.l[8] = v & FE9_M28;
    v = r.l[0] + 19 * (v >> 28);
    r.l[0] = v & FE9_M29;
    r.l[1] += v >> 29;
    return r;
}

// 3-way Karatsuba multiplication over GF(2^255 - 19): 54 pure u64 muls, zero C calls, zero branches.
// Invariant(fe9-mul-bounds): Inputs <= 2.1 * 2^{29/28} keep all intermediates <= 63 bits (< 2^64).
abortfree fn fe9_mul(x: const Fe9&, y: const Fe9&) -> Fe9 {
    let a0 = x.l[0]; let a1 = x.l[1]; let a2 = x.l[2];
    let b0 = x.l[3]; let b1 = x.l[4]; let b2 = x.l[5];
    let c0 = x.l[6]; let c1 = x.l[7]; let c2 = x.l[8];
    let d0 = y.l[0]; let d1 = y.l[1]; let d2 = y.l[2];
    let e0 = y.l[3]; let e1 = y.l[4]; let e2 = y.l[5];
    let f0 = y.l[6]; let f1 = y.l[7]; let f2 = y.l[8];

    let p00 = a0 * d0;
    let p01 = a0 * d1 + a1 * d0;
    let p02 = a0 * d2 + 2 * a1 * d1 + a2 * d0;
    let p03 = 2 * (a1 * d2 + a2 * d1);
    let p04 = a2 * d2;

    let p10 = b0 * e0;
    let p11 = b0 * e1 + b1 * e0;
    let p12 = b0 * e2 + 2 * b1 * e1 + b2 * e0;
    let p13 = 2 * (b1 * e2 + b2 * e1);
    let p14 = b2 * e2;

    let p20 = c0 * f0;
    let p21 = c0 * f1 + c1 * f0;
    let p22 = c0 * f2 + 2 * c1 * f1 + c2 * f0;
    let p23 = 2 * (c1 * f2 + c2 * f1);
    let p24 = c2 * f2;

    let ab0 = a0 + b0; let ab1 = a1 + b1; let ab2 = a2 + b2;
    let de0 = d0 + e0; let de1 = d1 + e1; let de2 = d2 + e2;
    let m01_0 = ab0 * de0 - p00 - p10;
    let m01_1 = ab0 * de1 + ab1 * de0 - p01 - p11;
    let m01_2 = ab0 * de2 + 2 * ab1 * de1 + ab2 * de0 - p02 - p12;
    let m01_3 = 2 * (ab1 * de2 + ab2 * de1) - p03 - p13;
    let m01_4 = ab2 * de2 - p04 - p14;

    let ac0 = a0 + c0; let ac1 = a1 + c1; let ac2 = a2 + c2;
    let df0 = d0 + f0; let df1 = d1 + f1; let df2 = d2 + f2;
    let m02_0 = ac0 * df0 - p00 - p20 + p10;
    let m02_1 = ac0 * df1 + ac1 * df0 - p01 - p21 + p11;
    let m02_2 = ac0 * df2 + 2 * ac1 * df1 + ac2 * df0 - p02 - p22 + p12;
    let m02_3 = 2 * (ac1 * df2 + ac2 * df1) - p03 - p23 + p13;
    let m02_4 = ac2 * df2 - p04 - p24 + p14;

    let bc0 = b0 + c0; let bc1 = b1 + c1; let bc2 = b2 + c2;
    let ef0 = e0 + f0; let ef1 = e1 + f1; let ef2 = e2 + f2;
    let m12_0 = bc0 * ef0 - p10 - p20;
    let m12_1 = bc0 * ef1 + bc1 * ef0 - p11 - p21;
    let m12_2 = bc0 * ef2 + 2 * bc1 * ef1 + bc2 * ef0 - p12 - p22;
    let m12_3 = 2 * (bc1 * ef2 + bc2 * ef1) - p13 - p23;
    let m12_4 = bc2 * ef2 - p14 - p24;

    let t: u64[17] = [
        p00, p01, p02,
        p03 + m01_0, p04 + m01_1, m01_2,
        m01_3 + m02_0, m01_4 + m02_1, m02_2,
        m02_3 + m12_0, m02_4 + m12_1, m12_2,
        m12_3 + p20, m12_4 + p21, p22, p23, p24,
    ];
    return fe9_reduce_17(t);
}

// 3-way Karatsuba squaring over GF(2^255 - 19): 36 pure u64 muls, zero C calls, zero branches.
abortfree fn fe9_sqr(x: const Fe9&) -> Fe9 {
    let a0 = x.l[0]; let a1 = x.l[1]; let a2 = x.l[2];
    let b0 = x.l[3]; let b1 = x.l[4]; let b2 = x.l[5];
    let c0 = x.l[6]; let c1 = x.l[7]; let c2 = x.l[8];

    let a0_2 = 2 * a0;
    let p00 = a0 * a0;
    let p01 = a0_2 * a1;
    let p02 = a0_2 * a2 + 2 * a1 * a1;
    let p03 = 4 * a1 * a2;
    let p04 = a2 * a2;

    let b0_2 = 2 * b0;
    let p10 = b0 * b0;
    let p11 = b0_2 * b1;
    let p12 = b0_2 * b2 + 2 * b1 * b1;
    let p13 = 4 * b1 * b2;
    let p14 = b2 * b2;

    let c0_2 = 2 * c0;
    let p20 = c0 * c0;
    let p21 = c0_2 * c1;
    let p22 = c0_2 * c2 + 2 * c1 * c1;
    let p23 = 4 * c1 * c2;
    let p24 = c2 * c2;

    let ab0 = a0 + b0; let ab1 = a1 + b1; let ab2 = a2 + b2;
    let ab0_2 = 2 * ab0;
    let m01_0 = ab0 * ab0 - p00 - p10;
    let m01_1 = ab0_2 * ab1 - p01 - p11;
    let m01_2 = ab0_2 * ab2 + 2 * ab1 * ab1 - p02 - p12;
    let m01_3 = 4 * ab1 * ab2 - p03 - p13;
    let m01_4 = ab2 * ab2 - p04 - p14;

    let ac0 = a0 + c0; let ac1 = a1 + c1; let ac2 = a2 + c2;
    let ac0_2 = 2 * ac0;
    let m02_0 = ac0 * ac0 - p00 - p20 + p10;
    let m02_1 = ac0_2 * ac1 - p01 - p21 + p11;
    let m02_2 = ac0_2 * ac2 + 2 * ac1 * ac1 - p02 - p22 + p12;
    let m02_3 = 4 * ac1 * ac2 - p03 - p23 + p13;
    let m02_4 = ac2 * ac2 - p04 - p24 + p14;

    let bc0 = b0 + c0; let bc1 = b1 + c1; let bc2 = b2 + c2;
    let bc0_2 = 2 * bc0;
    let m12_0 = bc0 * bc0 - p10 - p20;
    let m12_1 = bc0_2 * bc1 - p11 - p21;
    let m12_2 = bc0_2 * bc2 + 2 * bc1 * bc1 - p12 - p22;
    let m12_3 = 4 * bc1 * bc2 - p13 - p23;
    let m12_4 = bc2 * bc2 - p14 - p24;

    let t: u64[17] = [
        p00, p01, p02,
        p03 + m01_0, p04 + m01_1, m01_2,
        m01_3 + m02_0, m01_4 + m02_1, m02_2,
        m02_3 + m12_0, m02_4 + m12_1, m12_2,
        m12_3 + p20, m12_4 + p21, p22, p23, p24,
    ];
    return fe9_reduce_17(t);
}

// Constant-time conditional swap of Fe9 values driven by swap_bit in {0, 1}.
abortfree inline fn fe9_cswap(a: Fe9&, b: Fe9&, swap_bit: u64) {
    let mask = goose_core::ct_mask_u64(swap_bit);
    for i in 9 {
        let diff = (a.l[i] ^ b.l[i]) & mask;
        a.l[i] ^= diff;
        b.l[i] ^= diff;
    }
}

// Unpacks 32 little-endian bytes into Fe9 (masking MSB bit 255 per RFC 7748 / RFC 8032).
abortfree fn fe9_frombytes(s: const u8[32]&) -> Fe9 {
    let w0 = goose_core::read_le_u64(s[..], 0);
    let w1 = goose_core::read_le_u64(s[..], 8);
    let w2 = goose_core::read_le_u64(s[..], 16);
    let w3 = goose_core::read_le_u64(s[..], 24) & 0x7FFFFFFFFFFFFFFF;
    return Fe9 {
        l: [
            w0 & FE9_M29,
            (w0 >> 29) & FE9_M28,
            ((w0 >> 57) | (w1 << 7)) & FE9_M28,
            (w1 >> 21) & FE9_M29,
            ((w1 >> 50) | (w2 << 14)) & FE9_M28,
            (w2 >> 14) & FE9_M28,
            ((w2 >> 42) | (w3 << 22)) & FE9_M29,
            (w3 >> 7) & FE9_M28,
            (w3 >> 35) & FE9_M28,
        ],
    };
}

abortfree inline fn fe9_carry_pass(h: u64[9]&) -> u64 {
    var c = h[0] >> 29;
    h[0] &= FE9_M29;
    h[1] += c; c = h[1] >> 28; h[1] &= FE9_M28;
    h[2] += c; c = h[2] >> 28; h[2] &= FE9_M28;
    h[3] += c; c = h[3] >> 29; h[3] &= FE9_M29;
    h[4] += c; c = h[4] >> 28; h[4] &= FE9_M28;
    h[5] += c; c = h[5] >> 28; h[5] &= FE9_M28;
    h[6] += c; c = h[6] >> 29; h[6] &= FE9_M29;
    h[7] += c; c = h[7] >> 28; h[7] &= FE9_M28;
    h[8] += c; c = h[8] >> 28; h[8] &= FE9_M28;
    return c;
}

// Constant-time full reduction mod (2^255 - 19) and 32-byte little-endian encoding.
// Defense(fe9-ct-reduce): Conditional subtraction of p uses carry-out q in {0,1} with zero branches.
abortfree fn fe9_tobytes(x: Fe9) -> u8[32] {
    var h = x.l;
    h[0] += 19 * fe9_carry_pass(h);
    h[0] += 19 * fe9_carry_pass(h);
    let _ = fe9_carry_pass(h);

    var q = (h[0] + 19) >> 29;
    q = (h[1] + q) >> 28;
    q = (h[2] + q) >> 28;
    q = (h[3] + q) >> 29;
    q = (h[4] + q) >> 28;
    q = (h[5] + q) >> 28;
    q = (h[6] + q) >> 29;
    q = (h[7] + q) >> 28;
    q = (h[8] + q) >> 28;
    h[0] += 19 * q;
    let _ = fe9_carry_pass(h);

    let w0 = h[0] | (h[1] << 29) | (h[2] << 57);
    let w1 = (h[2] >> 7) | (h[3] << 21) | (h[4] << 50);
    let w2 = (h[4] >> 14) | (h[5] << 14) | (h[6] << 42);
    let w3 = (h[6] >> 22) | (h[7] << 7) | (h[8] << 35);
    var out: u8[32] = [0; 32];
    goose_core::write_le_u64_at(out[..], 0, w0);
    goose_core::write_le_u64_at(out[..], 8, w1);
    goose_core::write_le_u64_at(out[..], 16, w2);
    goose_core::write_le_u64_at(out[..], 24, w3);
    return out;
}

abortfree fn fe9_sqrn(x: Fe9, count: i64) -> Fe9 {
    var r = x;
    for _ in count {
        r = fe9_sqr(r);
    }
    return r;
}

// Computes z^((p - 5) / 8) = z^(2^252 - 3) for Ed25519 square-root decompression.
abortfree fn fe9_pow22523(z: Fe9) -> Fe9 {
    let t0 = fe9_sqr(z);
    let t1 = fe9_sqrn(t0, 2);
    let t1b = fe9_mul(z, t1);
    let t0b = fe9_mul(t0, t1b);
    let t1c = fe9_sqr(t0b);
    let t1d = fe9_mul(t1b, t1c);
    let t0c = fe9_sqrn(t1d, 5);
    let t0d = fe9_mul(t0c, t1d);
    let t1e = fe9_sqrn(t0d, 10);
    let t1f = fe9_mul(t1e, t0d);
    let t2 = fe9_sqrn(t1f, 20);
    let t2b = fe9_mul(t2, t1f);
    let t2c = fe9_sqrn(t2b, 10);
    let t0e = fe9_mul(t2c, t0d);
    let t1g = fe9_sqrn(t0e, 50);
    let t1h = fe9_mul(t1g, t0e);
    let t2d = fe9_sqrn(t1h, 100);
    let t2e = fe9_mul(t2d, t1h);
    let t2f = fe9_sqrn(t2e, 50);
    let t0f = fe9_mul(t2f, t0e);
    let t0g = fe9_sqrn(t0f, 2);
    return fe9_mul(t0g, z);
}

// Computes z^(p - 2) = z^(2^255 - 21) mod p (constant-time Fermat inversion).
abortfree fn fe9_inv(z: Fe9) -> Fe9 {
    let t0 = fe9_sqr(z);
    let t1 = fe9_sqrn(t0, 2);
    let t1b = fe9_mul(z, t1);
    let t0b = fe9_mul(t0, t1b);
    let t2 = fe9_sqr(t0b);
    let t1c = fe9_mul(t1b, t2);
    let t2b = fe9_sqrn(t1c, 5);
    let t1d = fe9_mul(t2b, t1c);
    let t2c = fe9_sqrn(t1d, 10);
    let t2d = fe9_mul(t2c, t1d);
    let t3 = fe9_sqrn(t2d, 20);
    let t2e = fe9_mul(t3, t2d);
    let t2f = fe9_sqrn(t2e, 10);
    let t1e = fe9_mul(t2f, t1d);
    let t2g = fe9_sqrn(t1e, 50);
    let t2h = fe9_mul(t2g, t1e);
    let t3b = fe9_sqrn(t2h, 100);
    let t2i = fe9_mul(t3b, t2h);
    let t2j = fe9_sqrn(t2i, 50);
    let t1f = fe9_mul(t2j, t1e);
    let t1g = fe9_sqrn(t1f, 5);
    return fe9_mul(t1g, t0b);
}

// Checks whether encoded Edwards y-coordinate (ignoring bit 255) is strictly < 2^255 - 19.
abortfree fn fe9_is_canonical_y(s: const u8[32]&) -> bool {
    let w0 = goose_core::read_le_u64(s[..], 0);
    let w1 = goose_core::read_le_u64(s[..], 8);
    let w2 = goose_core::read_le_u64(s[..], 16);
    let w3 = goose_core::read_le_u64(s[..], 24) & 0x7FFFFFFFFFFFFFFF;
    if w3 < 0x7FFFFFFFFFFFFFFF { return true; }
    if w2 < 0xFFFFFFFFFFFFFFFF { return true; }
    if w1 < 0xFFFFFFFFFFFFFFFF { return true; }
    return w0 < 0xFFFFFFFFFFFFFFED;
}

// Checks whether encoded y-coordinate (ignoring bit 255) matches any of the 8 small-order E[8] points.
abortfree fn fe9_is_torsion_y(s: const u8[32]&) -> bool {
    let w0 = goose_core::read_le_u64(s[..], 0);
    let w1 = goose_core::read_le_u64(s[..], 8);
    let w2 = goose_core::read_le_u64(s[..], 16);
    let w3 = goose_core::read_le_u64(s[..], 24) & 0x7FFFFFFFFFFFFFFF;
    if w1 == 0 && w2 == 0 && w3 == 0 && (w0 == 0 || w0 == 1) { return true; }
    if w0 == 0xFFFFFFFFFFFFFFEC && w1 == 0xFFFFFFFFFFFFFFFF &&
        w2 == 0xFFFFFFFFFFFFFFFF && w3 == 0x7FFFFFFFFFFFFFFF {
        return true;
    }
    var masked = s;
    masked[31] &= 0x7F;
    return ct_eq_tag32(masked, ED25519_TORSION_Y8A) || ct_eq_tag32(masked, ED25519_TORSION_Y8B);
}

// ---- Edwards curve point operations (0-BCE) --------------------------------

abortfree inline fn ge_p1p1_to_p2(p: GeP1P1) -> GeP2 {
    return GeP2 {
        x: fe9_mul(p.x, p.t),
        y: fe9_mul(p.y, p.z),
        z: fe9_mul(p.z, p.t),
    };
}

abortfree inline fn ge_p1p1_to_p3(p: GeP1P1) -> GeP3 {
    return GeP3 {
        x: fe9_mul(p.x, p.t),
        y: fe9_mul(p.y, p.z),
        z: fe9_mul(p.z, p.t),
        t: fe9_mul(p.x, p.y),
    };
}

abortfree inline fn ge_p3_to_cached(p: GeP3) -> GeCached {
    return GeCached {
        ypx: fe9_add(p.y, p.x),
        ymx: fe9_sub(p.y, p.x),
        z:   p.z,
        t2d: fe9_mul(p.t, FE9_D2),
    };
}

// Projective doubling P2 -> P1P1: 4S, 0M (Hisil et al. / Ref10 for a = -1).
abortfree inline fn ge_p2_dbl(p: GeP2) -> GeP1P1 {
    let xx = fe9_sqr(p.x);
    let yy = fe9_sqr(p.y);
    let zz = fe9_sqr(p.z);
    let b = fe9_add(zz, zz);
    let xpy = fe9_add(p.x, p.y);
    let xpy2 = fe9_sqr(xpy);
    let r_y = fe9_add(yy, xx);
    let r_z = fe9_sub(yy, xx);
    let r_x = fe9_sub(xpy2, r_y);
    let r_t = fe9_sub(b, r_z);
    return GeP1P1 { x: r_x, y: r_y, z: r_z, t: r_t };
}

abortfree inline fn ge_p3_dbl(p: GeP3) -> GeP1P1 {
    return ge_p2_dbl(GeP2 { x: p.x, y: p.y, z: p.z });
}

// Mixed addition P3 + Precomp -> P1P1: 3M, 0S.
abortfree inline fn ge_madd(p: const GeP3&, q: const GePrecomp&) -> GeP1P1 {
    let ypx = fe9_add(p.y, p.x);
    let ymx = fe9_sub(p.y, p.x);
    let a = fe9_mul(ypx, q.ypx);
    let b = fe9_mul(ymx, q.ymx);
    let c = fe9_mul(p.t, q.xy2d);
    let d = fe9_add(p.z, p.z);
    return GeP1P1 {
        x: fe9_sub(a, b),
        y: fe9_add(a, b),
        z: fe9_add(d, c),
        t: fe9_sub(d, c),
    };
}

// Mixed subtraction P3 - Precomp -> P1P1: 3M, 0S.
abortfree inline fn ge_msub(p: const GeP3&, q: const GePrecomp&) -> GeP1P1 {
    let ypx = fe9_add(p.y, p.x);
    let ymx = fe9_sub(p.y, p.x);
    let a = fe9_mul(ypx, q.ymx);
    let b = fe9_mul(ymx, q.ypx);
    let c = fe9_mul(p.t, q.xy2d);
    let d = fe9_add(p.z, p.z);
    return GeP1P1 {
        x: fe9_sub(a, b),
        y: fe9_add(a, b),
        z: fe9_sub(d, c),
        t: fe9_add(d, c),
    };
}

// Cached projective addition P3 + Cached -> P1P1: 4M, 0S.
abortfree inline fn ge_add(p: const GeP3&, q: const GeCached&) -> GeP1P1 {
    let ypx = fe9_add(p.y, p.x);
    let ymx = fe9_sub(p.y, p.x);
    let a = fe9_mul(ypx, q.ypx);
    let b = fe9_mul(ymx, q.ymx);
    let c = fe9_mul(p.t, q.t2d);
    let zz = fe9_mul(p.z, q.z);
    let d = fe9_add(zz, zz);
    return GeP1P1 {
        x: fe9_sub(a, b),
        y: fe9_add(a, b),
        z: fe9_add(d, c),
        t: fe9_sub(d, c),
    };
}

// Cached projective subtraction P3 - Cached -> P1P1: 4M, 0S.
abortfree inline fn ge_sub(p: const GeP3&, q: const GeCached&) -> GeP1P1 {
    let ypx = fe9_add(p.y, p.x);
    let ymx = fe9_sub(p.y, p.x);
    let a = fe9_mul(ypx, q.ymx);
    let b = fe9_mul(ymx, q.ypx);
    let c = fe9_mul(p.t, q.t2d);
    let zz = fe9_mul(p.z, q.z);
    let d = fe9_add(zz, zz);
    return GeP1P1 {
        x: fe9_sub(a, b),
        y: fe9_add(a, b),
        z: fe9_sub(d, c),
        t: fe9_add(d, c),
    };
}

// Constant-time Niels table lookup for signed digit in [-8, 8] at comb position pos in 0..31.
// Defense(ed25519-ct-table-scan): Scans all 8 entries unconditionally via ct_barrier_u32 so cache
// lines and branches are independent of the secret scalar nibble.
abortfree fn ge_select_base_ct(pos: i64, digit_i32: i32) -> GePrecomp {
    let d_u32 = ct_barrier_u32(digit_i32 as! u32);
    let neg_bit = (d_u32 >> 31) & 1;
    let neg_m32 = 0 - neg_bit;
    let abs_d = (d_u32 ^ neg_m32) - neg_m32;

    var out = GePrecomp { ypx: FE9_ONE, ymx: FE9_ONE, xy2d: FE9_ZERO };
    let row_base = (pos & 31) * 216;
    for j in 8 {
        let eq64: u64 = goose_core::ct_eq_u32(abs_d, (j + 1) as u32);
        let m64 = 0 - eq64;
        let off = row_base + j * 27;
        guard off >= 0 && off + 27 <= 6912 else { break; }
        for k in 9 {
            let v0: u64 = FE9_BASE_TABLE[off + k];
            let v1: u64 = FE9_BASE_TABLE[off + 9 + k];
            let v2: u64 = FE9_BASE_TABLE[off + 18 + k];
            out.ypx.l[k] = (out.ypx.l[k] & (~m64)) | (v0 & m64);
            out.ymx.l[k] = (out.ymx.l[k] & (~m64)) | (v1 & m64);
            out.xy2d.l[k] = (out.xy2d.l[k] & (~m64)) | (v2 & m64);
        }
    }

    let neg_xy2d = fe9_neg(out.xy2d);
    let neg_bit64: u64 = neg_bit;
    let neg_m64 = 0 - neg_bit64;
    for k in 9 {
        let diff = (out.ypx.l[k] ^ out.ymx.l[k]) & neg_m64;
        out.ypx.l[k] ^= diff;
        out.ymx.l[k] ^= diff;
        out.xy2d.l[k] = (out.xy2d.l[k] & (~neg_m64)) | (neg_xy2d.l[k] & neg_m64);
    }
    return out;
}

// Constant-time fixed-base scalar multiplication a * B for any scalar with bit 255 == 0.
// Uses 32x8 radix-16 signed comb (64 mixed adds + 4 doublings).
abortfree fn ge_scalarmult_base_ct(a: const u8[32]&) -> GeP3 {
    var e: i32[64] = [0; 64];
    defer secure_zeroize_i32_slice(e[..]);
    for i in 32 {
        e[2 * i] = a[i] & 15;
        e[2 * i + 1] = (a[i] >> 4) & 15;
    }
    var carry: i32 = 0;
    for i in 63 {
        let v = e[i] + carry;
        carry = (v + 8) >> 4;
        e[i] = v - (carry << 4);
    }
    e[63] += carry;

    var h = GeP3 { x: FE9_ZERO, y: FE9_ONE, z: FE9_ONE, t: FE9_ZERO };
    for i in 32 {
        let t = ge_select_base_ct(i, e[2 * i + 1]);
        h = ge_p1p1_to_p3(ge_madd(h, t));
    }
    var r = ge_p3_dbl(h);
    r = ge_p2_dbl(ge_p1p1_to_p2(r));
    r = ge_p2_dbl(ge_p1p1_to_p2(r));
    h = ge_p1p1_to_p3(ge_p2_dbl(ge_p1p1_to_p2(r)));
    for i in 32 {
        let t = ge_select_base_ct(i, e[2 * i]);
        h = ge_p1p1_to_p3(ge_madd(h, t));
    }
    return h;
}

abortfree inline fn ge_p3_tobytes_with_inv(p: GeP3, inv_z: Fe9) -> u8[32] {
    let x = fe9_mul(p.x, inv_z);
    let y = fe9_mul(p.y, inv_z);
    var out = fe9_tobytes(y);
    let xb = fe9_tobytes(x);
    out[31] |= (xb[0] & 1) << 7;
    return out;
}

abortfree inline fn ge_p2_tobytes(p: GeP2) -> u8[32] {
    let inv_z = fe9_inv(p.z);
    let x = fe9_mul(p.x, inv_z);
    let y = fe9_mul(p.y, inv_z);
    var out = fe9_tobytes(y);
    let xb = fe9_tobytes(x);
    out[31] |= (xb[0] & 1) << 7;
    return out;
}

// ---- Strict public-key decoding & Straus wNAF verification -----------------

// Decodes a 32-byte Ed25519 public key into -A, enforcing RFC 8032 / C2SP strict rules:
// canonical y < p, non-small-order (rejects all 8 E[8] points), valid x, and no -0 sign bit.
abortfree fn ge_frombytes_negate_strict(s: const u8[32]&, out: GeP3&) -> bool {
    guard fe9_is_canonical_y(s) && !fe9_is_torsion_y(s) else { return false; }
    let y = fe9_frombytes(s);
    let y2 = fe9_sqr(y);
    let u = fe9_sub(y2, FE9_ONE);
    let y2d = fe9_mul(y2, FE9_D);
    let v = fe9_add(y2d, FE9_ONE);
    let v2 = fe9_sqr(v);
    let v3 = fe9_mul(v2, v);
    let v6 = fe9_sqr(v3);
    let v7 = fe9_mul(v6, v);
    let uv3 = fe9_mul(u, v3);
    let uv7 = fe9_mul(u, v7);
    let pow_uv7 = fe9_pow22523(uv7);
    var x = fe9_mul(uv3, pow_uv7);

    let x2 = fe9_sqr(x);
    let vx2 = fe9_mul(x2, v);
    let check_pos = fe9_tobytes(fe9_sub(vx2, u));
    if ct_is_zero_bit(check_pos[..]) == 0 {
        let check_neg = fe9_tobytes(fe9_add(vx2, u));
        guard ct_is_zero_bit(check_neg[..]) == 1 else { return false; }
        x = fe9_mul(x, FE9_SQRT_M1);
    }

    let xb = fe9_tobytes(x);
    let sign = (s[31] >> 7) & 1;
    if ct_is_zero_bit(xb[..]) == 1 {
        guard sign == 0 else { return false; }
    } else if (xb[0] & 1) == sign {
        x = fe9_neg(x);
    }

    out = GeP3 { x: x, y: y, z: FE9_ONE, t: fe9_mul(x, y) };
    return true;
}

// Loads odd multiple (2*idx + 1) * base from a 1728-element u32 Niels table.
abortfree inline fn ge_load_table_precomp(tbl: const u32[1728]&, idx: i64) -> GePrecomp {
    let off = (idx & 63) * 27;
    var out = GePrecomp { .. };
    guard off >= 0 && off + 27 <= 1728 else { return out; }
    for k in 9 {
        out.ypx.l[k] = tbl[off + k];
        out.ymx.l[k] = tbl[off + 9 + k];
        out.xy2d.l[k] = tbl[off + 18 + k];
    }
    return out;
}

// Loads odd multiple (2*idx + 1) * B from FE9_BI_TABLE (public verification input).
abortfree inline fn ge_load_bi_precomp(idx: i64) -> GePrecomp {
    return ge_load_table_precomp(FE9_BI_TABLE, idx);
}

// ---- Antipa 128-bit 4-way Straus verification (strict mod 8L) --------------

// 8 * L in 4 little-endian u64 limbs (full group order |E(Fp)| = 8L preserves E[8] torsion).
const SC_8L_U256: const u64[4] = [
    0xC09318D2E7AE9F68,
    0xA6F7CEF517BCE6B2,
    0x0000000000000000,
    0x8000000000000000,
];

abortfree inline fn u256_bitlen(a: const u64[4]&) -> i64 {
    if a[3] != 0 { return 256 - clz(a[3]); }
    if a[2] != 0 { return 192 - clz(a[2]); }
    if a[1] != 0 { return 128 - clz(a[1]); }
    if a[0] != 0 { return 64 - clz(a[0]); }
    return 0;
}

abortfree inline fn u256_ge(a: const u64[4]&, b: const u64[4]&) -> bool {
    if a[3] != b[3] { return a[3] > b[3]; }
    if a[2] != b[2] { return a[2] > b[2]; }
    if a[1] != b[1] { return a[1] > b[1]; }
    return a[0] >= b[0];
}

abortfree inline fn u256_shl(a: const u64[4]&, shift: i64) -> u64[4] {
    if shift <= 0 { return a; }
    if shift >= 256 { return [0; 4]; }
    let w = shift >> 6;
    let b = (shift & 63) as u32;
    var out: u64[4] = [0; 4];
    var i:   i64    = 3;
    while i >= w {
        let src = i - w;
        guard src >= 0 && src < 4 && i >= 0 && i < 4 else { break; }
        var v = a[src] << b;
        if b > 0 && src > 0 {
            v |= a[src - 1] >> (64 - b);
        }
        out[i] = v;
        i -= 1;
    }
    return out;
}

abortfree inline fn u256_sub(a: const u64[4]&, b: const u64[4]&) -> u64[4] {
    var out: u64[4] = [0; 4];
    var borrow = 0 as u64;
    for i in 4 {
        let d1 = a[i] - b[i];
        let b1: u64 = if a[i] < b[i] { 1 } else { 0 };
        let d2 = d1 - borrow;
        let b2: u64 = if d1 < borrow { 1 } else { 0 };
        out[i] = d2;
        borrow = b1 | b2;
    }
    return out;
}

abortfree inline fn u256_add(a: const u64[4]&, b: const u64[4]&) -> u64[4] {
    var out: u64[4] = [0; 4];
    var carry = 0 as u64;
    for i in 4 {
        let s1 = a[i] + b[i];
        let c1: u64 = if s1 < a[i] { 1 } else { 0 };
        let s2 = s1 + carry;
        let c2: u64 = if s2 < s1 { 1 } else { 0 };
        out[i] = s2;
        carry = c1 | c2;
    }
    return out;
}

abortfree inline fn u256_store_le(a: const u64[4]&, out: u8[32]&) {
    goose_core::write_le_u64_at(out[..], 0, a[0]);
    goose_core::write_le_u64_at(out[..], 8, a[1]);
    goose_core::write_le_u64_at(out[..], 16, a[2]);
    goose_core::write_le_u64_at(out[..], 24, a[3]);
}

abortfree inline fn u256_reduce_step(
    r0: u64[4]&,
    r1: const u64[4]&,
    t0: u64[4]&,
    t1: const u64[4]&,
) {
    var bl0 = u256_bitlen(r0);
    let bl1 = u256_bitlen(r1);
    while bl0 >= bl1 && bl1 > 0 {
        var shift = bl0 - bl1;
        var r1_s = u256_shl(r1, shift);
        if !u256_ge(r0, r1_s) {
            if shift == 0 { break; }
            shift -= 1;
            r1_s = u256_shl(r1, shift);
        }
        r0 = u256_sub(r0, r1_s);
        let t1_s = u256_shl(t1, shift);
        t0 = u256_add(t0, t1_s);
        bl0 = u256_bitlen(r0);
    }
}

// Public-input half-GCD modulo 8L finding odd u > 0 and v >= 0 with <= 132 bits such that
// (if out_v_neg then -u else +u) * h === v (mod 8L).
// Invariant(antipa-strict-8l): Reducing modulo 8L with odd u guarantees gcd(u, 8L) = 1 so
// [u](s*B - h*A - R) == O <=> s*B - h*A - R == O on all points including mixed-order A.
abortfree fn sc_half_gcd_mod_8l(
    h_bytes:   const u8[32]&,
    out_u:     u8[32]&,
    out_v:     u8[32]&,
    out_v_neg: bool&,
) -> bool {
    var r0: u64[4] = SC_8L_U256;
    var r1: u64[4] = [
        goose_core::read_le_u64(h_bytes[..], 0),
        goose_core::read_le_u64(h_bytes[..], 8),
        goose_core::read_le_u64(h_bytes[..], 16),
        goose_core::read_le_u64(h_bytes[..], 24),
    ];
    if u256_bitlen(r1) == 0 {
        out_u = [0; 32];
        out_u[0] = 1;
        out_v = [0; 32];
        out_v_neg = false;
        return true;
    }
    var t0: u64[4] = [0, 0, 0, 0];
    var t1: u64[4] = [1, 0, 0, 0];
    var neg0 = true;
    var neg1 = false;
    while u256_bitlen(r1) > 128 {
        u256_reduce_step(r0, r1, t0, t1);
        let tr = r0; r0 = r1; r1 = tr;
        let tt = t0; t0 = t1; t1 = tt;
        let tn = neg0; neg0 = neg1; neg1 = tn;
    }
    if (t1[0] & 1) == 1 && u256_bitlen(t1) <= 132 {
        u256_store_le(t1, out_u);
        u256_store_le(r1, out_v);
        out_v_neg = neg1;
        return true;
    }
    if (t0[0] & 1) == 1 && u256_bitlen(t0) <= 132 && u256_bitlen(r0) <= 132 {
        u256_store_le(t0, out_u);
        u256_store_le(r0, out_v);
        out_v_neg = neg0;
        return true;
    }
    if u256_bitlen(r1) > 0 {
        u256_reduce_step(r0, r1, t0, t1);
        if (t0[0] & 1) == 1 && u256_bitlen(t0) <= 132 && u256_bitlen(r0) <= 132 {
            u256_store_le(t0, out_u);
            u256_store_le(r0, out_v);
            out_v_neg = neg0;
            return true;
        }
    }
    return false;
}

// Compact wNAF encoder for <= 132-bit public scalars into i8[136] (width <= 8).
// Uses 3 little-endian u64 words so window extraction is O(1) shift+mask per non-zero digit.
abortfree fn sc_slide_wnaf_136(a: const u8[:], nbits: i64, width: i32, out: i8[136]&) {
    var w0 = 0 as u64;
    var w1 = 0 as u64;
    var w2 = 0 as u64;
    if a.len >= 16 {
        w0 = goose_core::read_le_u64(a, 0);
        w1 = goose_core::read_le_u64(a, 8);
        if a.len >= 17 {
            w2 = a[16];
        }
    } else {
        for k in a.len {
            let sh = ((k & 7) * 8) as u32;
            if k < 8 { w0 |= (a[k] as u64) << sh; } else { w1 |= (a[k] as u64) << sh; }
        }
    }
    let half: i32 = (1 << (width - 1)) as i32;
    let full: i32 = (1 << width) as i32;
    let mask: u64 = (full - 1) as u64;
    var carry: i32 = 0;
    var i:     i64 = 0;
    while (i < nbits || carry != 0) && i < 136 {
        let cur_bit: i32 = if i < nbits {
            let word = if i < 64 { w0 } else if i < 128 { w1 } else { w2 };
            ((word >> ((i & 63) as u32)) & 1) as i32
        } else {
            0
        };
        let bit = cur_bit + carry;
        if (bit & 1) == 0 {
            carry = bit >> 1;
            i += 1;
            continue;
        }
        var win = 0 as u64;
        if i < nbits {
            let sh = (i & 63) as u32;
            if i < 64 {
                win = w0 >> sh;
                if sh > 0 { win |= w1 << (64 - sh); }
            } else if i < 128 {
                win = w1 >> sh;
                if sh > 0 { win |= w2 << (64 - sh); }
            } else {
                win = w2 >> sh;
            }
            let rem = nbits - i;
            if rem < width {
                win &= ((1 as u64) << (rem as u32)) - 1;
            } else {
                win &= mask;
            }
        }
        let wval = (win as i32) + carry;
        if wval >= half {
            out[i] = (wval - full) as i8;
            carry = 1;
        } else {
            out[i] = wval as i8;
            carry = 0;
        }
        i += width;
    }
}

abortfree inline fn ge_build_cached_4(p: const GeP3&, tbl: GeCached[4]&) {
    tbl[0] = ge_p3_to_cached(p);
    let p2 = ge_p1p1_to_p3(ge_p3_dbl(p));
    var cur = p;
    for j in 1..4 {
        cur = ge_p1p1_to_p3(ge_add(p2, tbl[j - 1]));
        tbl[j] = ge_p3_to_cached(cur);
    }
}

abortfree inline fn ge_apply_cached4_naf_inplace(t: GeP1P1&, d: i8, tbl: const GeCached[4]&) {
    if d > 0 {
        let k = ((d as i32) >> 1) as i64;
        guard k >= 0 && k < 4 else { return; }
        let p3 = ge_p1p1_to_p3(t);
        t = ge_add(p3, tbl[k]);
    } else {
        let k = ((-(d as i32)) >> 1) as i64;
        guard k >= 0 && k < 4 else { return; }
        let p3 = ge_p1p1_to_p3(t);
        t = ge_sub(p3, tbl[k]);
    }
}

abortfree inline fn ge_apply_table_naf_inplace(t: GeP1P1&, d: i8, tbl: const u32[1728]&) {
    let p3 = ge_p1p1_to_p3(t);
    if d > 0 {
        let pre = ge_load_table_precomp(tbl, (d as i32) >> 1);
        t = ge_madd(p3, pre);
    } else {
        let pre = ge_load_table_precomp(tbl, (-(d as i32)) >> 1);
        t = ge_msub(p3, pre);
    }
}

// 132-bit 4-way Straus wNAF verification sum: w_lo*B + w_hi*(2^128*B) + v*a_eff + u*(-R).
abortfree fn ge_quad_scalarmult_132(
    w_bytes: const u8[32]&,
    v_bytes: const u8[32]&,
    a_eff:   const GeP3&,
    u_bytes: const u8[32]&,
    r_neg:   const GeP3&,
) -> GeP2 {
    var wlo_naf: i8[136] = [0; 136];
    var whi_naf: i8[136] = [0; 136];
    var v_naf:   i8[136] = [0; 136];
    var u_naf:   i8[136] = [0; 136];
    sc_slide_wnaf_136(w_bytes[0..16], 128, 8, wlo_naf);
    sc_slide_wnaf_136(w_bytes[16..32], 128, 8, whi_naf);
    sc_slide_wnaf_136(v_bytes[0..17], 132, 4, v_naf);
    sc_slide_wnaf_136(u_bytes[0..17], 132, 4, u_naf);

    var a_tbl: GeCached[4] = [GeCached { .. }; 4];
    var r_tbl: GeCached[4] = [GeCached { .. }; 4];
    ge_build_cached_4(a_eff, a_tbl);
    ge_build_cached_4(r_neg, r_tbl);

    var top: i64 = 135;
    while top >= 0 && wlo_naf[top] == 0 && whi_naf[top] == 0 && v_naf[top] == 0 && u_naf[top] == 0 {
        top -= 1;
    }

    var acc = GeP2 { x: FE9_ZERO, y: FE9_ONE, z: FE9_ONE };
    var idx = top;
    while idx >= 0 {
        var t = ge_p2_dbl(acc);
        let vd = v_naf[idx];
        if vd != 0 { ge_apply_cached4_naf_inplace(t, vd, a_tbl); }
        let ud = u_naf[idx];
        if ud != 0 { ge_apply_cached4_naf_inplace(t, ud, r_tbl); }
        let wld = wlo_naf[idx];
        if wld != 0 { ge_apply_table_naf_inplace(t, wld, FE9_BI_TABLE); }
        let whd = whi_naf[idx];
        if whd != 0 { ge_apply_table_naf_inplace(t, whd, FE9_BI128_TABLE); }
        acc = ge_p1p1_to_p2(t);
        idx -= 1;
    }
    return acc;
}

// Checks whether a projective GeP2 point equals the Edwards identity (0 : 1 : 1) without inversion.
abortfree fn ge_p2_is_identity(p: const GeP2&) -> bool {
    let xb = fe9_tobytes(p.x);
    let yzb = fe9_tobytes(fe9_sub(p.y, p.z));
    let zb = fe9_tobytes(p.z);
    return ct_is_zero_bit(xb[..]) == 1 && ct_is_zero_bit(yzb[..]) == 1 && ct_is_zero_bit(zb[..]) == 0;
}

// Computes signed wNAF sliding window representation of a 256-bit public scalar (width <= 8).
abortfree fn sc_slide_wnaf(a: const u8[32]&, width: i32, out: i32[256]&) {
    let half: i32 = (1 << (width - 1)) as i32;
    let full: i32 = (1 << width) as i32;
    var carry: i32 = 0;
    var i:     i64 = 0;
    while i < 256 {
        let bit: i32 = ((a[i >> 3] >> ((i & 7) as u32)) & 1) + carry;
        if (bit & 1) == 0 {
            carry = bit >> 1;
            i += 1;
            continue;
        }
        var wval = carry;
        for b in (width as i64) {
            let pos = i + b;
            guard pos >= 0 && pos < 256 else { break; }
            let bit_b: i32 = (a[pos >> 3] >> ((pos & 7) as u32)) & 1;
            wval += bit_b << (b as i32);
        }
        if wval >= half {
            out[i] = wval - full;
            carry = 1;
        } else {
            out[i] = wval;
            carry = 0;
        }
        i += width;
    }
}

// Public-input Straus wNAF double-scalar multiplication: s * B + h * a_neg (with a_neg = -A).
abortfree fn ge_double_scalarmult_vartime(
    h_bytes: const u8[32]&,
    a_neg:   const GeP3&,
    s_bytes: const u8[32]&,
) -> GeP2 {
    var h_naf: i32[256] = [0; 256];
    var s_naf: i32[256] = [0; 256];
    sc_slide_wnaf(h_bytes, 5, h_naf);
    sc_slide_wnaf(s_bytes, 8, s_naf);

    // Precompute odd multiples [1(-A), 3(-A), ..., 15(-A)].
    var a_tbl: GeCached[8] = [GeCached { .. }; 8];
    a_tbl[0] = ge_p3_to_cached(a_neg);
    let a2 = ge_p1p1_to_p3(ge_p3_dbl(a_neg));
    var cur = a_neg;
    for j in 1..8 {
        cur = ge_p1p1_to_p3(ge_add(a2, a_tbl[j - 1]));
        a_tbl[j] = ge_p3_to_cached(cur);
    }

    var top: i64 = 255;
    while top >= 0 && h_naf[top] == 0 && s_naf[top] == 0 {
        top -= 1;
    }

    var r = GeP2 { x: FE9_ZERO, y: FE9_ONE, z: FE9_ONE };
    var idx = top;
    while idx >= 0 {
        var t = ge_p2_dbl(r);
        let hd = h_naf[idx];
        let sd = s_naf[idx];
        if hd > 0 {
            let k = (hd >> 1) as i64;
            guard k >= 0 && k < 8 else { break; }
            let p3 = ge_p1p1_to_p3(t);
            t = ge_add(p3, a_tbl[k]);
        } else if hd < 0 {
            let k = ((-hd) >> 1) as i64;
            guard k >= 0 && k < 8 else { break; }
            let p3 = ge_p1p1_to_p3(t);
            t = ge_sub(p3, a_tbl[k]);
        }
        if sd > 0 {
            let p3 = ge_p1p1_to_p3(t);
            let pre = ge_load_bi_precomp(sd >> 1);
            t = ge_madd(p3, pre);
        } else if sd < 0 {
            let p3 = ge_p1p1_to_p3(t);
            let pre = ge_load_bi_precomp((-sd) >> 1);
            t = ge_msub(p3, pre);
        }
        r = ge_p1p1_to_p2(t);
        idx -= 1;
    }
    return r;
}

// ---- Constant-time 16-bit Montgomery scalar arithmetic mod L ---------------

abortfree inline fn sc_load_16(s: const u8[:], off: i64) -> u64[16] {
    var out: u64[16] = [0; 16];
    guard off >= 0 && off + 32 <= s.len else { return out; }
    for i in 16 {
        let p = off + i * 2;
        out[i] = s[p] | ((s[p + 1] as u64) << 8);
    }
    return out;
}

abortfree inline fn sc_store_16(a: u64[16]) -> u8[32] {
    var out: u8[32] = [0; 32];
    for i in 16 {
        out[i * 2] = (a[i] & 0xFF) as u8;
        out[i * 2 + 1] = ((a[i] >> 8) & 0xFF) as u8;
    }
    return out;
}

// Branchless conditional subtraction of L when 17-limb t >= L (with t < 2*L).
abortfree fn sc_sub_l_ct(t: u64[17]) -> u64[16] {
    var d: u64[16] = [0; 16];
    var borrow = 0 as u64;
    for i in 16 {
        let diff = t[i] - SC_L[i] - borrow;
        d[i] = diff & 0xFFFF;
        borrow = (diff >> 63) & 1;
    }
    let diff16 = t[16] - borrow;
    let underflow = (diff16 >> 63) & 1;
    let take_d = goose_core::ct_mask_u64(1 ^ underflow);
    var out: u64[16] = [0; 16];
    for i in 16 {
        out[i] = (t[i] & (~take_d)) | (d[i] & take_d);
    }
    return out;
}

// Computes (a * b * 2^-256) mod L in constant time for any 256-bit a and b < L.
abortfree fn sc_mul_mont(a: u64[16], b: u64[16]) -> u64[16] {
    var t: u64[18] = [0; 18];
    defer secure_zeroize_u64_slice(t[..]);
    for i in 16 {
        let ai = a[i];
        var carry = 0 as u64;
        for j in 16 {
            let v = t[j] + ai * b[j] + carry;
            t[j] = v & 0xFFFF;
            carry = v >> 16;
        }
        let v16 = t[16] + carry;
        t[16] = v16 & 0xFFFF;
        t[17] = v16 >> 16;

        let m = (t[0] * SC_L_INV16) & 0xFFFF;
        var m_carry = (t[0] + m * SC_L[0]) >> 16;
        for j in 1..16 {
            let v = t[j] + m * SC_L[j] + m_carry;
            t[j - 1] = v & 0xFFFF;
            m_carry = v >> 16;
        }
        let v16m = t[16] + m_carry;
        t[15] = v16m & 0xFFFF;
        t[16] = t[17] + (v16m >> 16);
        t[17] = 0;
    }
    var t17: u64[17] = [0; 17];
    for i in 17 { t17[i] = t[i]; }
    return sc_sub_l_ct(t17);
}

abortfree fn sc_add_mod_l(a: u64[16], b: u64[16]) -> u64[16] {
    var t: u64[17] = [0; 17];
    var carry = 0 as u64;
    for i in 16 {
        let v = a[i] + b[i] + carry;
        t[i] = v & 0xFFFF;
        carry = v >> 16;
    }
    t[16] = carry;
    return sc_sub_l_ct(t);
}

// Constant-time reduction of a 64-byte little-endian integer modulo L.
abortfree fn sc_reduce_64(in64: const u8[64]&) -> u8[32] {
    var lo = sc_load_16(in64[..], 0);
    var hi = sc_load_16(in64[..], 32);
    defer {
        secure_zeroize_u64_slice(lo[..]);
        secure_zeroize_u64_slice(hi[..]);
    };
    let r_lo = sc_mul_mont(lo, SC_R1);
    let r_hi = sc_mul_mont(hi, SC_R2);
    let sum = sc_add_mod_l(r_lo, r_hi);
    return sc_store_16(sum);
}

// Constant-time scalar (a * b + c) mod L for 32-byte little-endian scalars.
abortfree fn sc_muladd(a: const u8[32]&, b: const u8[32]&, c: const u8[32]&) -> u8[32] {
    var al = sc_load_16(a[..], 0);
    var bl = sc_load_16(b[..], 0);
    var cl = sc_load_16(c[..], 0);
    defer {
        secure_zeroize_u64_slice(al[..]);
        secure_zeroize_u64_slice(bl[..]);
        secure_zeroize_u64_slice(cl[..]);
    };
    let ab = sc_mul_mont(sc_mul_mont(al, bl), SC_R2);
    let cc = sc_mul_mont(cl, SC_R1);
    let res = sc_add_mod_l(ab, cc);
    return sc_store_16(res);
}

// Checks whether a 32-byte little-endian scalar S is strictly < L (RFC 8032 Section 5.1.7).
abortfree fn sc_is_canonical(s: const u8[32]&) -> bool {
    let sl = sc_load_16(s[..], 0);
    var borrow = 0 as u64;
    for i in 16 {
        let diff = sl[i] - SC_L[i] - borrow;
        borrow = (diff >> 63) & 1;
    }
    return borrow == 1;
}

// ---- High-level Ed25519 & X25519 Fe9 implementations -----------------------

abortfree inline fn clamp_curve25519_scalar(raw: u8[32]&) {
    raw[0] &= 248;
    raw[31] &= 63;
    raw[31] |= 64;
}

fn sha512_parts_2(p1: const u8[:], p2: const u8[:]) -> u8[64] {
    var ctx = Sha512Ctx { .. };
    defer {
        secure_zeroize_u64_slice(ctx.inner.h[..]);
        secure_zeroize_slice(ctx.inner.buf[..]);
    };
    sha512_update(ctx, p1);
    sha512_update(ctx, p2);
    return sha512_final(ctx);
}

fn sha512_parts_3(p1: const u8[:], p2: const u8[:], p3: const u8[:]) -> u8[64] {
    var ctx = Sha512Ctx { .. };
    defer {
        secure_zeroize_u64_slice(ctx.inner.h[..]);
        secure_zeroize_slice(ctx.inner.buf[..]);
    };
    sha512_update(ctx, p1);
    sha512_update(ctx, p2);
    sha512_update(ctx, p3);
    return sha512_final(ctx);
}

// Constant-time pure-Goose X25519 basepoint scalar multiplication (u = (Z + Y) / (Z - Y)).
abortfree fn x25519_base_fe9(scalar: const u8[32]&) -> u8[32] {
    var k = scalar;
    defer secure_zeroize_32(k);
    clamp_curve25519_scalar(k);
    let pt = ge_scalarmult_base_ct(k);
    let zpy = fe9_add(pt.z, pt.y);
    let zmy = fe9_sub(pt.z, pt.y);
    let inv_zmy = fe9_inv(zmy);
    let u = fe9_mul(zpy, inv_zmy);
    return fe9_tobytes(u);
}

// Constant-time pure-Goose X25519 Montgomery ladder (RFC 7748 Section 5).
abortfree fn x25519_scalarmult_fe9(scalar: const u8[32]&, point: const u8[32]&) -> u8[32] {
    var k = scalar;
    defer secure_zeroize_32(k);
    clamp_curve25519_scalar(k);

    let x_1 = fe9_frombytes(point);
    var x_2 = FE9_ONE;
    var z_2 = FE9_ZERO;
    var x_3 = x_1;
    var z_3 = FE9_ONE;
    var swap = 0 as u64;

    var t: i64 = 254;
    while t >= 0 {
        let byte_idx = t >> 3;
        let bit_idx = (t & 7) as u64;
        let k_t = ((k[byte_idx] as u64) >> bit_idx) & 1;
        swap ^= k_t;
        fe9_cswap(x_2, x_3, swap);
        fe9_cswap(z_2, z_3, swap);
        swap = k_t;

        let a = fe9_add(x_2, z_2);
        let aa = fe9_sqr(a);
        let b = fe9_sub(x_2, z_2);
        let bb = fe9_sqr(b);
        let e = fe9_sub(aa, bb);
        let c = fe9_add(x_3, z_3);
        let d = fe9_sub(x_3, z_3);
        let da = fe9_mul(d, a);
        let cb = fe9_mul(c, b);
        let dapcb = fe9_add(da, cb);
        let damcb = fe9_sub(da, cb);
        x_3 = fe9_sqr(dapcb);
        let damcb2 = fe9_sqr(damcb);
        z_3 = fe9_mul(x_1, damcb2);
        x_2 = fe9_mul(aa, bb);
        let ea24 = fe9_mul_small(e, X25519_A24);
        let aaea24 = fe9_add(aa, ea24);
        z_2 = fe9_mul(e, aaea24);
        t -= 1;
    }
    fe9_cswap(x_2, x_3, swap);
    fe9_cswap(z_2, z_3, swap);
    let inv_z2 = fe9_inv(z_2);
    return fe9_tobytes(fe9_mul(x_2, inv_z2));
}

// ---- Precomputed radix-16 signed comb table (32 x 8 x 27 u32 = 27.6 KiB) ---

const FE9_BASE_TABLE: const u32[6912] = [
    361511813, 233086519, 101125271, 426653660, 11580388, 39948533, 424264402, 73902452, 16380839,
    390107454, 142723118, 6248910, 217591434, 42106702, 13738558, 434729057, 87158820, 144680434,
    125479528, 239636524, 90328917, 255925861, 107153846, 120550669, 169248479, 20846795, 232927085,
    322728407, 19349476, 133880521, 351056848, 29403089, 160925528, 194423206, 256965212, 186745031,
    45405608, 80554754, 5667653, 470311539, 233481162, 229557688, 360195976, 215192138, 225882804,
    94075487, 265635229, 224902177, 190769900, 176967088, 34614517, 483656680, 41765398, 235101878,
    216962864, 153978178, 52806999, 337741636, 164397206, 687109, 489703124, 120914417, 256035267,
    83677797, 50921285, 14499499, 446689070, 95375092, 208176431, 413158524, 246069172, 89596592,
    231790729, 91527672, 183316746, 18419937, 114497061, 85341131, 297032761, 237335401, 189072597,
    251398559, 60460492, 244489236, 238527471, 77158873, 83356714, 166890787, 105106190, 218223136,
    90708159, 267397200, 8213706, 340495027, 68996255, 255072897, 112261688, 149457737, 82995177,
    74907401, 10477390, 241219885, 298462170, 19209127, 65290413, 181892855, 247900796, 267624855,
    145079091, 9822752, 259424593, 38149690, 185672532, 204565247, 452413178, 42845197, 86555038,
    71816890, 210507293, 60087231, 10914393, 136443200, 74637714, 486068028, 131479211, 44650446,
    19563141, 98492300, 250150494, 272645765, 164317635, 204238582, 112002777, 47609709, 141907917,
    387281201, 6780763, 72860701, 413943814, 164472521, 161704294, 257956205, 222664817, 171749238,
    461212836, 213923251, 152280228, 521412926, 82728406, 60588309, 19841559, 56394481, 118933896,
    48909169, 224498488, 14516418, 117447181, 5320604, 153886959, 416610600, 87956163, 35069219,
    340698047, 148039300, 249588021, 27907484, 194141468, 168337744, 530345108, 38828324, 147029325,
    171057585, 58287317, 219272157, 17471965, 185506600, 155076708, 405240477, 173844015, 61725611,
    28881826, 203124288, 257052024, 452605993, 192736448, 115958238, 164931344, 148119329, 257161059,
    81608335, 230345520, 70784556, 404471572, 13163308, 26835815, 200035559, 12810698, 19053804,
    328348889, 87748463, 179076337, 196347661, 150922639, 112310512, 281741776, 40115203, 122815636,
    161648922, 235908814, 106163187, 462144606, 176991784, 140786392, 89708804, 140351645, 80875403,
    53451805, 107407475, 77105815, 95728564, 244716660, 229548429, 240433133, 54533598, 230322089,
    162156894, 182131362, 54599030, 237303902, 74525209, 262499595, 241255175, 235382315, 102428077,
    17228999, 35791033, 113226934, 515114132, 264879828, 177317172, 204283111, 39652503, 35181282,
    56150021, 87119108, 2171782, 173480913, 192354959, 244902983, 467474740, 246026253, 7861109,
    499015646, 77472059, 113201458, 175990989, 23333271, 253827265, 37978167, 131780092, 79479701,
    207119876, 144640326, 213532447, 60777890, 171793366, 129445961, 187182479, 109776324, 181251852,
    106573776, 136975406, 187949520, 9000856, 194386713, 151112811, 177865400, 110045028, 44004542,
    482412596, 29172988, 232925323, 313961796, 79097635, 4062719, 373763451, 79534187, 108194681,
    159774676, 112865459, 67120030, 317990478, 80189007, 182054276, 453767420, 84408484, 43013021,
    242347192, 255351162, 37482896, 384682501, 65026453, 188430453, 531618133, 145144566, 12552056,
    400397762, 169597988, 123393023, 40994130, 170056477, 92598807, 484934423, 213838594, 100350179,
    313515741, 96836978, 228091794, 186410857, 6638885, 34514682, 17623343, 246991422, 115797224,
    337929616, 168078936, 11180721, 279052470, 253246404, 3286082, 52923909, 241246457, 226406922,
    13741529, 232050666, 174592919, 414416055, 250326209, 21518272, 105961724, 141963763, 66573485,
    21060490, 222021519, 30654215, 83869142, 110363024, 249719434, 362534069, 217368244, 4866974,
    388980452, 144914691, 63792984, 77958320, 9615934, 154403506, 286440968, 66034393, 191099,
    178082452, 167735384, 263009064, 121299070, 32744422, 170065796, 460658785, 216166489, 133431631,
    373152564, 55122284, 194784286, 339662244, 211896183, 132547143, 229291508, 255889883, 39239621,
    225386130, 157016373, 96766447, 379132546, 49337049, 117560434, 237178919, 68103567, 233820792,
    385672013, 260562468, 162395832, 202595695, 22568174, 159906979, 469008668, 48194112, 244543199,
    245804549, 181907493, 38685839, 445615607, 182038600, 47692797, 341338626, 235126850, 33151009,
    69488197, 261526766, 208602398, 276014238, 139676352, 167381040, 43725313, 215995762, 136769314,
    167648836, 40551730, 112967474, 91558285, 70551679, 23732735, 482382087, 50825763, 153105742,
    203094256, 93174436, 21813764, 466870563, 105804675, 65304603, 83744812, 115661348, 137851151,
    476484014, 18506443, 47866943, 82438228, 247060770, 70309163, 125221042, 236508476, 22078400,
    339953342, 121891363, 177574560, 114729133, 135235410, 140674285, 501157538, 39820155, 165078296,
    196905353, 135113930, 245444633, 493998814, 126819546, 126379862, 419649643, 239930280, 131917313,
    69104920, 265538108, 237202337, 399690524, 182270321, 142052372, 203964823, 94335264, 262731988,
    511563447, 244494116, 93279866, 277537544, 32677893, 225856390, 277816933, 86975051, 40905452,
    250664672, 248938660, 171417119, 329569418, 5629775, 138451694, 1866520, 174691289, 43097777,
    451179885, 45710316, 161759217, 439213127, 170087856, 230008194, 241693762, 178085187, 82967925,
    422899751, 86284211, 33903779, 203814836, 102044070, 11150724, 353839215, 226147191, 134111043,
    210975078, 223559932, 75910232, 212132097, 253010696, 172263028, 516834388, 100481230, 136354720,
    453601976, 151679030, 36149952, 95832167, 180177002, 78185080, 5851440, 152959305, 2930356,
    287588906, 93715184, 27089593, 274832581, 228173950, 67627338, 358953688, 23027367, 93374304,
    8678006, 210052005, 129917048, 533472873, 182699195, 68772520, 236607370, 58719633, 186871035,
    521712989, 231578508, 103944012, 254792972, 24869145, 81463932, 47727108, 216031269, 152267248,
    11836410, 158886116, 167134488, 176878943, 119674462, 251820992, 316447756, 261431031, 129762776,
    451646191, 26247529, 190066921, 312320776, 176765016, 261907502, 265248682, 76732797, 155107191,
    513562414, 183178336, 69443722, 204826156, 150659731, 198788445, 384067796, 84987554, 13907160,
    173789140, 77910148, 37352856, 116098531, 54998800, 50643440, 488943781, 194507996, 180393229,
    471295158, 71732899, 12953785, 9045762, 229923989, 159408819, 296206534, 66866821, 68359121,
    99281966, 60898396, 93712267, 249576406, 219583880, 5867311, 349766291, 32377643, 241267498,
    439209087, 213630953, 132925732, 199320874, 149425313, 26429471, 174628470, 169430268, 8420771,
    122602834, 173631916, 37209828, 373718209, 225685881, 199777024, 322826961, 101736571, 192604328,
    367491370, 237279496, 116319426, 72160750, 98087315, 111326863, 187123599, 73453552, 192346978,
    145902786, 215387305, 182501567, 446901017, 210608090, 163135233, 14265901, 15139163, 40324864,
    113926846, 185574206, 212432644, 17740040, 31195451, 31354709, 344328408, 179429825, 243382605,
    74990396, 148136632, 10604177, 154695188, 31976941, 128683876, 376892070, 181949959, 92307108,
    315608654, 172453946, 100948975, 534222903, 108081407, 212526417, 54615106, 86801735, 46376127,
    458466429, 142132139, 103562428, 403277432, 234769438, 98342395, 197944335, 192621943, 221416727,
    178854216, 115994419, 6907500, 52826494, 176935444, 26792951, 245813769, 215520348, 86492041,
    349896399, 150567479, 267090910, 403219747, 215998267, 124332318, 24430591, 149364911, 172639028,
    307303137, 191928924, 11456539, 465940197, 205806605, 113055856, 149688674, 150865488, 191630216,
    283635788, 256898615, 27570461, 314373039, 159818138, 207124599, 357912763, 161002875, 98721758,
    12876937, 187433673, 231204444, 8414353, 199096828, 93588363, 461373513, 223436135, 76869049,
    532727616, 36246934, 80872325, 57932294, 228197428, 17163071, 70366149, 171001967, 197922660,
    93769492, 23206117, 166854736, 23725430, 162986225, 167819324, 439652681, 121408224, 67364450,
    215947288, 93908091, 19681580, 490372635, 123440499, 222141336, 502820095, 114924459, 168621461,
    134454609, 177470296, 234881918, 172695563, 153749036, 180402326, 494225539, 12880902, 120559441,
    135494119, 11411422, 9795772, 211879663, 259352984, 65148579, 348121712, 92521348, 249784324,
    274291122, 101287071, 79477528, 353136461, 126466190, 38127733, 243829749, 15523032, 73874020,
    289025959, 65981490, 174556268, 81498062, 15531371, 208435850, 498342640, 70463028, 107168530,
    494236335, 42564052, 61165331, 521421632, 233903858, 117720579, 518077296, 267162444, 56175667,
    458195142, 145979951, 62580730, 373224206, 105326349, 7225607, 142144826, 117931004, 102944653,
    306909288, 22659602, 242533369, 27385716, 70390810, 101788041, 75442012, 138285410, 203720390,
    439166520, 186273560, 167680709, 498599134, 183052151, 115510913, 291496700, 49394184, 44324166,
    122587533, 216665820, 65933420, 355437408, 116327039, 27213886, 270421835, 20758014, 148732998,
    157370680, 29457051, 112625686, 302306745, 210368191, 239524123, 456798732, 168446048, 146787870,
    143987857, 127027462, 25579825, 4080123, 86901116, 122410791, 291237585, 191558724, 46937069,
    369888140, 37989684, 118984813, 109295480, 66393818, 121435182, 352452308, 121751333, 139567812,
    27461885, 41570848, 48584196, 281942965, 253717000, 152637254, 297250359, 180451953, 61877029,
    461751784, 187544827, 73226563, 54288011, 65461244, 233862348, 521051193, 56712988, 122416554,
    101559391, 162806453, 99494832, 24860509, 64964088, 213201720, 471844431, 252959161, 67397966,
    293122642, 110128563, 258519099, 27774632, 73138631, 142790544, 431852178, 175767494, 261804102,
    145552627, 53373699, 200403411, 157860326, 158748854, 41209216, 534107726, 106322353, 131990695,
    411564726, 252519134, 1947397, 55678418, 134220449, 4957625, 284583044, 209172498, 84351248,
    172380208, 190678650, 45864424, 190449838, 6782610, 170644141, 77640683, 202199120, 71014164,
    511127994, 73926613, 252462285, 453243668, 106946688, 148705231, 49066752, 249093839, 196116919,
    211656648, 50340404, 89253294, 4945569, 199690576, 87051192, 180655827, 53036603, 24672784,
    278913419, 57786473, 11723704, 23934415, 137026476, 174454456, 391507694, 106267437, 122179268,
    457473739, 264637334, 68607645, 505478705, 92248051, 251778728, 509619007, 4834131, 15604029,
    175146234, 168958308, 217227941, 282009341, 152527458, 8810851, 342861760, 222485463, 66989817,
    95794685, 185519314, 222073447, 203901145, 262300034, 73711864, 129616898, 176332822, 121523359,
    503938017, 215635295, 824552, 266800895, 209709339, 38843035, 330363458, 240675810, 213435428,
    468181660, 225026238, 235523667, 29053276, 250244965, 238701925, 271071814, 147919152, 48388838,
    238130141, 157044678, 48258547, 26916105, 262198084, 83146867, 478217834, 90388932, 73347073,
    443481516, 1375980, 44343457, 376828325, 215936580, 48635639, 219743193, 118174101, 137245850,
    513734859, 47297617, 136546992, 234951978, 153352442, 46234768, 425021266, 180939853, 41845465,
    432622732, 20628820, 6030333, 58424704, 82086080, 125220713, 184480932, 78550947, 168837791,
    332399574, 13675994, 165982883, 21251559, 244755588, 164999584, 298447197, 160487784, 122612500,
    517406283, 1263785, 247194209, 322554504, 199567766, 152612946, 317912969, 148854606, 73346077,
    330190966, 67669940, 246043434, 286193903, 127485803, 37997637, 84183331, 253480937, 196344363,
    248992286, 153250135, 122358431, 344015385, 95757198, 165460592, 372791598, 76535601, 125317375,
    224621183, 144721563, 64657793, 483884734, 143841933, 253178555, 350910563, 43982717, 107341490,
    176603660, 171444399, 57184950, 364796770, 6432354, 181725592, 16113164, 220258164, 144814137,
    481195071, 61260976, 238155496, 147304304, 189431323, 91201491, 36040561, 46953826, 160913999,
    102781557, 64861453, 239550903, 420395529, 120367763, 89629245, 408671668, 122448055, 96226217,
    14098381, 109871397, 71662656, 235952089, 151417161, 221084905, 216819941, 264503524, 263190429,
    331518100, 199421487, 142792166, 219468116, 202781152, 81332336, 367014279, 230273449, 166959666,
    107685889, 125367121, 164596605, 54929067, 227221915, 250637325, 58565259, 219115189, 187607147,
    175847272, 211074755, 146616716, 46211286, 50721844, 45445232, 32407719, 141620230, 261732880,
    123784339, 140779715, 160779469, 268685525, 109458283, 35227695, 287974267, 151200148, 112359760,
    220595223, 87167331, 18898670, 166364324, 27126661, 114552227, 350908464, 180593054, 139557405,
    512006823, 10011858, 209544905, 102345518, 250901814, 23941110, 430118037, 28596935, 82260065,
    175121491, 218657376, 244182876, 314783403, 113099752, 114767007, 528477814, 177363047, 182813992,
    56546323, 102525250, 208037025, 127598995, 16510804, 208267112, 359580138, 226302054, 80917237,
    382546110, 201210414, 223837667, 524721949, 109263159, 12757367, 2657058, 25212821, 267586195,
    264201059, 179350160, 117298025, 47328890, 137396737, 250748158, 435925139, 162346533, 102648999,
    520872215, 38696004, 173098012, 224975834, 75964417, 243044338, 17787120, 236217318, 249060744,
    180423813, 4606405, 62252485, 484116185, 186388869, 7879102, 380258352, 45271271, 98717310,
    363269056, 38035130, 169964440, 363669390, 140018101, 175829349, 20624489, 266046447, 118850354,
    182459921, 164619236, 89509795, 329548371, 63684436, 168435146, 479229538, 95467219, 196332261,
    122794299, 53848253, 230868483, 137638900, 127032607, 4527415, 120269616, 159372237, 73136563,
    272359585, 123915680, 217887915, 500655762, 55348152, 173035479, 480141100, 4824008, 33370351,
    51186905, 249468678, 228694470, 322108773, 92793699, 103860394, 300145353, 11047299, 224731864,
    179999035, 114927240, 114689855, 510398835, 235230120, 134059491, 98140687, 16769044, 159778790,
    232342784, 266345152, 234244500, 332735357, 167656244, 92212106, 356827781, 91098435, 137192099,
    397577349, 139583152, 194901353, 465418699, 120582516, 238057897, 288469433, 253121903, 28063518,
    163657392, 88522623, 36016171, 523135687, 137031489, 258501983, 346814859, 243593169, 52643166,
    256249595, 254892570, 184806223, 404661553, 109655988, 70966915, 83629192, 201369783, 74436535,
    87823409, 12040798, 158789479, 422473987, 263834341, 230610632, 36580976, 169261458, 264618440,
    117552176, 162246507, 100567040, 78066936, 264800452, 206966673, 417156227, 56763051, 238417107,
    121327830, 34726114, 209160309, 64027097, 262493306, 226413350, 119988527, 150073652, 943095,
    424916509, 242449625, 10548018, 30365053, 109031830, 267823069, 58970327, 59073413, 4335709,
    150476928, 25573570, 123768050, 274797302, 91811813, 34451176, 36550328, 110084784, 160017894,
    412031344, 140963812, 217746839, 185679237, 229612260, 185720389, 169587181, 22093631, 119009952,
    24977353, 129984126, 1968652, 263008906, 53992221, 78634936, 146208668, 89114868, 52951989,
    401114991, 244730337, 144905743, 284348614, 77441213, 101246096, 441720893, 226368146, 223213363,
    384050118, 92870061, 58705783, 192972692, 123938023, 168589117, 69478986, 243633110, 40762195,
    369645035, 37096922, 167268021, 366593988, 187713797, 81673670, 448120644, 155595053, 247393570,
    50707921, 174521741, 202769532, 308079871, 102925261, 43454189, 243966454, 35115449, 4468842,
    53508735, 181635082, 248655822, 519370275, 246737944, 155908681, 453553919, 66748548, 40958088,
    514665748, 129708482, 237770789, 381945427, 126838819, 194527364, 12797161, 49742040, 222356380,
    127372024, 245243532, 119671258, 449965048, 254286986, 19066141, 75718354, 90062265, 103691853,
    311052241, 7192261, 139622611, 413577403, 257305007, 38621046, 443885694, 107512967, 227158348,
    391531688, 158960772, 183536852, 499278099, 72630238, 148804125, 378787199, 242868486, 71563920,
    437609281, 152109689, 83990161, 520572368, 12828380, 87098428, 180303927, 234300565, 152786098,
    139237267, 129034990, 12649226, 265232250, 233514576, 37540233, 175340910, 69014771, 186189567,
    480615623, 106197810, 206983223, 422205809, 99854865, 203638904, 499936241, 160805013, 216906463,
    385650776, 130761772, 189795718, 98540506, 94013303, 234169559, 45559993, 93145854, 59371134,
    477901956, 192119671, 15184089, 508405278, 33119479, 119922803, 389728094, 117137102, 235451227,
    274702523, 64126441, 53597831, 174523046, 236069031, 235716492, 280823920, 171437208, 254499073,
    297020339, 210688588, 24012045, 347150936, 238491081, 194281009, 350746599, 152683583, 201075792,
    494711304, 63711594, 251229076, 384533315, 237268535, 246187425, 225903359, 114228052, 90740744,
    26514970, 46729855, 149333927, 334379115, 210457199, 256437571, 212123699, 234431204, 150026888,
    122599310, 14957912, 226112397, 378303694, 68812465, 255140158, 420457262, 240612169, 202941917,
    481193233, 22949395, 38163896, 458021541, 195858737, 22735140, 461106960, 28536014, 236645961,
    469601265, 183258593, 162172165, 479313487, 171797530, 180573376, 180589317, 39427989, 35099526,
    516071515, 72827481, 197193813, 217556840, 24405530, 261210682, 81678660, 122875368, 208579450,
    401714359, 238584004, 48098334, 334165515, 8640374, 242237060, 362029974, 242190932, 82603682,
    181471315, 184353265, 52081882, 464291063, 237243739, 133626278, 19398268, 152535775, 28416056,
    246684073, 77600411, 170939009, 41153469, 39173165, 147017969, 435415576, 83206861, 236477361,
    418217491, 245674989, 188792136, 158881467, 156835081, 192951828, 427360864, 2968185, 106368039,
    527428622, 185377412, 53003954, 334842422, 114768779, 130916226, 90557680, 113715465, 96597388,
    71880036, 255835639, 205744188, 30619715, 114006706, 57050003, 276703221, 149337246, 137307179,
    141282612, 91332041, 250310258, 469086892, 59239931, 8310606, 25813701, 205816709, 104812716,
    400354602, 59025214, 164509766, 475404862, 104900094, 13542427, 498618104, 102347578, 234907796,
    238428916, 202596881, 162010839, 21773505, 71888968, 260353250, 40300653, 89336393, 77030498,
    368598123, 264266071, 221497888, 338040871, 116087324, 241602280, 94523767, 67098298, 27501919,
    316565443, 222783673, 228893784, 77644336, 255102765, 219011902, 35893072, 238825728, 33408976,
    308420319, 248796425, 20102356, 18156233, 6605870, 99524203, 495976710, 238069306, 47553266,
    411547309, 181286443, 142564708, 217410300, 222373176, 160075019, 374931, 103820334, 46783081,
    228269373, 117151097, 152186169, 290567457, 93182161, 31742670, 38777768, 225599558, 38257118,
    422569626, 66505312, 143296932, 291983828, 126474347, 189720211, 451010301, 203483111, 253444600,
    135019156, 83625867, 83096401, 468756695, 240966781, 90251269, 390348860, 103638811, 11097238,
    86754922, 260761927, 135087917, 521716615, 49761041, 250616586, 243861099, 105567790, 94682077,
    421952696, 239219816, 44488687, 63234871, 184926922, 78223803, 403356359, 223804238, 40419860,
    399635733, 156446523, 87062758, 210517117, 28923170, 250833648, 518811086, 122878355, 212406041,
    234270974, 144471612, 184192424, 517230379, 208557285, 141936107, 335693854, 72761772, 69230519,
    89974433, 83304488, 148280523, 87769234, 151342511, 73312758, 244221629, 106158437, 22734011,
    453341061, 104718436, 184544255, 177424191, 197039327, 159976522, 375254001, 100954943, 166521834,
    55452759, 34815372, 118350574, 170240902, 129363357, 137355077, 335985694, 115556460, 157153791,
    68491038, 157921712, 203693537, 527993932, 71578442, 179782225, 409059995, 88428746, 24745838,
    285086358, 57340514, 72335116, 198973431, 208418830, 185942464, 277803517, 35724911, 214900653,
    179415496, 49590655, 171894412, 523348776, 192717241, 13036909, 262939832, 112438638, 134520341,
    57172930, 204984715, 110754058, 341983929, 197067261, 41804410, 5496051, 18700942, 94919746,
    257127827, 193714280, 251864592, 323508376, 136832083, 247059627, 461827489, 255231096, 138509940,
    350212763, 262707372, 262550859, 214100361, 67377237, 203170069, 146466895, 24225190, 216884417,
    475736903, 163959592, 227393600, 230121864, 225190300, 46592196, 404684739, 87562723, 244033023,
    30625386, 28768953, 232384560, 474037451, 180268150, 118432213, 242544770, 177748880, 14429052,
    197773501, 177393905, 63881439, 422592818, 91683478, 205224965, 339035249, 120330731, 56379293,
    422746442, 194178104, 149772333, 149270133, 42028173, 86469343, 501182725, 38739331, 186374924,
    381864360, 266001733, 103597590, 394033065, 89969211, 69190836, 369942564, 111557303, 18304301,
    308725084, 12172447, 44508396, 196488802, 15348274, 199422107, 509032672, 11078637, 100561853,
    66045306, 258602870, 262408379, 44613287, 208847160, 150980249, 356159326, 153680380, 37799542,
    152178698, 99191354, 132055873, 467364851, 242333576, 140789673, 397952925, 127300215, 15230844,
    291569730, 212124612, 100496389, 495576935, 154145721, 240538562, 22818716, 57256739, 112877907,
    485070836, 197797378, 237556223, 166667650, 18814423, 133523930, 131468512, 217443765, 95479771,
    241039745, 51386122, 183565013, 180927104, 123414659, 122612616, 348530845, 67289092, 11037745,
    53949449, 198282018, 88140938, 96434085, 33668782, 194762393, 229385471, 148963151, 97445578,
    390865857, 257290148, 119753094, 407973102, 244001435, 48401002, 54593547, 207228716, 157452390,
    475176139, 65185608, 52100555, 288658214, 106515517, 265412680, 386519531, 30797022, 48263299,
    376315770, 103136829, 102219622, 200355752, 197595397, 133285114, 500153371, 245740743, 184936588,
    3296484, 25943705, 71688803, 35079458, 81340932, 103627112, 309102524, 127616283, 25510793,
    163408197, 237242947, 239505782, 209972720, 23774043, 139154803, 15830772, 21375417, 189616998,
    253690951, 40779395, 65023209, 351401692, 77851785, 164359883, 502552256, 59632784, 260747642,
    328615485, 123775270, 219314280, 454317594, 132711598, 165966577, 283722510, 68548447, 8426681,
    172060625, 98889945, 137151921, 398018330, 173665649, 258012533, 100732175, 231731677, 120213154,
    178734038, 16384056, 53441606, 377903833, 79147822, 28154431, 215339713, 194362156, 147270527,
    442342044, 201251176, 3020040, 439215752, 200976157, 197481301, 96204079, 63980960, 248181573,
    313799922, 166045850, 255881369, 289557662, 225687052, 35509300, 275600458, 106188527, 5808791,
    163588631, 229929970, 80854946, 177018341, 50776307, 206024841, 206550423, 154930043, 141848731,
    200390213, 39759572, 178629044, 513537973, 76873442, 190752451, 374099525, 46311680, 36442689,
    379276749, 29536433, 236630461, 23411498, 548208, 266818502, 278884486, 153341376, 99381166,
    165334954, 40416073, 162318298, 351953952, 89552532, 254350581, 49970136, 126538524, 111395403,
    452361150, 94689840, 96776426, 404477509, 108983680, 109045402, 110917560, 231709781, 266536352,
    237073698, 170548116, 39611396, 122136228, 68102806, 87424282, 99931657, 105396388, 144021512,
    184641772, 65303333, 115515837, 307407023, 62304982, 122494772, 201479494, 141065511, 217748881,
    259676023, 65756634, 25817230, 267822220, 27337421, 119219629, 257079080, 103111395, 179151760,
    287041569, 260258485, 33156800, 532748421, 26690539, 22391397, 25046196, 26810622, 19879879,
    210581890, 259655448, 33364491, 406450349, 152800381, 254549453, 533973116, 171639965, 244157837,
    514141604, 38685755, 235839878, 457878750, 183800592, 2613043, 255888142, 110615817, 183485076,
    491640619, 133592565, 126945482, 310300720, 75496730, 98501411, 88380054, 32899365, 235561111,
    27736842, 118703459, 148044536, 399540668, 3833022, 168406452, 280000591, 48213790, 203378653,
    220819142, 32041386, 110685275, 405402365, 12270832, 103994101, 525976293, 155371175, 69677505,
    347559425, 214259661, 114735379, 59808484, 134797227, 159745758, 330609578, 164830970, 58193488,
    405484531, 262679633, 73423428, 365976938, 215717560, 68064502, 430171373, 187384933, 190086579,
    131687777, 188464974, 62921522, 412263318, 196850378, 174548289, 320422220, 213717679, 155253801,
    74949787, 5949038, 66587538, 114750242, 179011406, 80387873, 4613283, 185163585, 169209693,
    403569049, 119576156, 123975847, 247167459, 234842309, 125454705, 11463035, 37380712, 132216199,
    368466917, 41873416, 8706359, 19990795, 95832678, 100937399, 27132033, 225826720, 52704354,
    435405195, 181759190, 148950635, 276265733, 62281114, 246453616, 491759234, 155239823, 257987517,
    532181244, 168918006, 190439108, 190798459, 58575626, 122739465, 201444924, 63235933, 210443240,
    356795523, 106896337, 115296750, 63543423, 123854178, 51137303, 421402625, 126167580, 202537881,
    8651595, 251098611, 131869237, 236303296, 27610214, 179230900, 69586141, 51824891, 231092249,
    98594925, 261936172, 60594575, 86951327, 21941684, 193316413, 521203324, 9457490, 184171841,
    19443825, 64337725, 71685495, 181103773, 139209008, 168478853, 104721719, 196816762, 113759027,
    38514374, 146949863, 240627735, 462597589, 172776870, 28898239, 358888143, 126743398, 73659123,
    367927236, 88219145, 40134603, 362457159, 80487899, 448051, 183307226, 13792266, 152949615,
    204141510, 26145374, 4624302, 495028209, 219786258, 2557246, 82699100, 101773896, 15957843,
    47530565, 240086021, 186427769, 73122751, 85803688, 26166305, 452320107, 187228358, 64921442,
    439356916, 209834638, 78469233, 186718701, 153100558, 78916821, 87772988, 218694371, 7442174,
    454458348, 175306546, 140960066, 139596982, 140924502, 215113792, 362589367, 76814334, 183229733,
    178575361, 171303464, 165473326, 412171561, 28356843, 211332644, 114173838, 208690864, 67191759,
    169357263, 100926596, 72277738, 193336522, 217549880, 90000348, 93871, 39430138, 142253282,
    184105669, 208522047, 53043240, 80009259, 100490351, 124082630, 239045345, 80362652, 10606922,
    15100138, 224512947, 224021451, 232779945, 166192838, 114611122, 366160990, 256009052, 204093459,
    88018076, 169400050, 136170977, 136509435, 248478333, 187151889, 297743966, 70824425, 157408472,
    502291862, 128639087, 175586589, 293011797, 96630601, 236734556, 46427310, 83893766, 66970783,
    278358918, 110460841, 153289233, 96482838, 247030628, 95500182, 100083810, 227567640, 83889148,
    447164822, 246587352, 196217883, 78217726, 99386341, 203943144, 262883330, 39817410, 176793893,
    340952712, 125687033, 138334389, 536650024, 47027974, 255171429, 515757806, 102654683, 240946770,
    321549863, 262123950, 45316099, 309080827, 18095786, 240952129, 235872633, 2080968, 66965472,
    394332239, 78185572, 42430611, 22042906, 125873236, 177737663, 322922347, 139355974, 190031313,
    64747493, 43527888, 174513851, 395462817, 37431606, 121063722, 283038389, 64751626, 2041866,
    128948051, 259825112, 196301803, 377911789, 129062415, 50182188, 347314790, 79407112, 150405114,
    64172210, 162224414, 59605830, 73194882, 235879559, 95533322, 57465612, 219665762, 16446351,
    470342930, 266329317, 123817411, 324654863, 7332481, 11496575, 226710985, 113069207, 59155476,
    23838809, 222525953, 241975142, 421062805, 40110062, 175660828, 359474522, 114139740, 118399367,
    483107658, 110271797, 202427840, 236784065, 149262232, 134636043, 467939565, 247078348, 59220142,
    337831194, 158829060, 251345076, 104456538, 134902512, 262000947, 520634451, 262561936, 12860504,
    282849523, 225492149, 242273115, 494784267, 149755191, 29861546, 122250380, 155320413, 196201235,
    39420813, 214107748, 265121367, 306581044, 126624826, 14521696, 253315474, 49784651, 64193,
    138586443, 100199592, 127344480, 505092804, 146533556, 14871879, 25339269, 7879039, 45120239,
    211626183, 1718310, 107136968, 456980409, 29984582, 226425198, 42317898, 218598064, 153813193,
    497187553, 125114234, 58767990, 30450347, 94279263, 139040804, 473065866, 218356510, 77941733,
    275179533, 155492658, 239482246, 532425091, 79658800, 165687364, 34002166, 129009511, 15958753,
    14012502, 246835846, 28024294, 457403864, 198321853, 150982415, 319760796, 241366805, 216864794,
    83521535, 137848611, 49451394, 437842704, 177254328, 143738595, 876112, 110466038, 230523068,
    290832819, 95498031, 230541514, 530398411, 159387742, 124892588, 489720623, 163289765, 170429378,
    197043285, 160054617, 63476932, 487750800, 233431828, 86177987, 257086078, 14458792, 39662081,
    454314321, 176249433, 98458027, 536566306, 24568729, 77355406, 305016666, 63382827, 40046054,
    534756142, 140817819, 242580728, 345698448, 101705702, 185657710, 200787021, 12221747, 251026558,
    316518564, 214113504, 37959146, 217679361, 152578420, 202204147, 45375243, 173806269, 16003746,
    472827102, 192761388, 41543060, 453900924, 239218466, 191127203, 390536641, 150316618, 209121983,
    413032392, 28604433, 116530644, 433591932, 160490512, 91690244, 233564287, 168189442, 131202311,
    149934396, 58877039, 1808516, 148140447, 58259441, 110381443, 27879255, 55331609, 73056531,
    91267732, 207138248, 69379223, 303268664, 258024764, 193300207, 32999190, 50288768, 246892399,
    281923990, 30334467, 247811377, 341072739, 77076543, 250850560, 397206033, 118419260, 18913807,
    150552761, 26307378, 109452538, 158885353, 239878565, 246841863, 453352869, 225832532, 206050649,
    498766236, 108068518, 105305434, 249165370, 51672012, 26129947, 30087411, 259537852, 142361223,
    463639968, 27501794, 199830908, 65199697, 207271333, 245341988, 186235982, 119236633, 181908964,
    27081650, 143039334, 29580425, 324909841, 64422282, 105340549, 354363105, 16530606, 7685674,
    355808235, 22400799, 211722267, 189180789, 89951457, 21525865, 103252869, 185002022, 61117709,
    534040095, 123974215, 105254522, 257393317, 224344081, 101217316, 375534729, 154523280, 141970491,
    211096420, 176811099, 100285836, 327757824, 89777471, 58152254, 419472196, 75835410, 5675708,
    146504123, 181989580, 219860722, 377744907, 177006631, 193560823, 279710475, 246828759, 105646777,
    147951090, 84586073, 108168282, 36843715, 14842547, 38646281, 70330173, 56408680, 83155201,
    71133524, 157366358, 56973670, 301120339, 14366546, 76654428, 106856086, 8067147, 71475308,
    520991112, 221732456, 221115461, 515494714, 102141428, 244078549, 532450231, 167690562, 93769262,
    420209104, 259420105, 108132524, 285352852, 205335120, 26864211, 228631111, 242295272, 258195094,
    133756300, 158404800, 168094255, 182779556, 160184533, 36994778, 258779818, 195470784, 218968136,
    330474020, 77043461, 176730226, 82850138, 247701275, 260584957, 75856611, 212990131, 205495780,
    169351290, 227208233, 248933357, 89562166, 18922745, 168050651, 332476088, 242966019, 148498824,
    290029888, 165901631, 94644752, 335004105, 61775623, 238114983, 248062512, 169548171, 34387292,
    516220409, 53030764, 135889313, 382732468, 45548439, 264974231, 270314601, 170514110, 86445945,
    522194263, 23210286, 87270670, 426685950, 792334, 247957005, 92439033, 211696078, 221524764,
    482724589, 134881702, 41785840, 183284196, 138007035, 98285082, 421265509, 128241651, 79056175,
    421165244, 51746566, 139146184, 205841986, 204345842, 161022273, 266829138, 38348611, 242040021,
    328755300, 188350424, 249814094, 266258954, 249007913, 15695004, 347607987, 191536281, 42208519,
    30169808, 125164414, 55985562, 409423026, 127195782, 153524655, 276098102, 46375171, 104662888,
    77451671, 63301873, 207651162, 27788018, 186062979, 213857002, 192856244, 132780366, 202819453,
    503720783, 256260244, 151350347, 75135305, 168809081, 86883425, 97975096, 207268358, 179954646,
    502631506, 62238491, 216406808, 365883196, 193476046, 59581519, 217014471, 80049154, 55238517,
    96615768, 63471747, 172019244, 138635908, 132768487, 245648149, 356028427, 145625379, 215174316,
    480102892, 32725634, 236686666, 180215099, 227822601, 156828881, 388373739, 255036180, 41455724,
    495702144, 115858258, 220471650, 505897656, 81360826, 34530197, 167062714, 194104176, 169326863,
    447996345, 30599730, 144683169, 504118847, 242073348, 160674518, 29785613, 122449772, 215941522,
    249553169, 57261083, 148237488, 166768512, 249924749, 185374428, 194587662, 149209003, 62565512,
    146458778, 79638528, 14807137, 122720087, 98508627, 260472734, 326957282, 247940619, 122112161,
    325194365, 220463041, 113117895, 458630030, 52621095, 84747400, 194747473, 71515878, 30182178,
    406406695, 209287566, 173180931, 160177908, 199233063, 28597861, 519338203, 120017744, 103911858,
    186504088, 188019021, 114236846, 280150433, 217284388, 133680485, 496329031, 105589269, 169035832,
    184548889, 61007897, 40743801, 434260985, 104579879, 261024278, 86976052, 255081126, 71929740,
    116991465, 235108069, 227514846, 396337952, 262299215, 167933452, 39893764, 105988647, 12058116,
    231019236, 67962600, 50167604, 409879077, 76551161, 162413865, 445111587, 198968135, 183258873,
    63627275, 26254209, 107457691, 376985229, 119674130, 19351656, 166042884, 133452937, 251752856,
    55521375, 127686113, 49218575, 469624992, 176383637, 72405912, 139960489, 80012143, 201229070,
    330732864, 249184064, 50884850, 156359193, 77446359, 195355104, 443221961, 155271574, 87726961,
    394910621, 208683104, 62683804, 16854943, 14117336, 87038708, 264152610, 139154125, 34422907,
    322130896, 224941433, 159707884, 351087974, 234622489, 103490083, 512693721, 34232701, 156660042,
    534626460, 108957562, 196011883, 435679162, 221297162, 225738840, 113866074, 101309015, 101202135,
    124310931, 65100075, 23398893, 235059745, 59205168, 257370155, 71068162, 193007949, 87669301,
    425124168, 261593038, 179672839, 482061561, 9907065, 49118640, 516329894, 2623796, 34174893,
    377483619, 183292670, 61554900, 523561574, 211155530, 154368131, 493747712, 32902747, 67757380,
    150072679, 260565387, 127787304, 149843651, 213355296, 17568587, 307312407, 236082402, 192747914,
    283881593, 10607081, 43456612, 145413611, 118250850, 12991925, 131682063, 260370988, 78520162,
    196617306, 158681768, 136865932, 400376956, 38629945, 146154131, 438198714, 62653196, 75729906,
    213259637, 131183609, 184628767, 192655590, 156810622, 11114196, 326775237, 77989397, 129592509,
    14576810, 113293642, 213490964, 426213654, 7627759, 57970028, 423998975, 180329441, 17318363,
    83103950, 180755056, 117654145, 450548027, 88632708, 52408036, 118973852, 105101073, 10144414,
    56818250, 267978076, 220149606, 147236624, 160093688, 140505319, 528008677, 259534547, 28527229,
    498972117, 65931446, 49190575, 116765805, 145001045, 6081746, 365374850, 204550709, 156191204,
    255273547, 102601869, 10746130, 336823180, 129803510, 93461030, 217538849, 71811548, 156419624,
    531718037, 87605266, 235784186, 318350170, 71602045, 34866048, 305364796, 163292720, 37134729,
    145031126, 121715232, 180055251, 280753376, 217881827, 47772682, 341691602, 194828184, 166296009,
    77400943, 118688630, 101813144, 327974487, 65648917, 40880557, 231881424, 180531902, 101210588,
    35923332, 150893271, 180703059, 328381591, 255658426, 123499432, 431261314, 158218243, 243243938,
    77311041, 66290634, 18384161, 387673575, 111092054, 142966288, 361966493, 154483139, 118738561,
    386837544, 233555890, 147747044, 408523068, 75200854, 179209838, 68779791, 195841133, 79201468,
    350009806, 132488561, 73946802, 1646362, 235333076, 32869144, 34696444, 42775759, 204114543,
    299359854, 166737207, 51479583, 196164720, 186503102, 144259625, 375588157, 36343950, 212284433,
    347818521, 237428384, 19384174, 367125698, 207242860, 257743657, 68299303, 232797051, 32286273,
    64157555, 244382630, 36971252, 44173614, 126677076, 61073126, 454595479, 93035056, 37272725,
    184410310, 70684046, 229163242, 523704497, 82219983, 204991434, 177629739, 198731278, 160790775,
    528011913, 75220089, 2543584, 87647498, 52920204, 267599255, 142384610, 213227072, 266113794,
    144443950, 217362720, 253991953, 103154135, 139112914, 78240062, 8779515, 6568203, 208892542,
    286368195, 245909276, 138036413, 478585860, 256264906, 185252299, 163181739, 151743493, 31189287,
    74858771, 188622484, 184294067, 33685439, 263694372, 267070362, 440869875, 161726278, 9961866,
    429611624, 107219650, 116459351, 444104541, 264370837, 97553113, 219412743, 100874911, 134705756,
    189160696, 236026892, 7863334, 127586468, 93707368, 246682399, 489404975, 90489581, 111900197,
    445412120, 135190074, 123013329, 1895838, 264993636, 50130616, 60539359, 29402459, 245570911,
    345226228, 150152803, 30958035, 203870053, 165771631, 70510615, 75668209, 70278534, 32731174,
    461335602, 71487008, 202984530, 184936353, 74859467, 78063303, 285607274, 125185707, 150499555,
    139486896, 254995078, 21813373, 103122333, 171448507, 61411435, 402214357, 164735258, 18863109,
    300699464, 170040507, 103724840, 227274316, 26934785, 73998095, 389929136, 183274803, 1512304,
    148826832, 40823731, 70160833, 36242011, 93942297, 255161895, 233653555, 245296042, 149357876,
    221840073, 248158677, 28067729, 384726904, 200087856, 239288196, 67455324, 176802215, 227332457,
    108643352, 110547882, 13039681, 515818899, 180533646, 210940191, 218978235, 143681421, 68095241,
    444105228, 172390667, 60771229, 274043913, 190774746, 111030843, 267016985, 178197638, 243414208,
    414283188, 215427560, 156270891, 160092060, 226318876, 48790460, 65082747, 76224627, 64566542,
    429770861, 187492757, 226003622, 115583745, 153223443, 78869259, 535614236, 167182953, 260205742,
    10637467, 120923808, 71391836, 246943838, 223897312, 40879701, 404093427, 193960648, 123449620,
    423178310, 236242594, 187496002, 296534783, 193897439, 145476569, 134695720, 55053646, 204948006,
    372628722, 206224261, 101703253, 528181171, 73515191, 161675995, 488723648, 161025852, 76752191,
    378900521, 243599240, 257869009, 458974675, 214024334, 150510048, 434043990, 158839257, 180618785,
    400721366, 37072803, 129026483, 133905252, 87511098, 205958870, 325696284, 113973720, 265881822,
    154457667, 72129050, 152140457, 532690216, 118009462, 239013840, 203676513, 77282094, 116190533,
    497168071, 183794168, 15108557, 418102112, 133039299, 255756898, 357061411, 108214075, 229990116,
    212700834, 30942717, 99893804, 438255780, 24562285, 15474755, 176867222, 186476407, 90868028,
    188595783, 164866839, 248536111, 297968757, 212237818, 80025041, 339751161, 237785002, 39886140,
    182230270, 79734419, 74352060, 492436570, 25333510, 134211047, 83264504, 184048557, 143465413,
    409143246, 215402039, 243668005, 162105882, 231409732, 185964009, 347417113, 214321382, 196397135,
    337200798, 232368884, 249801256, 383934750, 106466553, 190386686, 417655149, 267815290, 228183949,
    514597578, 78001222, 118488077, 326614493, 100920897, 14824805, 170011491, 265240153, 186536791,
    286182902, 181609979, 102014501, 120177201, 246312019, 22762540, 470651124, 137410192, 224339684,
    233258600, 141983068, 255546100, 461175227, 106992896, 204404741, 230429270, 156231740, 183420216,
    164014216, 16781864, 180664729, 28351066, 170390712, 143454412, 65075341, 102325635, 235136183,
    482263315, 147306187, 267252302, 272053157, 137732370, 76198201, 340278637, 10562236, 239160184,
    73493741, 222660551, 47464161, 53507313, 157760960, 142594802, 442005697, 259754007, 96571991,
    461396533, 33049116, 22412806, 341424914, 80853523, 265121930, 454706437, 103325153, 30634903,
    498188014, 259317418, 153083078, 492419155, 98857584, 117207459, 395389500, 37354105, 114141315,
    458694829, 232170623, 210143101, 210460383, 15727520, 88706389, 372580428, 108947191, 71442589,
    314346516, 31504927, 45489615, 288875948, 249940918, 205103775, 288566795, 226013796, 137163932,
    416190446, 99693359, 7018081, 536389444, 62634585, 167296217, 498879387, 26672549, 110519918,
    385230592, 31254851, 187987378, 216662131, 27334471, 202147824, 445043408, 205826632, 254220143,
    109172428, 237801332, 47426022, 277145452, 35713920, 117793282, 423320865, 207355083, 36626317,
    158797496, 210179146, 169890285, 509695335, 31909438, 268139358, 227036499, 165990925, 65882058,
    463233435, 91973250, 46284890, 508536213, 57740151, 67874725, 219108329, 147782334, 18843465,
    319239402, 86379726, 187591472, 70103432, 10833968, 143646054, 343444687, 36532737, 166065568,
    389789240, 23513325, 156107851, 196958176, 94534017, 216518360, 6019174, 240290269, 109720363,
    346967636, 99979788, 200783394, 14846146, 19273685, 213178932, 183076762, 154033647, 143298708,
    535461244, 177727108, 162429768, 191145348, 118493856, 178855073, 231302054, 201871655, 35066772,
    440791150, 164236786, 238006970, 91712364, 74298399, 242338813, 172252634, 64887451, 49961531,
    387459228, 181025356, 161452830, 533080354, 197477562, 254563087, 58759343, 183463587, 68620058,
    121585258, 261454016, 151532691, 522768058, 573263, 212923032, 164149485, 127454093, 239348204,
    339421641, 216907215, 147307150, 202527354, 124859777, 183813310, 205303836, 179579531, 65312144,
    319268499, 119273986, 162777818, 413579641, 69626601, 43896280, 309706484, 184738711, 201058584,
    244647338, 112214420, 168851218, 101615712, 157848018, 24124396, 431095801, 206948139, 1527411,
    176732966, 35731375, 194903511, 332319780, 60034433, 204511653, 160901056, 262812068, 239415228,
    478646486, 158648050, 22114220, 499030574, 105429359, 226748114, 482629262, 214915825, 6620999,
    504150329, 18935357, 26755108, 215641179, 79826108, 70518946, 292878322, 9195058, 12330285,
    70010192, 234741313, 138472662, 6776449, 132427570, 177985315, 320933209, 117748124, 253355194,
    228346202, 68646297, 98352733, 508028809, 74986427, 247090903, 116132714, 136762139, 121110931,
    289971560, 225664113, 100156298, 149249249, 243362465, 174047547, 213019094, 248938480, 879168,
    432932909, 240906421, 224269562, 529162763, 166382849, 255373266, 330640602, 204816107, 264002858,
    496334876, 252083980, 25719060, 251184307, 181300640, 122536261, 144046030, 142053058, 162200680,
    379936459, 59156389, 49138927, 177470188, 111170048, 16994234, 460780145, 238338131, 224743957,
    464705546, 257923362, 209964475, 14301565, 214758924, 197735353, 40997369, 5167170, 147522137,
    451288727, 153069540, 263186612, 155250433, 72046029, 152017847, 313121067, 60971644, 201006749,
    168846041, 169735569, 149818150, 266054081, 171301913, 166688933, 67502930, 104424143, 11953541,
    450199957, 266674531, 167372411, 21197337, 99044485, 70570030, 409841831, 11331087, 103736137,
    307079421, 100857446, 267895268, 416636974, 56125555, 264894439, 108457915, 116821565, 124431060,
    21877890, 92678439, 97671961, 445292753, 113048428, 18915501, 451474520, 83158637, 167251770,
    210158861, 27548192, 175319278, 509496932, 254690509, 221614328, 35195069, 91604890, 75640344,
    163524479, 239715716, 267703208, 501950486, 152357157, 41017859, 79691760, 227930909, 38317305,
    180646836, 265116720, 166861471, 149909512, 19659812, 25407259, 55753172, 215551488, 133218898,
    369397011, 13101009, 80670414, 216898460, 69896773, 70155851, 355936205, 219092019, 81702877,
    405409246, 214984267, 146916010, 242063187, 149099847, 158123964, 257939617, 217245378, 168383726,
    378007473, 89745066, 226016646, 109777187, 152687712, 147930472, 442593366, 188445792, 134754951,
    40676061, 151763485, 89909029, 362881828, 41472489, 233312239, 108185427, 87032224, 39527976,
    65784982, 235369938, 89020385, 82108727, 53584733, 129528287, 66485925, 49088616, 42210363,
    322394447, 104053966, 223493504, 42599825, 216356751, 22252927, 76613130, 42382144, 57274950,
    77096625, 242844037, 262417561, 463376650, 222136647, 151078779, 497737898, 182400071, 201208378,
    152373585, 48268524, 78951711, 399804783, 201854579, 16670076, 193477305, 83764827, 74672869,
    204312680, 217489821, 79860160, 492555006, 181357088, 167859791, 318493020, 82517613, 4295245,
    272813193, 160398031, 153475956, 82111600, 107334422, 103463709, 53178936, 78382474, 145072065,
    517528508, 214017988, 240268859, 358076131, 203239996, 57839494, 501896339, 204104304, 5593480,
    75003871, 84393219, 4083651, 52508787, 74608369, 144164844, 518702586, 106993422, 161443759,
    394915602, 70569492, 193758961, 376147706, 204737243, 23048997, 292606194, 143039093, 191080855,
    412841470, 94497637, 91111481, 346475747, 52942129, 148700045, 422457578, 108138150, 43420741,
    202022694, 131674286, 115765979, 410082756, 163663507, 103599526, 340050002, 78688859, 99819234,
    257206017, 9794082, 99348247, 301434190, 125321023, 70637069, 355708898, 63881866, 61869149,
    353345110, 77937253, 118067206, 530926708, 64607943, 8784064, 510036659, 61869397, 122510409,
    160463962, 198628397, 210219314, 356887693, 221922947, 133135570, 484656007, 22930623, 87126429,
    169960926, 198416208, 129825601, 406691934, 194777066, 186506466, 387220877, 479151, 225756387,
    267848882, 76794527, 179845909, 239686600, 64656098, 99140255, 23397905, 10140105, 110564616,
    57226037, 58156460, 184516321, 10418973, 157087082, 174756552, 447259882, 176995384, 238732667,
    301424373, 158183125, 137558758, 481196213, 203519455, 262733095, 256185799, 38557270, 59139780,
    326688640, 161374534, 131226162, 438028368, 110542262, 266853383, 154720535, 266743383, 245022306,
    131713665, 58665635, 80092116, 467904857, 143576674, 38506161, 53910338, 177198003, 157120904,
    324318736, 168062195, 70104837, 429038301, 142729242, 135080290, 188152206, 194200510, 48724795,
    124584393, 125843673, 38156297, 97922102, 250247662, 174966619, 76857860, 45382511, 196157311,
    509113055, 176191735, 210526357, 314668705, 246945333, 238757276, 108641097, 123944262, 14432674,
    509281107, 157121300, 109192099, 274497852, 264883946, 219830542, 79896087, 85657334, 266816835,
    253128483, 109406859, 95772448, 294951165, 35882083, 139624756, 428865751, 172868292, 101714950,
    490569739, 254943690, 16186235, 111849032, 147744106, 12674225, 530199390, 173843040, 102375357,
    146294608, 94681331, 39708622, 194071347, 4909093, 211405801, 374809465, 111381267, 146972936,
    303182771, 46819543, 103206512, 524056454, 111003382, 33439014, 437934406, 5772080, 22168196,
    247046190, 75550213, 27678558, 411592880, 213587313, 67475044, 528718717, 19633339, 125387173,
    516686271, 54818228, 38057934, 69037362, 133741615, 92110314, 275942245, 119268612, 164959872,
    475882148, 125930977, 138227744, 73004671, 223430271, 109595710, 325453327, 190651943, 180763611,
    298504706, 124399703, 108478869, 43527460, 110612876, 219490244, 417613917, 11032904, 77185318,
    502467461, 243075759, 194466335, 414478769, 236008637, 58298955, 2930713, 241475205, 177415444,
    486981894, 256149423, 67664143, 54635244, 198159729, 66697778, 316710402, 85200302, 138058872,
    65935918, 57775419, 268367225, 254131858, 56257444, 217007613, 447680244, 226605566, 153316571,
    282748065, 260199542, 18097594, 291863359, 250166088, 233078253, 434146600, 23986966, 161404694,
    132788903, 128813550, 191745100, 264659952, 106035445, 223031267, 187368111, 26262985, 18769690,
    421163965, 203243788, 151403873, 501223161, 202959561, 208540125, 108023628, 97914645, 174172496,
    211468190, 189504043, 5521462, 496493128, 236194143, 4924222, 382397245, 1671034, 28736764,
    33114149, 39956871, 95005952, 197211237, 266526603, 210711059, 242340360, 236990177, 213733031,
    34169699, 188211703, 182826398, 291765005, 247898229, 17321232, 381939585, 37995331, 5545347,
    298809695, 239274775, 120322426, 70306103, 224265315, 34893848, 331728969, 198708479, 114959723,
    455391394, 120663249, 131095598, 467034669, 202239509, 195178113, 267596537, 35975187, 128092042,
    420824407, 57228427, 203228425, 75163619, 116077945, 195263582, 374189933, 12013648, 98476785,
    274411345, 125173721, 181099595, 163933252, 122254590, 119348055, 92028235, 24540161, 183685202,
    207138524, 29145716, 136368675, 420994399, 207793787, 89892353, 163078518, 90343249, 98791199,
    169926913, 148226584, 141960187, 455895335, 196377828, 111262603, 410246466, 196629831, 263751622,
    121542424, 63001313, 125749805, 372558578, 256871773, 1342605, 105106358, 184920597, 9041667,
    142465475, 213070636, 136948418, 484018781, 241988163, 132365441, 200390691, 216734082, 266265602,
    151512025, 251184685, 103918816, 431550066, 248665580, 80922630, 196254737, 255353274, 267333703,
    150308794, 81854339, 140799797, 474640386, 117031433, 89520053, 470757350, 104336813, 211105288,
    62198760, 161911245, 265579585, 327591368, 256700493, 81516098, 218410320, 128911795, 21610606,
    461187353, 94287114, 222370455, 129304233, 122809389, 151922321, 454841779, 94122088, 14897057,
    14763057, 6400657, 145268966, 212351053, 130909017, 141329013, 350666072, 247656107, 260913054,
    143112715, 137981270, 45184873, 289943037, 228769865, 721853, 120837388, 42849533, 92764558,
    82323807, 260489048, 142196355, 415312250, 104186934, 109861982, 125457514, 105208138, 233526094,
    64570558, 156149597, 207081331, 273286147, 117498727, 166272538, 152127829, 31267446, 5599952,
    255968965, 218628193, 259902917, 466487399, 120058151, 230748948, 311672465, 96636767, 153732148,
    501550490, 220484654, 215033079, 286421117, 230049894, 209151099, 222200391, 131370358, 225160921,
    511190306, 130681016, 77294064, 359899163, 30522489, 176899059, 261104335, 134724194, 48197843,
    202168724, 45788007, 135191876, 384006886, 220059932, 72498442, 355188826, 218779366, 22832766,
    330697058, 74501305, 99654036, 60139205, 68127039, 263464519, 491914365, 119464352, 133184625,
    521652260, 115079594, 21811717, 152968890, 180215086, 170864611, 259350287, 110738872, 22707290,
    517582846, 210271843, 46376383, 96799011, 29431063, 189344817, 82447967, 34204179, 168436216,
    325985437, 140541481, 149417143, 384880153, 260513047, 67119035, 264025535, 132248637, 38765233,
    240236916, 85229093, 117394287, 194943906, 36308838, 3022049, 89690138, 61001663, 165348495,
    244873634, 13361681, 85664763, 384737942, 187885842, 251997498, 438751311, 168812190, 111795983,
    12966261, 119384339, 14179455, 158852954, 156177421, 12756953, 459407915, 67793478, 101036634,
    81850743, 233012663, 246761878, 234442021, 230293816, 189915627, 404194905, 224939424, 31165419,
    480520253, 10358037, 52358332, 394562828, 245480280, 48433571, 321630703, 249444700, 35437174,
    333090407, 43908786, 83566762, 16212261, 42531447, 149687646, 481288649, 40647028, 146181514,
    176153572, 82472684, 17242215, 455259059, 106310340, 233753658, 399693395, 241443923, 193167709,
    290422689, 167859705, 108669012, 529458292, 262224021, 86806178, 247951093, 115054306, 70186996,
    444193679, 138468839, 262986139, 67696146, 153212946, 160854540, 247602845, 16455019, 157074215,
    408681347, 143389220, 186161968, 36787084, 68353848, 19091606, 421587725, 213338234, 246221655,
    323265326, 249541970, 228604998, 123053472, 56106850, 240986188, 14134330, 103775868, 54532899,
    190968498, 78662047, 262449463, 142427727, 156914959, 71429081, 179821725, 206004685, 40543542,
    36602878, 238597607, 79880442, 525913920, 44805386, 148656277, 83568489, 170598732, 187587904,
    231855384, 126279357, 9406604, 465847934, 224847335, 130139217, 6409400, 80450676, 255244035,
    479164433, 245719302, 111662087, 378840418, 17639078, 93506776, 384829131, 186695287, 166712210,
    357734910, 239215081, 99969976, 165209823, 85566195, 108775058, 304096402, 155355483, 52977112,
    394342446, 54156770, 116262833, 276417613, 108115476, 112807919, 321063526, 39634716, 104015707,
    237193618, 224565453, 85936446, 434931815, 71863046, 38835440, 492130105, 43905940, 88165542,
    471628090, 162584169, 182328807, 367354577, 162188263, 61252406, 81279512, 115070004, 11253875,
    402204610, 230464511, 139664022, 16265406, 199079645, 243811670, 458645692, 13170779, 161406019,
    42818486, 147395558, 117429720, 309715898, 186794488, 54235788, 229248798, 237065289, 37963278,
    125076425, 46893558, 97212395, 520338881, 255124015, 9192030, 113911690, 81386101, 172980009,
    520309399, 115010292, 173938418, 534792577, 82606164, 172381511, 189890897, 150241738, 107477229,
    425412654, 32295252, 203161771, 243524465, 104418561, 125353363, 500306957, 104943443, 225517779,
    365419383, 68670565, 174107296, 339199545, 157254049, 57138078, 332036530, 21940023, 9337441,
    40903181, 156566027, 36546368, 340776905, 197224022, 54084043, 486534001, 123004886, 74941472,
    56139269, 125028656, 241322341, 437293622, 173263570, 231970822, 109095035, 263981160, 33943159,
    357637274, 94820101, 268403537, 50415967, 9248434, 225957185, 191236045, 196386114, 133004004,
    525813190, 147180891, 65226869, 341275324, 199901326, 191412190, 258853316, 198490114, 113979300,
    274749612, 174877656, 55062457, 45937534, 80442960, 65423370, 337189310, 62177709, 258988419,
    125631131, 225596045, 29567030, 296920893, 11985033, 255212726, 243429119, 204991381, 7854988,
    157051149, 101824995, 21509948, 158543922, 183809865, 17902468, 363153233, 201517170, 138851758,
    126449141, 46553192, 83446833, 168993932, 196678218, 9407373, 141046445, 26992845, 30383190,
    424374521, 87553790, 240981759, 100830735, 182615116, 33160382, 223486133, 118872541, 204098242,
    76318115, 77799894, 10278626, 284140003, 55721805, 259320741, 310539973, 186607822, 214810955,
    141609741, 98546290, 46511509, 233276754, 102200153, 183097250, 421965715, 27929021, 266434818,
    326243232, 224718187, 194464833, 398840183, 173402109, 192221105, 491538315, 196971350, 61297167,
    116659055, 134438177, 1579740, 431289023, 252322649, 258293016, 494072375, 166845879, 27521463,
    516981212, 11835785, 228212829, 352152616, 141740620, 82840588, 415255040, 155596795, 9064,
    168470364, 45153099, 157201675, 462611138, 162230383, 100559333, 159672887, 94702112, 209400084,
    533097484, 251462497, 185002271, 119304814, 56383312, 216046137, 408860898, 48039599, 123244978,
    264053550, 9452189, 209404288, 511035374, 182745674, 114168732, 431883674, 105304384, 109009573,
    69390312, 157697670, 10315206, 444323885, 157008330, 194753498, 413728685, 158471395, 127429305,
    98835990, 3296822, 263953066, 52527513, 164725438, 55299095, 166505279, 54832569, 47718021,
    272535857, 229941788, 186378100, 78011346, 76623401, 110291690, 439492404, 81222890, 207869416,
    57675240, 248229325, 201500963, 103800599, 125328544, 211602321, 223664483, 248299265, 140764559,
    442957471, 256385158, 192074585, 173708128, 266396023, 226786278, 225382245, 104682035, 179514513,
    93289241, 1251876, 86549867, 430537999, 175490346, 6849090, 161628177, 253905526, 257986091,
    82229958, 196482054, 248350169, 379513704, 240199107, 90248239, 149694117, 78617540, 152704415,
    217493059, 258861381, 238901825, 199515114, 185672077, 229040044, 267390993, 193326256, 188116862,
    497804913, 7943971, 127736795, 218938129, 15023220, 167487064, 382763571, 40295031, 46426162,
    536053312, 172811952, 185782382, 215881777, 259050099, 587612, 206862518, 71333668, 155495951,
    371621878, 254070519, 100934108, 374594465, 212622812, 83863187, 25749509, 162242720, 94108669,
    334949738, 96154706, 146296981, 303218926, 5786640, 19983240, 521142277, 172563603, 182726957,
    30464590, 48923789, 253690900, 326974895, 82629354, 234063438, 525924677, 260661345, 7939765,
    488119214, 192063679, 212982277, 320141661, 25781256, 61130777, 378880623, 166492199, 183622574,
    153816125, 194229810, 16973388, 102115071, 244257267, 236156296, 146224294, 33886607, 131618155,
    238211531, 151638093, 182545107, 473889287, 181027786, 52142202, 394455977, 148223832, 29589197,
    81296313, 218534879, 210597584, 443505417, 115403362, 121753390, 329672759, 71311253, 96122955,
    422348926, 90091339, 154578673, 268486236, 130516608, 121039545, 401600154, 112578846, 241215766,
    30860084, 47729245, 178228416, 395032649, 202043343, 187439241, 391155649, 263254155, 185287758,
    195606766, 27954462, 145722210, 326692240, 236198248, 222998064, 312312787, 109198193, 101214343,
    332695906, 206765073, 202555344, 103133027, 8378790, 244636921, 132768667, 44162864, 248169713,
    176607133, 193174815, 179302000, 131971128, 44273315, 267437582, 93459705, 158083052, 85425808,
    354404544, 102660814, 56326428, 244836392, 61073147, 41856348, 160018372, 25391245, 132656149,
    252931196, 50952931, 243851129, 378027958, 197979130, 189288313, 391421862, 184750574, 63912294,
    367034753, 256548551, 250571963, 140648780, 158949673, 70392084, 490150667, 175350757, 150034085,
    251126769, 161592863, 252214272, 458489844, 129966242, 60224487, 207617602, 108295792, 213578403,
    307417433, 87369372, 224658355, 252568632, 39582071, 218274567, 86903578, 36979268, 47910728,
    357434755, 220638998, 248315261, 494844277, 233044103, 164477861, 395468464, 250918107, 66265450,
    33972757, 233566930, 219308249, 522086498, 86893030, 113728486, 160821271, 46917401, 85921680,
    468252630, 161641832, 87869393, 310861159, 135569223, 175720503, 262009237, 44473050, 145819132,
    339505124, 90491212, 29970796, 260771100, 113044862, 206502690, 487171702, 164105184, 263843975,
    360285142, 55157483, 84464435, 392726717, 77846701, 22962552, 392132422, 32263661, 219282615,
    172438208, 75936322, 186207414, 169864786, 28865864, 51266935, 116191114, 216419890, 216476943,
    135011008, 57566446, 206707539, 48734425, 99722728, 251287407, 183106300, 219872507, 263460638,
    408319398, 197197985, 248837239, 83461463, 171108505, 222393214, 215168122, 70949761, 146942807,
    62249590, 7916190, 147803626, 58431752, 106432363, 8911561, 314635032, 218549910, 189526287,
    10896313, 78726813, 26227279, 509085494, 185380208, 170258615, 52876480, 95134606, 142372700,
    279002385, 186125947, 115892807, 364947880, 153072627, 257069810, 222150821, 231250472, 114112202,
    229040435, 66189367, 10313756, 15371469, 235166156, 65067160, 263149238, 178236371, 222575833,
    110736099, 168380563, 109674743, 406993796, 204430452, 188761610, 227317004, 234896662, 145154912,
    273081951, 238073937, 152736376, 156323846, 232085020, 82981386, 366638831, 54733822, 185433918,
    519600395, 114836586, 77329107, 126280456, 195957918, 122259077, 510329042, 253872706, 30799366,
    259370525, 168035056, 23468072, 400496947, 240876288, 209431112, 214645495, 160073399, 144033384,
    390595631, 2797065, 97847499, 302986256, 188942438, 216124705, 407314557, 246678924, 101931404,
    463815662, 127159757, 79208782, 276097750, 137018589, 119094861, 63398073, 117385423, 207266883,
    452426300, 204382513, 76162746, 332959735, 105871339, 33646556, 233390492, 117908544, 43930442,
    416322413, 39931104, 101516841, 497771600, 25981466, 79392042, 413719873, 158919306, 193060796,
    95606773, 193722081, 177741935, 193387725, 51939454, 48172981, 263627917, 150461458, 198067915,
    252228414, 211404849, 261709630, 315567868, 260003557, 112492154, 233521103, 194438803, 236339370,
    91300223, 182444090, 174894507, 188409908, 126668254, 250597476, 254182029, 143616469, 251535881,
    353446988, 42507818, 68151007, 34723028, 248633762, 236288320, 311499165, 244583552, 29787953,
    508238120, 77092937, 167452684, 520647583, 123461496, 258591973, 264047749, 227831608, 233921498,
    516865512, 65607369, 18318299, 524421436, 191054444, 142524781, 480055273, 219442246, 197820582,
    498578074, 167809519, 223955185, 482282768, 86479390, 67893146, 100558239, 227649469, 251772133,
    16000882, 150951832, 102815027, 391729492, 212116444, 257842396, 160065631, 174418703, 62781653,
    144369596, 118762024, 262570757, 251033827, 74321443, 88353056, 420358917, 216212761, 30822782,
    257004967, 182317271, 227210967, 9682059, 109806883, 267250583, 432694397, 133282384, 147825667,
    377153449, 16229866, 38559454, 308647602, 62001112, 55095421, 7930905, 192180352, 98515124,
    351227821, 267685075, 25448778, 333408181, 247484064, 122431121, 98931584, 246892431, 238585737,
    446592205, 132870071, 127090011, 331736869, 105102432, 256100286, 81827180, 119639013, 189706644,
    492952724, 117738584, 9974598, 162673876, 179626875, 10928034, 267729322, 267154344, 21917700,
    424027285, 96024710, 245891537, 104240811, 32673450, 50234066, 456717568, 157800165, 95902792,
    402645452, 8016250, 30155212, 409497356, 92225561, 220801004, 117708559, 111299917, 80943436,
    507369742, 32211322, 153731863, 407422758, 173713295, 198707510, 211262927, 144045158, 125831521,
    313571960, 187272257, 243254771, 26197138, 133369350, 239501476, 29501958, 143889878, 66488249,
    116701227, 88749408, 56785357, 337980736, 31573800, 159324981, 97498313, 60440484, 224952224,
    511053555, 238686913, 89966682, 43372400, 76537207, 252189870, 472892681, 182444467, 241713509,
    110609732, 221964890, 134209507, 264390392, 236356991, 128887065, 84548142, 11970030, 189602530,
    512040454, 157791836, 18637399, 164142641, 215802838, 39479279, 129409710, 265578873, 129412197,
    43525589, 38569356, 222611607, 391920116, 46021498, 82129345, 62635023, 153861718, 186855380,
    392026584, 58159455, 61657850, 495956427, 211600197, 80029305, 80149684, 244559550, 8799067,
    82139822, 118161615, 130643074, 438031345, 111753694, 117816406, 271709067, 65646105, 146628536,
    265073133, 7483686, 234998491, 504665578, 7493238, 74936338, 269248551, 79343026, 133069277,
    4577067, 203426860, 126036148, 399840889, 191992584, 160803976, 396691085, 443829, 189521273,
    172920262, 222166664, 81370331, 402911782, 197046165, 33314142, 383266888, 38585393, 79737106,
    108455234, 67924454, 124147366, 291805214, 130160528, 53137482, 238748147, 23365767, 29212482,
    56688388, 263726388, 15956524, 167703475, 223637750, 164383260, 367052490, 211600058, 177578373,
    405492266, 31145645, 48297463, 186266877, 133483964, 197769990, 36269364, 89060648, 207459927,
    263596148, 3752373, 8540873, 183774159, 139630579, 112662722, 102148928, 15387775, 204613546,
    18164541, 258722451, 250341618, 296478838, 52187736, 54715821, 261955762, 55758257, 97206051,
    439497178, 238119344, 79878, 448894113, 87277201, 88407638, 385922560, 40075450, 129726548,
    127318804, 223526161, 65868025, 366329048, 239542798, 140560000, 511267576, 28337163, 199032679,
    241091915, 115376078, 126453453, 22240353, 88424679, 253740002, 448831489, 156764518, 252891234,
    21260942, 208662106, 77331625, 132991514, 52308331, 37001458, 38906852, 154637338, 205130855,
    419197919, 219760103, 136052310, 55242039, 172129185, 57467658, 387506157, 200281335, 191133061,
    534455654, 195185071, 95706545, 190598080, 184611183, 167859451, 492553932, 9395631, 231918587,
    243290747, 110480031, 255248077, 416110550, 11794979, 202396730, 386112581, 62598077, 255276919,
    245330804, 214691188, 226757480, 353879677, 130197516, 139048209, 221469486, 202742128, 57999912,
    170993346, 228239875, 73517557, 471679814, 245413016, 10983141, 299565849, 26475074, 168607275,
    205691220, 67850200, 124236728, 268789435, 24033361, 103400345, 478915246, 212945397, 120602227,
    233205726, 36633899, 2366820, 354943330, 227326036, 93265619, 427455672, 230258742, 102664357,
    421726867, 131879850, 58338956, 343624455, 254625605, 85217956, 525246826, 235624865, 119243014,
    91592512, 191446038, 241133122, 439046092, 60587652, 30344105, 442634559, 78806600, 207991619,
    218924199, 139454607, 263495007, 59508844, 31348988, 11886398, 143156259, 85322903, 122376126,
    403164070, 98261165, 175664123, 507444706, 163759624, 202225829, 367970149, 9427604, 23371409,
    287042247, 114730482, 57047406, 470003561, 110717204, 243007870, 418932543, 149590078, 111124200,
    416262808, 232320347, 96041298, 219363528, 136550203, 71576137, 203735666, 140469993, 2307168,
    412575690, 213844579, 212025056, 175004102, 132787740, 34213861, 500529058, 211547335, 128416642,
    146937725, 219596007, 183001267, 221229892, 145496487, 60213770, 486365542, 64734228, 181932318,
    83070722, 14351713, 25583276, 525333975, 79440450, 67775294, 65439834, 151433735, 7434196,
    279473687, 191490184, 182025497, 474058843, 174208508, 232297500, 33441100, 120725783, 19720589,
    422670328, 175620364, 63350735, 244586325, 207424466, 112028604, 423779433, 78828502, 231458336,
    50749986, 136829043, 106766233, 137645117, 141098701, 31338561, 137315913, 128124684, 101389736,
    132486139, 191043500, 245315800, 258930258, 261837414, 125850416, 170730608, 252924343, 18784808,
    91644880, 31490031, 122882073, 519685393, 65438064, 183939685, 107966946, 165660601, 80385012,
    255813230, 171190861, 84366061, 511190922, 51508703, 266244840, 21986447, 40213625, 121773052,
    510392790, 15389232, 198361274, 228582331, 83249345, 42570195, 536155485, 147325889, 52747323,
    169332384, 66745431, 266403568, 145371600, 3951605, 200591307, 88462536, 185351354, 66337283,
    299865259, 115695622, 67564700, 157216392, 144214940, 83621719, 425706746, 31273987, 243244451,
    492410930, 67284131, 145395814, 313971135, 80218001, 231815190, 216432061, 148171678, 249998455,
    51616947, 93276227, 2057859, 517160493, 38578468, 186824078, 287530483, 3607710, 65555822,
    295773522, 200388164, 256785272, 470457018, 210742746, 29111917, 238985424, 109006792, 24041315,
    26287105, 239678050, 18223863, 498974909, 85064808, 162516028, 68558198, 238707553, 163798692,
    529699739, 96866251, 39171844, 462315170, 389017, 26109678, 357087577, 225371474, 258849475,
    184668871, 159735757, 169708587, 464970240, 211830206, 160858926, 530684719, 188219093, 176116588,
    284376466, 225316674, 107669467, 131234564, 116842086, 116799473, 334194059, 224279134, 235393913,
    344478805, 10897228, 124416694, 317403949, 113008910, 217772889, 335939309, 193563710, 120697468,
    317187058, 205251334, 21354721, 89457028, 206442189, 194891387, 499781513, 361994, 221483922,
    333596915, 39750457, 260386702, 278149293, 14528359, 63079468, 83169251, 197014070, 175510379,
    424079820, 137705754, 49069817, 415608423, 173892741, 152962771, 30028660, 148872114, 171531873,
    413947079, 198692048, 240748473, 466019880, 53601292, 13448068, 109765231, 51638739, 39175480,
    376758282, 6109715, 222165459, 338396427, 154343619, 150420684, 177067541, 38209531, 178296133,
    520946127, 217450072, 175888212, 259940817, 59278196, 75973233, 446001821, 45209419, 200944125,
    529779598, 35123957, 170602398, 490899894, 138031031, 108667144, 171457569, 202263458, 263907314,
    138783532, 249655033, 267700698, 76384339, 147947941, 257490955, 341011132, 212912361, 19398221,
    134584361, 141109235, 127005400, 406034141, 185228636, 82497886, 151312841, 151873761, 99301271,
    378651393, 34515717, 200511288, 14286190, 90267976, 93078733, 205893816, 167907409, 89435079,
    420942687, 203680276, 243395521, 478739123, 179596102, 57080286, 312450514, 207397726, 176887429,
    201802831, 176985904, 17729654, 175205282, 35197105, 34338519, 420301523, 85257484, 41754633,
    423331711, 158336584, 237516253, 491030278, 153615160, 251714425, 112934125, 20036924, 199803009,
    53464795, 216810028, 100413881, 112610675, 264109710, 120249663, 395095811, 2718152, 242380753,
    159118477, 136022193, 137632348, 165222055, 259107444, 89987674, 225994181, 19114960, 94311581,
    399535010, 95044592, 135050646, 297853386, 42731828, 33953374, 498456935, 19115337, 256765925,
    118558567, 211807288, 207266998, 5151713, 178370387, 154339789, 39791706, 212879956, 67712941,
    177925961, 139455595, 249333182, 319156953, 267729979, 78726778, 122882157, 260737832, 201471323,
    46921872, 251037248, 263542065, 80105583, 191266548, 200730331, 127439682, 250767382, 221889302,
    261486652, 188519278, 71841967, 338365321, 244768543, 265184829, 406169721, 102155763, 234404227,
    311982539, 259696965, 256395624, 359786147, 148158278, 17326716, 474259329, 97182211, 44772711,
    508634314, 268011699, 61009796, 11296462, 96027385, 76151765, 235555551, 56585634, 122985544,
    529627554, 20565649, 191817635, 412191934, 86163424, 181751752, 377799159, 16170651, 27543277,
    171116021, 101303801, 76767638, 33324311, 79352342, 109663527, 453119660, 210571078, 106927437,
    126340319, 4006809, 166853657, 415778704, 93554168, 56612918, 443903163, 226803735, 244182118,
    92117749, 237728878, 140441917, 513240303, 153669506, 58231743, 388673541, 234715860, 147127609,
    191665948, 173513261, 28938143, 123442378, 102463650, 170396944, 80533082, 16624837, 258548448,
    492020445, 27318598, 25042858, 478338810, 238889605, 191182667, 524549476, 264313254, 60845121,
    193245284, 204462821, 165546518, 8819791, 58921566, 17951831, 517069495, 233867770, 38106222,
    45409620, 1152621, 244072417, 132780170, 242640820, 49936209, 319531757, 173461976, 5824894,
    93156065, 120165882, 194927318, 457638885, 259643129, 106150446, 14005215, 134047860, 224449276,
    487272379, 71262810, 71394641, 45908026, 5705815, 142280514, 406327593, 75578859, 80112097,
    526558144, 105349718, 114437851, 489531, 78270396, 90253251, 195503918, 109590111, 60321768,
    164540089, 187873166, 45266283, 414171335, 147654422, 13242672, 235518410, 241054416, 122064366,
    482816591, 75150034, 55873832, 237373224, 184972312, 258830614, 314492458, 34013282, 227344696,
    47868616, 111839383, 69793513, 135892367, 211335791, 192297753, 338002385, 249425803, 11674483,
    288287471, 172844954, 15049897, 168728806, 170084400, 2008681, 97060355, 59545178, 179035962,
    366939835, 161270815, 103175776, 464288393, 104362044, 203960014, 411778116, 55856664, 224894367,
    460569864, 87786961, 132089371, 393757981, 29137042, 241356837, 123063807, 40305385, 216787388,
    467317533, 159364809, 43450192, 247495915, 86098377, 265186042, 281044755, 17144440, 203328023,
    186090236, 23236635, 113367559, 191105893, 30382368, 124102032, 137639727, 235063690, 41628606,
    31834314, 173733401, 215994624, 458116792, 149427186, 6411264, 1284039, 212589401, 58776531,
    527264170, 245979655, 2416127, 408471266, 103140628, 12487990, 190288535, 217736564, 251735537,
    54445282, 142333621, 124798796, 130663921, 21322114, 253070497, 57092176, 265837420, 161378627,
    234511591, 89477928, 178505296, 82924101, 211222129, 32882701, 261341811, 72094261, 115840423,
    165526445, 234178524, 123168248, 426107661, 57102066, 250379886, 27514409, 77735245, 69898203,
    46790012, 77797996, 161651545, 535759140, 114722802, 114099763, 522692371, 42633267, 532091,
    492406483, 133122511, 85722735, 426003080, 107904265, 2026692, 489540329, 110381723, 208314694,
    307526473, 231916075, 33845325, 238540566, 207846593, 161946835, 513292862, 257227500, 120923509,
    359255863, 138327917, 43479218, 21856357, 93799905, 37989807, 343580416, 263581470, 131943512,
    110307150, 153499807, 233421518, 472628038, 216438744, 92515882, 324801685, 214668169, 218656064,
    136319100, 45521087, 91533967, 323101728, 253669705, 119064639, 481327144, 153272872, 175008979,
    3096359, 1158977, 213571678, 463655, 151368151, 123113008, 509897018, 219508499, 49732862,
    437146199, 155231580, 89783854, 419702350, 129147939, 102853812, 74183357, 217182458, 60200628,
    44042215, 195384085, 149149877, 252020611, 143195332, 14680111, 185975289, 184934109, 95952805,
    424344684, 52822873, 221239515, 116466886, 101516066, 207171371, 143909696, 29157481, 107051343,
    286880846, 24640544, 61051468, 183808344, 83820122, 88014629, 493970096, 107822649, 126236611,
    432751218, 189129887, 124636256, 59309630, 56535982, 178836146, 249545620, 50133675, 138008609,
    143952622, 128201320, 219035608, 13595789, 139854327, 112892594, 249453939, 109364649, 107047970,
    40730762, 212913853, 252360443, 514126060, 130674375, 229863047, 526185968, 37638382, 81168795,
    41091971, 230659227, 88413808, 332398430, 80024276, 237698896, 66502429, 154723522, 264069634,
    255358069, 260194876, 258317864, 233284837, 135621783, 152266364, 363244228, 137896267, 93197261,
    124186234, 185957204, 166102885, 526394026, 153967026, 81804335, 446046208, 267147717, 18665939,
    179892985, 157830824, 210890647, 151809578, 187591470, 10079705, 491955149, 242347571, 160835450,
    197210285, 90865746, 99241498, 114969064, 40870734, 107036714, 40408847, 266171510, 98822128,
    85309002, 203711407, 88611963, 135124698, 114567525, 83688916, 439386956, 125918301, 53754986,
    362200509, 17536622, 125706330, 36314311, 40723704, 220123396, 220720212, 33869148, 242055795,
    452593091, 149138181, 45035710, 218433079, 152890616, 207815513, 28890277, 58988649, 137006434,
    322220980, 177826436, 11712962, 143284996, 14504383, 213977458, 389224407, 91291478, 136598196,
    43248326, 53121807, 165047703, 344987913, 106619158, 120448002, 1147485, 171095483, 15472497,
    360634089, 239918151, 207884940, 509162351, 77386980, 139381803, 219626380, 124410460, 43788925,
    233210250, 166777022, 80757280, 191713131, 53237189, 171776811, 478883785, 126252427, 224827347,
    91353811, 266554155, 121224456, 255994520, 67989938, 244012025, 49860281, 207412134, 3619062,
    444121266, 251231009, 117522041, 347666321, 224973583, 24717062, 192618311, 236078522, 67262513,
    449355049, 5943082, 5484996, 421591597, 185058592, 259984285, 437210555, 10262363, 18213743,
    164375627, 60335764, 59492081, 99126548, 154374905, 56355021, 461780298, 190821124, 210008122,
    136258867, 27578084, 160553748, 154063804, 8202049, 133012689, 56778423, 36467757, 106361774,
    234664810, 70239951, 57867494, 102005178, 83052719, 216262551, 322512760, 125992027, 151079903,
    47063583, 51013410, 43816027, 216949344, 260103046, 43217010, 26841069, 248658204, 76964776,
    23208049, 177158232, 249029253, 137264216, 183714221, 25673066, 206248684, 1666942, 150291692,
    1439939, 44103534, 77577749, 133428195, 238388329, 139278985, 87829465, 170507073, 176909067,
    62071265, 2565767, 261049009, 320590151, 258445034, 267742822, 474137395, 214536608, 161766279,
    13908495, 234437365, 234315571, 342990916, 164342649, 221467111, 353411652, 107312296, 32268088,
    372989753, 94579790, 99070206, 324139710, 243357483, 189420779, 230665904, 74214952, 58848259,
    210987600, 138500212, 224582452, 218213902, 227360370, 156439422, 270265807, 104486786, 134260787,
    43269631, 103818673, 131715177, 100037158, 27143971, 265182722, 265767251, 242628941, 32795689,
    431915760, 2094573, 39209040, 235764178, 245598242, 239363411, 280892007, 98468182, 66536497,
    511377812, 166901793, 223854503, 167211078, 129788423, 179201907, 359796337, 134147779, 227175330,
    449377598, 178561607, 52142293, 390386653, 125853821, 32878765, 278740827, 89231580, 119916377,
    512374191, 99198793, 66325286, 470426308, 204131201, 31181418, 247876711, 162141570, 79441916,
    384901543, 184287147, 113504712, 294730110, 155824338, 259601519, 116600459, 252891923, 225923153,
    503641718, 21290680, 17287813, 283285170, 132827171, 46191012, 341074358, 139804518, 78309928,
    285096193, 109962036, 213740273, 173065476, 137696045, 72531473, 421906266, 251582199, 179546633,
    382887677, 38047551, 62655950, 84727832, 143573457, 209027463, 60952099, 107648938, 38261972,
    334189781, 194780101, 178142803, 245052714, 3049306, 227271840, 96635315, 184613988, 3498586,
    31665558, 208192642, 145499144, 253630145, 24538747, 164061385, 352824016, 93466946, 155659324,
    321077022, 155103783, 242748161, 288387495, 241062502, 207342442, 132181353, 188196898, 219520469,
    417774496, 249683719, 267486520, 398566391, 31110579, 159352041, 418014352, 133577582, 94033820,
    332907024, 94783607, 109184540, 326182333, 260623395, 130473884, 97392694, 191500779, 187362330,
    486680464, 22437727, 145469508, 429403680, 217916011, 193852625, 182025508, 245932724, 93739195,
    78275479, 156106504, 67003824, 268453157, 85337061, 36042306, 173007600, 230253859, 236188807,
    66923210, 139652195, 78086133, 504050035, 202290314, 230417198, 130664700, 165777446, 236848445,
    504410297, 55934290, 34428053, 85690232, 92790332, 232696043, 408801214, 89036723, 144544948,
    250428979, 9977241, 180417443, 24747298, 14265217, 122447228, 372396306, 81289872, 24095665,
    462804291, 245514643, 168267410, 471336217, 21683252, 208765831, 423069460, 39386067, 82068618,
    44660220, 199089234, 114404447, 30129333, 177349399, 230635446, 163094513, 267221057, 53373946,
    163918894, 98866554, 58550285, 381717911, 59408379, 37221153, 284944547, 21535114, 37141475,
    46678630, 224167554, 212483953, 74480632, 99515105, 121738898, 399065320, 52674322, 33419810,
];

const FE9_BI_TABLE: const u32[1728] = [
    361511813, 233086519, 101125271, 426653660, 11580388, 39948533, 424264402, 73902452, 16380839,
    390107454, 142723118, 6248910, 217591434, 42106702, 13738558, 434729057, 87158820, 144680434,
    125479528, 239636524, 90328917, 255925861, 107153846, 120550669, 169248479, 20846795, 232927085,
    216962864, 153978178, 52806999, 337741636, 164397206, 687109, 489703124, 120914417, 256035267,
    83677797, 50921285, 14499499, 446689070, 95375092, 208176431, 413158524, 246069172, 89596592,
    231790729, 91527672, 183316746, 18419937, 114497061, 85341131, 297032761, 237335401, 189072597,
    145079091, 9822752, 259424593, 38149690, 185672532, 204565247, 452413178, 42845197, 86555038,
    71816890, 210507293, 60087231, 10914393, 136443200, 74637714, 486068028, 131479211, 44650446,
    19563141, 98492300, 250150494, 272645765, 164317635, 204238582, 112002777, 47609709, 141907917,
    340698047, 148039300, 249588021, 27907484, 194141468, 168337744, 530345108, 38828324, 147029325,
    171057585, 58287317, 219272157, 17471965, 185506600, 155076708, 405240477, 173844015, 61725611,
    28881826, 203124288, 257052024, 452605993, 192736448, 115958238, 164931344, 148119329, 257161059,
    111698735, 158547029, 237200077, 83065485, 225274260, 254220827, 376679564, 118864638, 110575014,
    60653668, 191958000, 2149881, 68007849, 202450472, 136551802, 65385201, 66435385, 154667850,
    273002267, 94848508, 216602499, 471811384, 63289535, 10899283, 27966911, 70648086, 242757184,
    176171742, 234357796, 135730071, 267810833, 218216822, 29646272, 197414817, 78175007, 139375964,
    159793992, 184211474, 71418008, 362499000, 182800309, 89500215, 535357469, 5483406, 51735344,
    492866025, 22636079, 24269420, 363137428, 25723079, 107402346, 303107140, 90864626, 129551012,
    33587053, 193335573, 242183647, 94164397, 243396577, 139193374, 273997443, 226921956, 74054397,
    310362003, 58198489, 196588968, 123620571, 106572735, 147499701, 166151340, 170836041, 5042437,
    321823608, 184879307, 116013225, 523603708, 156027149, 266487455, 417905613, 190059248, 154105055,
    332393120, 108421144, 236074642, 102000836, 87302546, 132843467, 181104495, 266492878, 205276450,
    109891339, 6188082, 210266882, 350036308, 73708768, 2105033, 266158604, 70361277, 141998504,
    466662678, 215200124, 267351854, 91910585, 10238670, 167137113, 276876182, 34982320, 170109988,
    353279361, 104052604, 193079241, 285634054, 76687697, 160546364, 418031309, 163279019, 229002020,
    69262983, 10236482, 158784004, 125875628, 189358727, 144483920, 68058771, 264540240, 238354381,
    97044564, 59512261, 261423542, 144953330, 54725887, 73534942, 173847510, 212549077, 149477526,
    231119403, 196860387, 83561449, 361839484, 95254462, 64935144, 231823687, 208272703, 194202171,
    74715463, 69875267, 241443994, 225896567, 147627853, 165157322, 364897510, 50031565, 70437993,
    435228263, 143101563, 203992570, 248844082, 144572407, 207372368, 247623913, 146867271, 151030279,
    212041671, 19199617, 181818850, 218570032, 59303958, 190784952, 459418203, 170696914, 178680596,
    439800181, 188812945, 231676189, 5586764, 43118317, 59802126, 395798423, 11648152, 249807153,
    407183071, 9940627, 80635341, 317443116, 88215222, 146177686, 72474578, 220195660, 189520442,
    504696451, 212373847, 94039048, 80817138, 126366664, 10779076, 471654910, 263290661, 144021266,
    408056665, 120522282, 231653213, 316722774, 184176203, 8087666, 285874511, 113237944, 3369986,
    504580995, 50544802, 136710927, 254966049, 263582013, 44298344, 76815266, 198007391, 44140863,
    155652408, 64984232, 181610695, 528075387, 36394843, 118527644, 142879710, 246903602, 224750400,
    484223080, 38547940, 145057884, 438754755, 94597647, 223883480, 276795320, 37489655, 253025007,
    127973750, 100368986, 195324588, 228240288, 224668032, 247944459, 2788039, 144026298, 239833087,
    298817970, 34814126, 17209970, 380143637, 69721300, 99494984, 147387461, 251225063, 254384420,
    483432640, 201416632, 254915400, 191178602, 106119056, 96805898, 435672599, 200322037, 161130692,
    44847187, 129376566, 188296229, 393046423, 67661606, 197404868, 21672972, 115317021, 234948271,
    410468097, 205732153, 233209221, 105370799, 174960179, 110028468, 446909301, 10705438, 14544851,
    39340596, 14482908, 171742696, 455286421, 142643690, 242295117, 170757208, 215199144, 41231686,
    5733861, 77314278, 183381605, 119599745, 136076624, 201809931, 445192707, 252990960, 126168507,
    420783891, 90746830, 133990743, 467651684, 97266251, 207519055, 246152712, 110237935, 257112690,
    455025985, 123365749, 115118078, 143014405, 188837413, 234308230, 520035432, 954082, 22095246,
    381527016, 177695009, 67357255, 104991423, 121118186, 93100222, 346647129, 84280815, 84733018,
    484662053, 63025225, 97864615, 146861459, 235921592, 189738782, 243478628, 148192058, 106838848,
    237958589, 44855646, 64893374, 56992570, 40778022, 243068654, 512053893, 128836332, 248569428,
    223968362, 73962803, 163747285, 211294246, 201892804, 30345254, 160425079, 22239825, 180510911,
    210939601, 6601839, 112849544, 514464363, 244462224, 210460958, 186696902, 130464410, 1400202,
    129024213, 152461639, 61745587, 256761560, 43539495, 111107076, 456310179, 240693144, 6374237,
    3855018, 227523480, 11732029, 424411481, 76513999, 35211323, 1968247, 138939561, 68670339,
    76968870, 178011841, 57821680, 501313450, 149771856, 168234429, 394731494, 205395331, 245454438,
    33709664, 117908055, 240950288, 433684062, 54995982, 242476392, 71571288, 144756678, 221170058,
    49811511, 72455197, 266729615, 382803435, 156818379, 91140280, 271436788, 258870944, 178204007,
    157717113, 225415201, 247014663, 219161579, 138170039, 34222429, 127651685, 173502119, 128974136,
    380706509, 200113712, 196230283, 308078546, 165765725, 71539635, 472771112, 259853239, 253546611,
    397968747, 26832825, 218875192, 48896032, 126393716, 220890006, 277644285, 111153412, 236866846,
    293625671, 70396957, 247336115, 237931270, 201440589, 182221106, 377119187, 167096595, 260155019,
    282915669, 153127171, 242256785, 105641791, 228986371, 196400458, 242009975, 7565705, 134859480,
    209204106, 150534748, 5959852, 324373311, 256976909, 88789372, 500641552, 206921102, 68872846,
    121354072, 75373438, 241028399, 169683377, 38316857, 167133423, 413820114, 233283032, 91349960,
    364508483, 195556745, 105559630, 468684532, 48914732, 203250766, 410668170, 15865497, 118953397,
    525465949, 235033830, 267343450, 177567320, 162958030, 103598637, 348603419, 94204978, 9657702,
    368867633, 42199131, 59959765, 479353811, 239862779, 11330988, 520577173, 174189801, 254532654,
    64814718, 196340195, 45555819, 46810300, 251971623, 25658685, 523082202, 26324043, 171494588,
    317504897, 173201490, 173536146, 150697729, 42751824, 70724537, 502900883, 154897032, 228209534,
    95404934, 267585803, 177047567, 290735558, 48923146, 167281252, 433962392, 243612807, 197146228,
    303537315, 70978690, 105890495, 139472985, 206017991, 178393701, 236988590, 109143500, 245636731,
    328423329, 229138206, 256529054, 459729612, 127640990, 160660676, 25594918, 161343379, 237053331,
    335879631, 190760291, 198512450, 354435757, 255508733, 254748112, 395219641, 115502935, 137262263,
    56922508, 247632376, 95784489, 2597373, 157886637, 175741447, 163709650, 127945463, 30681952,
    284762506, 237728143, 237208587, 191977687, 207459994, 161731275, 436069573, 43293812, 200846508,
    395352206, 77008691, 241930532, 212367586, 263929973, 107714120, 116976672, 20614346, 105027816,
    74283749, 192067694, 208553865, 89547431, 190940148, 202163254, 139875623, 43551381, 206447496,
    107288432, 155980704, 63576841, 84096081, 143593193, 61890932, 255225262, 243111686, 192762496,
    323212024, 59142943, 32798938, 500463658, 249282585, 109480005, 198014612, 42591098, 156897035,
    315136996, 15595592, 120311346, 475630571, 202992444, 134994526, 455802791, 43117629, 123050680,
    53576449, 208787878, 146019138, 235026489, 170080038, 213601910, 256705046, 61998346, 123724182,
    348468485, 20060255, 261177801, 81828144, 166828601, 232931148, 532839372, 106410812, 93975534,
    438321246, 237911897, 111895747, 412057453, 92169144, 153269415, 122308939, 233413194, 35770320,
    369358308, 235324662, 135267883, 70338437, 250463394, 203849912, 232048073, 24302196, 12102396,
    163712688, 196468100, 132918907, 48216016, 142530686, 221875472, 23965263, 8588324, 85196257,
    533298799, 130969992, 218027884, 422674575, 158817935, 176304052, 381179615, 253743886, 230861186,
    517380799, 185276855, 182757351, 388447257, 268035781, 227923177, 105176613, 89307462, 224362184,
    420718796, 254444423, 108703918, 146004312, 86138695, 182076331, 376867413, 230096957, 39326329,
    49664705, 222752867, 121490750, 32318848, 205006399, 191379125, 287275738, 57843825, 28743434,
    146282767, 10747032, 225544318, 351077640, 100614565, 97217311, 431208917, 59557561, 108351731,
    471166129, 172469319, 87462849, 366270672, 112040808, 91365161, 163088779, 59878163, 69573144,
    487087346, 142584053, 161451991, 148130622, 13573693, 260391296, 26980527, 64078901, 73895397,
    521717633, 128362627, 256808041, 376410771, 214975627, 145290484, 417972897, 35857049, 62320369,
    493886134, 164248398, 130470617, 116826318, 34912430, 92796075, 260405200, 67304009, 257710417,
    476824175, 261788107, 176196078, 521560734, 147594917, 15400422, 522132797, 172868955, 104182517,
    153139554, 255901544, 216878811, 147218936, 43583393, 87856472, 16327792, 122471513, 64634762,
    470363437, 267523376, 261900101, 38061645, 79617236, 166657244, 189761093, 78599241, 168275145,
    227144302, 97471602, 140243962, 385434667, 18296032, 162796055, 147388127, 240220181, 190994029,
    279516471, 14273244, 200472933, 337624697, 50245230, 150483514, 415648384, 198394865, 114429136,
    265844765, 40235490, 95154730, 418287772, 256789491, 160627052, 159042043, 9440135, 111917470,
    409574984, 147353285, 195968565, 6803854, 139913500, 117616480, 127238215, 17361251, 190980686,
    188511707, 233620078, 187383781, 318192319, 6653933, 102947174, 426528301, 72047774, 185118966,
    111574742, 44959867, 147579428, 453731932, 140697914, 256770760, 354604031, 158532952, 12341108,
    288315302, 211622687, 236320537, 243980701, 116249869, 2270721, 469160454, 118465085, 129049375,
    509249101, 137704424, 84427551, 359499505, 179566955, 37465504, 379246660, 162305195, 267511428,
    306742959, 147996733, 25096509, 124319266, 156493138, 110225685, 426497164, 67510756, 265202583,
    75058897, 112282033, 142296455, 528890695, 254868358, 140195982, 288014207, 59131565, 26562059,
    370815011, 132283027, 192623693, 282345780, 106326419, 3405713, 205033917, 231609956, 145152085,
    30194115, 119504793, 11263046, 100377385, 94561934, 263470476, 217520151, 194283823, 222476830,
    429766650, 13441042, 132191088, 121225089, 6511533, 21756356, 478119678, 137840872, 259505920,
    163555541, 7278472, 14841927, 123195153, 35010313, 107534942, 515820494, 134658486, 179847386,
    283014693, 20960620, 149188997, 512553121, 108191881, 225477929, 155444854, 73256504, 194696818,
    407125303, 177998541, 129137848, 517691062, 129958060, 50345082, 236349189, 162438461, 82966807,
    372501447, 31804582, 198434680, 143881169, 84604996, 41648948, 169147660, 37056776, 147899045,
    357362543, 33669774, 246789014, 290412143, 239795016, 88892297, 24980296, 111612201, 178551902,
    346419154, 218647778, 198167480, 137693058, 250871153, 238833491, 351733292, 78719451, 208516813,
    466670814, 131242867, 33091917, 153967405, 51200984, 166907681, 102907240, 178992671, 173087212,
    282691612, 211136847, 193411207, 265854762, 247398188, 237314350, 345504659, 199795843, 39379344,
    177678491, 78530088, 9773017, 358471508, 38426175, 186138074, 85685692, 179645580, 209585002,
    87586431, 36564271, 78669365, 211304088, 215242762, 229069652, 357508327, 47541330, 141438120,
    503164294, 246255582, 188466928, 234739493, 122153824, 73819651, 232447494, 238497347, 148886283,
    384191386, 159404353, 178075824, 354846628, 152917005, 222109645, 253827400, 240671652, 131370424,
    149086119, 262671404, 61830479, 262148072, 221862350, 174023281, 328893335, 264144466, 17916308,
    519990464, 54031015, 42912264, 485137735, 150455214, 143643862, 83797955, 22986193, 126790368,
    475310749, 35793307, 28829331, 74839026, 114695604, 123360326, 511402984, 203562022, 262889640,
    398919062, 83481782, 226556348, 133421143, 3533502, 161697927, 190383505, 157765365, 56408236,
    50485579, 5073504, 86884973, 523674595, 145294590, 251666967, 416366649, 53588556, 67325058,
    510692699, 205993009, 47796990, 225322565, 123998841, 60848593, 25414687, 3235375, 196320829,
    44128555, 248572383, 207753133, 492131093, 51563254, 83063049, 160783954, 113507350, 122950680,
    148895379, 14876456, 130139850, 9788208, 156316148, 125137374, 269601210, 236020742, 130822686,
    21622574, 65237263, 54047875, 101192320, 214704952, 91388386, 174860957, 73507650, 232546622,
    208124023, 172323221, 258016412, 286554787, 40590984, 64930721, 316169481, 113894318, 211402032,
    376197114, 133549077, 260236321, 14190128, 247721517, 90054228, 30099614, 42483808, 53399448,
    119497808, 142522144, 262732691, 129269232, 65855310, 110100645, 207699135, 213289584, 92812545,
    245220683, 233864964, 118236802, 393850044, 61938875, 88042281, 439075628, 251200391, 120027382,
    147688469, 165363011, 112682200, 144691654, 78452129, 131671063, 94305070, 56130157, 232221363,
    390022997, 232534573, 231572852, 94923841, 6203351, 82777859, 419294789, 169429468, 260152695,
    274749885, 82194129, 254999841, 257895227, 94816667, 54738610, 51124609, 248853145, 261970466,
    105768482, 14217286, 105424945, 433712092, 75633098, 141598400, 389500333, 167549461, 259009646,
    139872131, 133326555, 101278107, 339349171, 150258892, 260345019, 341832420, 142777066, 106751919,
    68239308, 79224328, 87665705, 65567814, 151328527, 30890366, 417581543, 164814338, 233493959,
    116831417, 198516492, 45914787, 318572441, 229630041, 238655796, 441539830, 261248353, 91846957,
    203330163, 163886956, 191573678, 458889776, 231323620, 244011979, 99017549, 265680506, 234770259,
    18834217, 5224947, 15147190, 495596868, 185433100, 30839224, 324286465, 230445201, 240563382,
    144914371, 59335217, 265388958, 79502105, 241034887, 207754384, 35318016, 81771770, 110146805,
    224978720, 162839463, 126506488, 139250271, 491063, 216364613, 436147290, 28505826, 204816940,
    525669006, 161764315, 51825554, 509324972, 34803154, 63284098, 279764219, 8245666, 93166602,
    373725978, 175685427, 15830852, 124194561, 43044099, 115346506, 163821610, 116418343, 32605546,
    476260489, 202833292, 86145350, 375841097, 75929509, 95579098, 175717305, 186960175, 30340515,
    316365941, 147947759, 109899543, 117736768, 190052176, 196797046, 492713984, 149205435, 160971945,
    188408220, 81727171, 6200412, 356295628, 83771591, 243267792, 501322096, 116680124, 240295492,
    356737934, 266732339, 119832057, 284934946, 249150729, 178061990, 423457387, 164536965, 207480827,
    394084093, 46399679, 83435959, 250409411, 158836660, 148716553, 154102387, 170577093, 52762895,
    101216809, 29507243, 195846949, 219567532, 172411754, 25286456, 85316970, 176763893, 157031811,
    360587568, 140815061, 41613965, 469626034, 187063290, 62137076, 202408221, 243839468, 251357230,
    46038439, 246832349, 4123329, 418168935, 267461018, 39735106, 61583337, 205211182, 50214504,
    57419910, 218847720, 41143556, 451573535, 247475889, 60707077, 325775830, 132679588, 253035912,
    335793746, 39898329, 59273927, 453563355, 164449064, 99423706, 162815371, 41268524, 129200948,
    270955972, 190580883, 77833986, 164583971, 186645492, 225173266, 68243049, 128989031, 23667729,
    168626050, 267028440, 209152769, 124488564, 100809394, 241286146, 305158372, 189114920, 130553033,
    220754497, 232187289, 180510874, 146517540, 100900559, 200527267, 140634884, 96724234, 45079798,
    499806367, 263006580, 268328651, 377806393, 266684744, 198952120, 218617579, 193642365, 189066786,
    92621909, 168216847, 253286717, 64603006, 194742735, 155269192, 486070491, 19249786, 32097059,
    310575308, 143753385, 64217429, 373030572, 238826015, 99967414, 462671371, 90373117, 147928581,
    205599469, 233365655, 22732513, 50513609, 31799421, 240221634, 165788964, 127130540, 124028509,
    29874415, 134499516, 214307851, 449856377, 25946378, 227074267, 275581066, 101077409, 113506854,
    395062873, 234251797, 12471005, 163168654, 93274998, 2602754, 241401805, 89545591, 227194942,
    85301638, 22569995, 42443369, 432573374, 17903141, 5985256, 28071514, 38757769, 127600821,
    202985951, 128464569, 202898057, 295382855, 60653306, 42541166, 190143148, 149196773, 146748181,
    527422384, 146320750, 196041614, 290714566, 28774428, 224086073, 339989914, 68899381, 113394641,
    89997005, 5781830, 78224338, 169501235, 53720504, 190171473, 117428656, 235723430, 74846425,
    347985295, 187892741, 173873350, 86002737, 252604255, 81003698, 89210769, 33725996, 47759171,
    168106334, 190482631, 11829985, 42602942, 63745141, 69514058, 490376417, 18406676, 4028071,
    124974395, 170527607, 242502279, 533081692, 29635171, 118315608, 338427722, 3182176, 151821795,
    198228016, 141378000, 236590182, 391962056, 264053139, 174854228, 339319759, 184473476, 81266525,
    392403635, 12458388, 74041212, 507336963, 251907345, 237038984, 454504466, 141145950, 89086849,
    404520398, 15978874, 81049291, 340460097, 151981735, 166651430, 354694738, 45335470, 253141715,
    392809536, 182862546, 115971580, 346673850, 168671679, 140072474, 218591970, 77044291, 145741828,
    526194701, 130814630, 82457224, 279461863, 206036289, 148185657, 38393290, 34005966, 4598137,
    254185610, 256210932, 178088380, 496562138, 62817710, 81504787, 309256926, 111123988, 254469514,
    7640471, 31070215, 33710618, 422648963, 40441805, 179198499, 117777661, 231727924, 252844054,
    56307055, 216895973, 107011217, 275633609, 176238274, 236992091, 264309965, 51823070, 236699419,
    500653508, 76154303, 202067450, 404538071, 18966764, 147305170, 176870968, 64042209, 145674962,
    463881133, 141684450, 210613660, 133615437, 124002839, 4282782, 505605021, 224442616, 98049760,
    341519835, 119478313, 24497578, 241282912, 140464618, 129987927, 8423639, 98580539, 35055686,
    9394648, 30454947, 243678846, 259063281, 85729875, 163096888, 165942317, 78937741, 195949882,
    312714973, 23255029, 134689494, 124271855, 120285595, 265839230, 117543730, 17798094, 183104643,
    74345659, 117050415, 18819363, 241174905, 160533146, 132109812, 513695741, 250527442, 210488841,
    512302842, 157896406, 125037668, 329214097, 88359886, 101229880, 213683542, 163140978, 243539118,
    337857308, 32731644, 17696892, 453981402, 86602270, 247615249, 491868876, 59218816, 91537909,
    3428668, 188025285, 216649467, 285309495, 153715705, 67515675, 348793742, 90899303, 144566470,
    30631113, 246565089, 19206865, 299721513, 119918966, 124190748, 332774724, 143223783, 235573555,
];

// Precomputed odd multiples [1, 3, ..., 127] * 2^128 * B for 132-bit Antipa verification.
const FE9_BI128_TABLE: const u32[1728] = [
    212700834, 30942717, 99893804, 438255780, 24562285, 15474755, 176867222, 186476407, 90868028,
    188595783, 164866839, 248536111, 297968757, 212237818, 80025041, 339751161, 237785002, 39886140,
    182230270, 79734419, 74352060, 492436570, 25333510, 134211047, 83264504, 184048557, 143465413,
    286182902, 181609979, 102014501, 120177201, 246312019, 22762540, 470651124, 137410192, 224339684,
    233258600, 141983068, 255546100, 461175227, 106992896, 204404741, 230429270, 156231740, 183420216,
    164014216, 16781864, 180664729, 28351066, 170390712, 143454412, 65075341, 102325635, 235136183,
    498188014, 259317418, 153083078, 492419155, 98857584, 117207459, 395389500, 37354105, 114141315,
    458694829, 232170623, 210143101, 210460383, 15727520, 88706389, 372580428, 108947191, 71442589,
    314346516, 31504927, 45489615, 288875948, 249940918, 205103775, 288566795, 226013796, 137163932,
    158797496, 210179146, 169890285, 509695335, 31909438, 268139358, 227036499, 165990925, 65882058,
    463233435, 91973250, 46284890, 508536213, 57740151, 67874725, 219108329, 147782334, 18843465,
    319239402, 86379726, 187591472, 70103432, 10833968, 143646054, 343444687, 36532737, 166065568,
    238536907, 236189624, 150813859, 357600715, 80589404, 186522671, 484046500, 88803168, 125359137,
    98315384, 241053402, 117690839, 358224899, 68651865, 40174708, 693379, 90012180, 133893564,
    393457355, 27388951, 73616001, 102969597, 109261580, 192710297, 186053509, 220729448, 174381462,
    13818433, 20941973, 202291041, 317432694, 203652502, 62064414, 241972537, 162914246, 162125834,
    231494678, 177270729, 255978831, 381239049, 145829574, 38750325, 525780248, 110737745, 107849005,
    87477062, 112714379, 142448226, 462494406, 252331483, 20843614, 238632111, 80285177, 45904622,
    130447616, 174715509, 245222088, 470587606, 65727303, 74445112, 179378870, 266988094, 72262636,
    404440519, 39172680, 30500683, 309903752, 1259896, 249089157, 67804521, 193553278, 101555930,
    33951444, 26949585, 99691606, 382687755, 58431872, 55000393, 200671412, 78147864, 238529994,
    530982400, 63018129, 171950530, 222087468, 16062425, 137231648, 388812852, 134758011, 208341831,
    423982648, 63206558, 189066245, 496639348, 4257326, 218140601, 244977780, 140977179, 33479294,
    294722704, 152729411, 12187687, 64013930, 198166199, 205098010, 56701767, 115493235, 102960828,
    403737539, 142579508, 76284687, 423526823, 43862185, 214469599, 416902235, 133835695, 2756475,
    91669278, 119308637, 18748631, 419141985, 121542171, 188961910, 219909039, 33169832, 164418946,
    197399961, 30111538, 104401048, 78807083, 72020338, 259489550, 17218575, 204625543, 141685626,
    214771503, 26395373, 71673206, 213393897, 27922930, 67519900, 67738223, 106049558, 2851294,
    199313933, 58904670, 57481371, 8366846, 259271286, 192634619, 404497946, 154252428, 136880329,
    399545191, 210060357, 77685266, 382229243, 48261386, 48270263, 188801080, 34500463, 182209368,
    40600976, 955840, 245961688, 119698392, 189128463, 246543789, 464914775, 169883925, 207981243,
    338325473, 200846337, 35025204, 139536143, 78782343, 235901212, 443738838, 243134390, 93408210,
    123946434, 112594076, 197178018, 528169186, 219784140, 215980617, 306371162, 90391360, 122375244,
    449648512, 244113943, 184445699, 383972107, 207320399, 236675751, 282463456, 229195028, 46077385,
    273805060, 258991365, 205951703, 84586692, 92417326, 59360326, 367914959, 242247200, 53781653,
    67166597, 241778279, 260739841, 415112728, 45616470, 209128555, 208381288, 51983744, 114091859,
    235990267, 205841690, 246783002, 287753835, 125670240, 21630292, 274739665, 62985970, 60601579,
    426026354, 75007621, 182628358, 255438675, 181512381, 262001422, 184323343, 138774199, 143239493,
    481719950, 78869449, 174784650, 243311261, 13505210, 155347054, 320500381, 101943699, 267832784,
    385828237, 132007322, 214886026, 473615266, 149966432, 118856683, 27902498, 258649101, 266854174,
    488971731, 78542031, 115311185, 356862091, 137983517, 248010256, 345704744, 103022908, 105237905,
    168046073, 131753509, 71650442, 348431463, 88548873, 173185277, 146889386, 99247108, 251399458,
    46553143, 168426713, 76970046, 237626439, 253524720, 177411459, 250091017, 134717434, 112244962,
    14243923, 95131439, 210278803, 505289021, 6976098, 72261099, 31464475, 196617455, 73076535,
    380020429, 158600849, 86353932, 126578111, 43408021, 16295032, 264173061, 190557191, 128641508,
    75359094, 233909111, 35352917, 192400212, 172872332, 267025513, 152990492, 67566284, 76134630,
    267978331, 30392670, 237290078, 480873468, 242383161, 211622275, 292361357, 217730556, 7374702,
    164321898, 225680735, 28566356, 28573636, 213510172, 57239200, 475307161, 74523179, 142668509,
    291676859, 164487653, 97248812, 215294708, 264081842, 137872882, 334055318, 134386779, 184321930,
    99756028, 12760514, 223724659, 126000623, 223534922, 153321892, 429859822, 267171706, 204844134,
    393522308, 154865980, 225558964, 379731748, 211912586, 60763733, 110210534, 187280060, 122470139,
    465596577, 224357556, 241579718, 217505293, 173166734, 246984829, 95476329, 219056062, 30396637,
    123184822, 174242, 215150193, 533527224, 24746283, 131795778, 63637344, 59955910, 258623026,
    67893671, 103723317, 182444974, 369561794, 181796656, 189982282, 281779688, 41796034, 189234008,
    171187454, 160822183, 252819829, 143420746, 232679567, 151351947, 373954471, 31266361, 96843679,
    445701710, 29134370, 252348361, 339522429, 119926671, 94580272, 247178178, 170223428, 75961753,
    511547160, 144818354, 25800441, 341324202, 105932897, 194457917, 528701653, 77529992, 138716795,
    497448904, 107248087, 212054517, 78418002, 238126199, 197456255, 195734299, 67967530, 52644687,
    414180802, 99466027, 141780381, 326996970, 226726127, 15951599, 142249242, 120913787, 124682841,
    217269458, 232536558, 94315813, 19947116, 172498961, 261656033, 74152007, 121124006, 146902646,
    82900214, 58755429, 175080894, 181774926, 161109850, 5010186, 191689229, 201289161, 141632771,
    146019310, 63078838, 203420391, 308502183, 152738411, 95306890, 191446333, 133155707, 39801444,
    251749985, 61432816, 147922641, 62494576, 233453025, 218318699, 399865467, 86244054, 207604198,
    32369563, 28282148, 15111577, 269125219, 265839843, 186698189, 467515942, 144019772, 185819671,
    9088835, 67459556, 21717419, 77330387, 21645830, 36812640, 359136121, 78525767, 78472426,
    436768920, 32507040, 164894406, 220461903, 179690100, 262952077, 208917026, 160725172, 61586102,
    426534195, 108889429, 147634909, 536567374, 250862710, 34477823, 102600063, 27619726, 158910955,
    293628771, 268431648, 61861167, 489735228, 141014485, 64458019, 343519094, 181109345, 180914800,
    271347265, 178185635, 24445348, 436743971, 99276796, 159254134, 176754855, 103553959, 93218267,
    13663147, 9507174, 173631404, 93181225, 36917695, 173807257, 38110442, 97312949, 45464770,
    241096281, 131804664, 225066560, 116058977, 196624548, 6962766, 460710212, 924913, 205071603,
    126292435, 163998534, 33883621, 330295600, 157730132, 183197855, 333439984, 118611018, 19692782,
    98338182, 202453504, 186277238, 106288904, 168985911, 191050585, 445917389, 262862168, 215712346,
    35427521, 225572854, 20397228, 67068697, 101703615, 12984907, 517398067, 234706273, 230047796,
    295778376, 145200324, 183735119, 233724021, 216292683, 195992348, 214718977, 196894234, 234770909,
    497141098, 134742060, 75074244, 288385913, 162813633, 186472680, 133883169, 229305591, 121138863,
    479979083, 11015633, 43525913, 298245393, 84862802, 33601227, 504163167, 160849166, 160753250,
    121044662, 48724727, 91884839, 389243396, 14063063, 157462669, 409096826, 262096666, 87486388,
    188466508, 248981711, 17257336, 273545112, 202727904, 165239806, 120791043, 19654297, 15685819,
    11490309, 262362925, 37606148, 393646886, 187535223, 215334132, 418448359, 208929378, 54095298,
    227705959, 47802958, 207787496, 71441499, 81093694, 109152574, 305830964, 167246052, 85582059,
    370941048, 51349619, 187178217, 144690297, 108664478, 212661957, 471922797, 245654959, 147246310,
    426766733, 91606565, 8791487, 35829375, 110108740, 248384321, 535190074, 29968978, 41531826,
    340498181, 252382594, 168959198, 114827461, 207035614, 113600707, 91638171, 248391708, 209290574,
    536604851, 36133602, 226894106, 426153237, 71317248, 39323937, 294893218, 50720598, 22789664,
    33156288, 4921178, 80347912, 504473868, 89319297, 6488424, 50958928, 43428157, 97560723,
    388096686, 118367233, 247301165, 363268063, 158311347, 238032001, 423670926, 81367795, 224141497,
    211559058, 6899756, 152598815, 243747157, 236870369, 207815703, 210349220, 154006279, 199885439,
    72816148, 117863119, 196802935, 95904064, 235970537, 161552619, 245676300, 67839676, 176693893,
    67951812, 49405020, 11176649, 437275423, 222348173, 123250405, 74239891, 92940329, 52794556,
    239311895, 47862133, 170179917, 92953455, 241169266, 18720810, 14209792, 198212169, 201294081,
    394489158, 263896037, 268032096, 52509431, 187043486, 21777479, 450181329, 15838818, 111563188,
    32029034, 255827386, 117310731, 111066107, 177936162, 198918252, 525498775, 183609206, 255743170,
    528006001, 201378219, 8051763, 217740982, 4895939, 258120155, 195825988, 56873929, 219876274,
    446416636, 46066977, 132465952, 41400676, 40650654, 4010741, 396313655, 131867959, 95995646,
    193498761, 94654376, 29471431, 19708355, 134500488, 57659958, 216150250, 181051234, 26231703,
    326581358, 147872521, 228877904, 421570934, 211421856, 79084046, 2331380, 218226472, 81126041,
    371242059, 130773560, 112191600, 323331037, 35747851, 47092306, 242836572, 133266463, 191757380,
    111700227, 47667709, 212616626, 128552155, 37276749, 90528621, 392542459, 69548190, 218074898,
    421685297, 41102046, 22687475, 317135607, 260232290, 115518613, 167744991, 86474923, 232235049,
    108292721, 188439044, 158276894, 120761996, 38652484, 173029472, 460304064, 125179923, 170316923,
    536017610, 65944181, 195649116, 170756004, 70974810, 127199542, 244190769, 223218952, 1190569,
    522534657, 151011914, 144903372, 216254100, 93041658, 245033400, 14258233, 65612554, 115663266,
    471633000, 250386254, 16954768, 533344265, 8990490, 246535326, 239635265, 214014853, 1353264,
    402021226, 150131991, 47805854, 262304420, 65480419, 51519641, 322939322, 108105602, 114745800,
    186358821, 160979247, 96443022, 519012408, 183800173, 77808659, 522492124, 203618563, 227117699,
    454374995, 232228713, 213783092, 176045262, 49932959, 117345517, 388394953, 189565226, 50407988,
    410081963, 193682529, 235794414, 108864418, 28588689, 96150090, 398545552, 11631478, 47057759,
    534738643, 166396194, 7154747, 414569032, 173360748, 210695448, 104682563, 55609256, 84609181,
    277134170, 245428391, 39203867, 79419455, 247848107, 117683708, 257932550, 32198520, 753251,
    16812578, 42059560, 52701850, 431633932, 256269098, 194159180, 376987278, 265380888, 33141192,
    406909557, 233936492, 68224726, 446939390, 6564463, 255895954, 116124728, 201563882, 121359429,
    352558253, 56677551, 562005, 297090726, 162366489, 17725693, 113731190, 15675015, 112353935,
    371682946, 55913735, 153649626, 325250929, 152903462, 170933386, 2386836, 261973667, 12222085,
    154193830, 153570760, 176509002, 426931769, 210092806, 133926426, 126209036, 226727515, 256862382,
    109352968, 32479196, 103312038, 272121426, 180811925, 178635043, 15915262, 181866034, 127920461,
    121893720, 124842444, 122669483, 489115890, 69889347, 135215749, 21161182, 197745190, 59566881,
    149357781, 35729633, 108542965, 276775444, 34912884, 248622806, 272965298, 175796057, 240785390,
    184809800, 26442570, 37657343, 350208177, 174475013, 53287375, 387996466, 135841945, 124658588,
    456366835, 80263698, 190344744, 430123224, 35496550, 181037123, 510558168, 263568140, 145131481,
    227870136, 68774706, 159846604, 89281586, 120278582, 209809554, 331438951, 115533775, 267384653,
    231768756, 111696310, 150651134, 445074470, 27789879, 168724563, 345749353, 206768877, 143479275,
    489937827, 10390020, 199945304, 491379692, 14112492, 33139369, 78032759, 119242652, 195886401,
    136413256, 215024167, 132967376, 134633390, 101988068, 228452204, 47712202, 237325322, 238421214,
    292428621, 131334770, 23546297, 360611744, 178579818, 166753229, 300736620, 36680928, 258654063,
    459888158, 201409064, 4949217, 386475306, 83215049, 96303641, 399700257, 223136837, 195048838,
    440846960, 139919680, 259476856, 442634354, 212152048, 153274114, 212381368, 83017601, 53227637,
    252718400, 240430233, 78277209, 127434002, 34426829, 219365696, 224272049, 226787081, 97919637,
    186886637, 115383152, 159499116, 165004570, 219232397, 158167833, 255184121, 124466905, 189934184,
    190708601, 182630776, 63754496, 119185866, 56792126, 38418287, 191931046, 180050169, 266731925,
    39016960, 2121905, 89166633, 310804150, 122719074, 15379864, 253918499, 97285985, 163099404,
    113377727, 222673801, 58190103, 512196539, 257637043, 35550857, 335151944, 55067367, 86703785,
    384378062, 147960573, 147380661, 1741112, 242023949, 262699771, 250634402, 54487405, 165300305,
    441588841, 173355243, 56257996, 267472685, 129407187, 4873766, 477078803, 75020526, 212294334,
    486560931, 213135388, 27739849, 346612377, 93502087, 191426798, 9234258, 236966761, 35629734,
    206749814, 170613540, 125271874, 278713044, 55141403, 139938150, 81132648, 56023976, 263562103,
    169648165, 40351468, 201156510, 65748080, 5958124, 188122059, 534405830, 49216225, 43165249,
    90666581, 99209964, 181737874, 390061171, 253935568, 239392233, 287143627, 10721428, 83545026,
    175474497, 177686977, 99139655, 104788652, 116032862, 212330429, 356346569, 102729930, 216753991,
    312936091, 225054189, 190641951, 333236320, 21017892, 179162417, 113622938, 208975512, 31497536,
    160649299, 228826420, 119412289, 509430727, 137040928, 28776414, 234801837, 119016461, 14831512,
    374257127, 93801059, 244043184, 394346422, 92508466, 183246019, 535476214, 185511611, 239008427,
    354021591, 255774999, 210593024, 382362684, 10342758, 42763070, 284338596, 115233104, 22854955,
    120099139, 183968638, 137196020, 28326787, 181993299, 66682823, 6827492, 162046145, 122721203,
    274999860, 203091070, 248388520, 517549820, 207059298, 177421695, 190574571, 135025386, 110614121,
    466683435, 166175455, 152931141, 527304087, 34577542, 132584156, 124454429, 191580284, 138308374,
    80939530, 130436219, 122697908, 191159634, 148652660, 114346061, 504146140, 170862220, 51063909,
    25069084, 64099981, 90517073, 97347298, 1509453, 258713700, 428618971, 79718662, 88242153,
    100142186, 253190693, 72581406, 241568856, 201650845, 210323747, 338465736, 171193152, 245232227,
    163391568, 140850282, 57122709, 534268623, 218798098, 137188383, 119785402, 73785432, 143821899,
    219579606, 108080976, 60677791, 510911240, 92923545, 188155964, 158379350, 29951431, 16568936,
    534544408, 94268886, 19389034, 182132460, 264728470, 44475489, 210669895, 29720438, 17358374,
    318451051, 147540855, 130857102, 309972028, 108320647, 38647893, 122713094, 7527214, 102182427,
    218751593, 76347217, 4352669, 522016902, 60044917, 15733899, 253692681, 258066739, 96312857,
    216144346, 17969998, 141411708, 498952794, 56421610, 2601767, 135557543, 183593663, 172338842,
    491002479, 131620052, 95679222, 206848983, 19672656, 192662206, 312641563, 117734669, 168648109,
    166308545, 87652053, 233005200, 102459004, 191363661, 52447496, 237205139, 22115184, 215600077,
    252849466, 257879282, 117886688, 424162520, 101931497, 216458812, 446493032, 95256071, 120164398,
    168098990, 103736636, 246954560, 80085772, 195684798, 295075, 269554888, 49238663, 144403582,
    87250945, 257894110, 179483241, 75659329, 248936761, 198175136, 365099560, 78363382, 88415412,
    225767249, 219908097, 159454891, 189041402, 51996420, 102022188, 251413420, 204704240, 153517985,
    419410915, 85528635, 260255400, 23691337, 130537651, 196978670, 516547426, 59359077, 130742285,
    183849476, 251209611, 58781061, 10039118, 154137102, 152928451, 530801518, 158023833, 85171456,
    506292346, 71029587, 113108583, 296655411, 142290500, 91921582, 79443676, 63931278, 236776847,
    497399556, 107022835, 115017918, 411724514, 266952236, 254376465, 149411184, 152279061, 193312890,
    518834130, 74231311, 74324481, 486854870, 74450022, 214154128, 534995812, 250810400, 104571908,
    183917239, 68571683, 75674957, 360207835, 218438425, 32575770, 422818396, 93308864, 136811916,
    196570898, 106981741, 126178372, 439843295, 201873010, 251014307, 67495183, 221713890, 268019626,
    183486962, 169876566, 26411222, 201862935, 39421248, 76521783, 81054620, 244951771, 23870944,
    51545051, 35549468, 150558425, 107232214, 99802176, 231353779, 39731609, 238809710, 17148496,
    250629603, 36748689, 193558487, 108816342, 166982704, 210898274, 498181031, 242628148, 101343770,
    376168901, 122183952, 212904435, 86430585, 236619866, 31559879, 490238927, 73240391, 234381839,
    313379125, 257006508, 192371664, 413125016, 128829185, 218408112, 248797032, 167379431, 181868030,
    482783596, 20552066, 4431136, 294750451, 213709780, 153284588, 85033172, 158582455, 229178793,
    69556608, 125652110, 136199461, 381157409, 193972091, 172711193, 216666958, 121505984, 121977385,
    379294843, 40004115, 191630620, 53000358, 75545822, 14135086, 328921964, 138583992, 51131193,
    282055024, 17902120, 248035654, 59102749, 95647110, 30421706, 3366192, 67729786, 228547920,
    28146318, 112544033, 194922505, 398606780, 193619173, 58917300, 105567102, 22536885, 238317966,
    298420832, 184276371, 182495156, 171472831, 144711848, 234684951, 58608412, 39308345, 217828742,
    30876475, 53023853, 126948633, 526631668, 169132240, 109809280, 274906427, 43898819, 86516069,
    235496440, 232516981, 125562675, 57287559, 265061136, 152759679, 467990240, 179895380, 120239234,
    340625852, 123492526, 33070788, 160886641, 170569847, 181952765, 165705214, 121850120, 231982627,
    102223036, 75064069, 225046941, 216556911, 111377432, 107282996, 413820081, 191680570, 3840834,
    78982479, 83961132, 253844689, 32116595, 184940621, 203240051, 521812145, 30709945, 23098315,
    46466944, 130322401, 141742962, 335461295, 232681915, 165060786, 83582351, 227559783, 257630929,
    156046576, 101087203, 227289769, 486974967, 213098878, 25324461, 193783487, 198371300, 137996685,
    286760485, 29435130, 113261830, 475782181, 244510718, 95958648, 182830909, 46431536, 14781289,
    248343434, 218111747, 224461125, 517222315, 135217231, 71677129, 133616633, 258843786, 13277132,
    216580572, 22785706, 32872044, 21697829, 151776050, 171469790, 272447100, 155169595, 224456641,
    354035010, 211653065, 41423592, 447225379, 150947572, 177680895, 146869157, 260033215, 96450328,
    387540446, 40860817, 121504585, 441704094, 149664459, 2160698, 316140877, 204140523, 79523121,
    440699057, 42547396, 179428223, 407049341, 132740492, 181232840, 334412629, 27486656, 102483395,
];
