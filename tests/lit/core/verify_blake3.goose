// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Verification of BLAKE3 hashing, keyed MAC, KDF (derive_key), streaming, and XOF vectors.
// RUN: goose build -O2 -o %t.exe %s
// RUN: %t.exe | %FileCheck %s
// CHECK: CHECK_BLAKE3_VECTORS_OK

import std;
import crypto from "SorinS/goose-crypto@v1.0.0";
import wing from "../../..";
import goose_core from "Lemon4ksan/goose-core@v0.1.3";
import url from "Lemon4ksan/goose-url@v0.1.0";

namespace core = wing_core;

const TEST_KEY: const u8[:] = "whats the Elvish word for friend";
const TEST_CTX: const u8[:] = "BLAKE3 2019-12-27 16:29:52 test vectors context";

fn fill_pattern(len: i64, out: u8[>..]&) {
    out.clear();
    for i in len {
        out.push((i % 251) as u8);
    }
}

fn assert_digest_hex(actual: const u8[:], expected_hex: const u8[:]) {
    var got: u8[..256] = [];
    for i in actual.len {
        goose_core::format_u8_hex(actual[i], got, false);
    }
    assert(got[..] == expected_hex);
}

fn check_vector(
    input_len:      i64,
    exp_hash:       const u8[:],
    exp_keyed:      const u8[:],
    exp_derive_key: const u8[:],
) {
    var msg: u8[>..] = [];
    fill_pattern(input_len, msg);

    var key: u8[32] = [0; 32];
    for i in 32 { key[i] = TEST_KEY[i]; }

    let h = core::blake3(msg[..]);
    assert_digest_hex(h[..], exp_hash);

    let kh = core::blake3_keyed_hash(key, msg[..]);
    assert_digest_hex(kh[..], exp_keyed);

    let dk = core::blake3_derive_key(TEST_CTX, msg[..]);
    assert_digest_hex(dk[..], exp_derive_key);

    // Streaming split across arbitrary boundaries must match one-shot.
    var st = core::blake3_hasher_new();
    var off: i64 = 0;
    while off < msg.len {
        let step = min(137, msg.len - off);
        core::blake3_update(st, msg[off..off + step]);
        off += step;
    }
    let sh = core::blake3_finalize(st);
    assert_digest_hex(sh[..], exp_hash);
    core::zeroize_blake3_hasher(st);
}

fn test_official_vectors() {
    check_vector(
        0,
        "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262",
        "92b2b75604ed3c761f9d6f62392c8a9227ad0ea3f09573e783f1498a4ed60d26",
        "2cc39783c223154fea8dfb7c1b1660f2ac2dcbd1c1de8277b0b0dd39b7e50d7d",
    );
    check_vector(
        63,
        "e9bc37a594daad83be9470df7f7b3798297c3d834ce80ba85d6e207627b7db7b",
        "bb1eb5d4afa793c1ebdd9fb08def6c36d10096986ae0cfe148cd101170ce37ae",
        "b6451e30b953c206e34644c6803724e9d2725e0893039cfc49584f991f451af3",
    );
    check_vector(
        64,
        "4eed7141ea4a5cd4b788606bd23f46e212af9cacebacdc7d1f4c6dc7f2511b98",
        "ba8ced36f327700d213f120b1a207a3b8c04330528586f414d09f2f7d9ccb7e6",
        "a5c4a7053fa86b64746d4bb688d06ad1f02a18fce9afd3e818fefaa7126bf73e",
    );
    check_vector(
        65,
        "de1e5fa0be70df6d2be8fffd0e99ceaa8eb6e8c93a63f2d8d1c30ecb6b263dee",
        "c0a4edefa2d2accb9277c371ac12fcdbb52988a86edc54f0716e1591b4326e72",
        "51fd05c3c1cfbc8ed67d139ad76f5cf8236cd2acd26627a30c104dfd9d3ff8a8",
    );
    check_vector(
        1024,
        "42214739f095a406f3fc83deb889744ac00df831c10daa55189b5d121c855af7",
        "75c46f6f3d9eb4f55ecaaee480db732e6c2105546f1e675003687c31719c7ba4",
        "7356cd7720d5b66b6d0697eb3177d9f8d73a4a5c5e968896eb6a689684302706",
    );
    check_vector(
        1025,
        "d00278ae47eb27b34faecf67b4fe263f82d5412916c1ffd97c8cb7fb814b8444",
        "357dc55de0c7e382c900fd6e320acc04146be01db6a8ce7210b7189bd664ea69",
        "effaa245f065fbf82ac186839a249707c3bddf6d3fdda22d1b95a3c970379bcb",
    );
    check_vector(
        2048,
        "e776b6028c7cd22a4d0ba182a8bf62205d2ef576467e838ed6f2529b85fba24a",
        "879cf1fa2ea0e79126cb1063617a05b6ad9d0b696d0d757cf053439f60a99dd1",
        "7b2945cb4fef70885cc5d78a87bf6f6207dd901ff239201351ffac04e1088a23",
    );
    check_vector(
        2049,
        "5f4d72f40d7a5f82b15ca2b2e44b1de3c2ef86c426c95c1af0b6879522563030",
        "9f29700902f7c86e514ddc4df1e3049f258b2472b6dd5267f61bf13983b78dd5",
        "2ea477c5515cc3dd606512ee72bb3e0e758cfae7232826f35fb98ca1bcbdf273",
    );
    check_vector(
        4096,
        "015094013f57a5277b59d8475c0501042c0b642e531b0a1c8f58d2163229e969",
        "befc660aea2f1718884cd8deb9902811d332f4fc4a38cf7c7300d597a081bfc0",
        "1e0d7f3db8c414c97c6307cbda6cd27ac3b030949da8e23be1a1a924ad2f25b9",
    );
    check_vector(
        8192,
        "aae792484c8efe4f19e2ca7d371d8c467ffb10748d8a5a1ae579948f718a2a63",
        "dc9637c8845a770b4cbf76b8daec0eebf7dc2eac11498517f08d44c8fc00d58a",
        "ad01d7ae4ad059b0d33baa3c01319dcf8088094d0359e5fd45d6aeaa8b2d0c3d",
    );
}

fn test_xof_and_keyed_streaming() {
    var st = core::blake3_hasher_new();
    var xof: u8[64] = [0; 64];
    core::blake3_finalize_xof(st, xof[..]);
    assert_digest_hex(
        xof[..32],
        "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262",
    );
    assert_digest_hex(
        xof[32..64],
        "e00f03e7b69af26b7faaf09fcd333050338ddfe085b8cc869ca98b206c08243a",
    );

    var key: u8[32] = [0; 32];
    for i in 32 { key[i] = TEST_KEY[i]; }
    var ks = core::blake3_hasher_new_keyed(key);
    var msg: u8[>..] = [];
    fill_pattern(1025, msg);
    core::blake3_update(ks, msg[..500]);
    core::blake3_update(ks, msg[500..]);
    let kd = core::blake3_finalize(ks);
    assert_digest_hex(kd[..], "357dc55de0c7e382c900fd6e320acc04146be01db6a8ce7210b7189bd664ea69");
    core::zeroize_blake3_hasher(ks);
}

fn main() {
    test_official_vectors();
    test_xof_and_keyed_streaming();
    print("CHECK_BLAKE3_VECTORS_OK\n");
}
