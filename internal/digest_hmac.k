namespace digest_hmac;
import std;
import .digest_sha2;
struct State { inner: digest_sha2::Sha256 = digest_sha2::Sha256 { .. }, outer: digest_sha2::Sha256 = digest_sha2::Sha256 { .. }, ready: bool = false }
inline fn hmac_diagnostic(rc: i64) -> const u8[:] { if rc == 0 { return "ok"; } if rc == 1 { return "unsupported algorithm"; } if rc == 2 { return "inactive context"; } return "tag mismatch"; }
fn init(st: State&, algorithm: const u8[:], key: const u8[:]) -> i64 {
    if algorithm != "HMAC-SHA256" { return 1; }
    var keybuf: u8[64] = [0; 64];
    if key.len > 64 { let h = digest_sha2::sha256(key); for i in 32 { keybuf[i] = h[i]; } }
    else { for c, i in key { keybuf[i & 63] = c; } }
    st = State { ready: true, .. };
    for i in 64 { keybuf[i] ^= 54; }
    digest_sha2::sha256_update(st.inner, keybuf[..]);
    for i in 64 { keybuf[i] ^= 54 ^ 92; }
    digest_sha2::sha256_update(st.outer, keybuf[..]);
    for i in 64 { keybuf[i] = 0; }
    return 0;
}
inline fn update(st: State&, data: const u8[:]) -> i64 { if !st.ready { return 2; } digest_sha2::sha256_update(st.inner, data); return 0; }
fn finish(st: State&, tag: u8[32]&) -> i64 {
    if !st.ready { return 2; }
    let h = digest_sha2::sha256_final(st.inner);
    digest_sha2::sha256_update(st.outer, h[..]);
    tag = digest_sha2::sha256_final(st.outer);
    st = State { .. }; return 0;
}
inline fn authenticate(algorithm: const u8[:], key: const u8[:], data: const u8[:], tag: u8[32]&) -> i64 {
    var st = State { .. }; let rc = init(st, algorithm, key); if rc != 0 { return rc; } update(st, data); return finish(st, tag);
}
fn verify_tag(algorithm: const u8[:], key: const u8[:], data: const u8[:], expected: const u8[:]) -> i64 {
    var tag: u8[32] = [0; 32]; let rc = authenticate(algorithm, key, data, tag); if rc != 0 { return rc; }
    if expected.len != 32 { return 3; }
    var diff: u8 = 0; for i in 32 { diff |= tag[i] ^ expected[i]; }
    return if diff == 0 { 0 } else { 3 };
}
