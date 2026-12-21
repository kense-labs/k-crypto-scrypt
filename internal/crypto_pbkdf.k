namespace crypto_pbkdf;
import std;
import .digest_hmac;
struct Key { base: digest_hmac::State = digest_hmac::State { .. }, budget: i64 = 0 }
inline fn pbkdf_diagnostic(rc: i64) -> const u8[:] { if rc == 0 { return "ok"; } if rc == 1 { return "unsupported algorithm"; } if rc == 2 { return "inactive key"; } if rc == 3 { return "invalid parameters"; } if rc == 4 { return "work limit"; } return "confirmation failed"; }
fn init(key: Key&, algorithm: const u8[:], password: const u8[:], max_prfs: i64) -> i64 {
    if algorithm != "PBKDF2-HMAC-SHA256" { return 1; } if max_prfs < 1 { return 3; }
    var tmp = Key { budget: max_prfs, .. }; digest_hmac::init(tmp.base, "HMAC-SHA256", password); key = tmp; return 0;
}
inline fn release(key: Key&) { key = Key { .. }; }
fn stretch_key(key: const Key&, salt: const u8[:], rounds: i64, size: i64, out: u8[>..]&) -> i64 {
    if !key.base.ready { return 2; } if rounds < 1 || size < 1 || size > 137438953440 { return 3; }
    let blocks = (size + 31) / 32; if blocks > key.budget / rounds { return 4; }
    var start = key.base; digest_hmac::update(start, salt); var left = size;
    for i in blocks {
        var st = start;
        let idx = i + 1;
        let counter: u8[4] = [(idx >> 24) as! u8, ((idx >> 16) & 255) as! u8, ((idx >> 8) & 255) as! u8, (idx & 255) as! u8];
        digest_hmac::update(st, counter[..]); var u: u8[32] = [0; 32]; digest_hmac::finish(st, u); var sum = u;
        for j in 1..rounds { st = key.base; digest_hmac::update(st, u[..]); digest_hmac::finish(st, u); for k in 32 { sum[k] ^= u[k]; } }
        let n = if left < 32 { left } else { 32 }; out.append(sum[0..n]); left -= n;
        for j in 32 { u[j] = 0; sum[j] = 0; }
    }
    return 0;
}
fn stretch_checked(key: const Key&, salt: const u8[:], rounds: i64, expected: const u8[:], out: u8[>..]&) -> i64 {
    var temp = str(""); let rc = stretch_key(key, salt, rounds, expected.len, temp); if rc != 0 { return rc; }
    var diff: u8 = 0; for i in expected.len { if i < temp.len { diff |= expected[i] ^ temp[i]; } }
    if diff == 0 { out.append(temp); } for i in temp.len { temp[i] = 0; } return if diff == 0 { 0 } else { 5 };
}
