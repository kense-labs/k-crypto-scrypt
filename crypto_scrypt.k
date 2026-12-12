namespace crypto_scrypt;
import std;
import .internal.crypto_pbkdf;
struct Limits { bytes: i64, calls: i64 }
fn scrypt_diagnostic(rc: i64) -> const u8[:] { if rc == 0 { return "ok"; } if rc == 1 { return "invalid parameters"; } if rc == 2 { return "memory limit"; } if rc == 3 { return "work limit"; } if rc == 4 { return "confirmation failed"; } return "backend failure"; }
fn quarter(x: u32[:], a: i64, b: i64, c: i64, d: i64) {
    x[b] ^= rotl(x[a] + x[d], 7); x[c] ^= rotl(x[b] + x[a], 9);
    x[d] ^= rotl(x[c] + x[b], 13); x[a] ^= rotl(x[d] + x[c], 18);
}
fn salsa(x: u32[:]) {
    var v: u32[16] = [0; 16]; for i in 16 { v[i] = x[i]; }
    for i in 4 {
        quarter(v[..], 0, 4, 8, 12); quarter(v[..], 5, 9, 13, 1); quarter(v[..], 10, 14, 2, 6); quarter(v[..], 15, 3, 7, 11);
        quarter(v[..], 0, 1, 2, 3); quarter(v[..], 5, 6, 7, 4); quarter(v[..], 10, 11, 8, 9); quarter(v[..], 15, 12, 13, 14);
    }
    for i in 16 { x[i] += v[i]; }
}
fn mix(x: u32[:], scratch: u32[:], r: i64) {
    var v: u32[16] = [0; 16]; for i in 16 { v[i] = x[x.len - 16 + i]; }
    for j in 0..(2 * r) {
        for i in 16 { v[i] ^= x[16 * j + i]; } salsa(v[..]);
        let first = 16 * ((j / 2) + (j % 2) * r); for i in 16 { scratch[first + i] = v[i]; }
    }
    for i in x.len { x[i] = scratch[i]; }
}
fn romix(b: u8[:], n: i64, r: i64, v: u32[:], x: u32[:], scratch: u32[:]) {
    let size = x.len;
    for i in size { var word: u32 = 0; for j in 4 { word |= (b[4 * i + j] as u32) << (8 * j); } x[i] = word; }
    for j in n {
        for i in size { v[j * size + i] = x[i]; } mix(x, scratch, r);
    }
    for j in n {
        let low = x[size - 16] as u64; let high = x[size - 15] as u64;
        let index = ((low | (high << 32)) & ((n - 1) as u64)) as i64;
        for i in size { x[i] ^= v[index * size + i]; } mix(x, scratch, r);
    }
    for i in size { for j in 4 { b[i * 4 + j] = (x[i] >> (8 * j)) as! u8; } }
}
// calls counts Salsa20/8 evaluations plus HMAC evaluations. bytes counts logical buffers.
fn validate(n: i64, r: i64, p: i64, size: i64, budget: Limits) -> i64 {
    if n < 2 || (n & (n - 1)) != 0 || r < 1 || p < 1 || size < 1 || size > 137438953440 { return 1; }
    if r > 1073741823 / p || (r == 1 && n >= 65536) || (r == 2 && n >= 4294967296) || (r == 3 && n >= 281474976710656) { return 1; }
    if budget.bytes < size || (budget.bytes - size) / (128 * r) - p - 2 < n { return 2; }
    let prfs = 4 * r * p + (size + 31) / 32;
    if budget.calls < prfs || (budget.calls - prfs) / (4 * r * p) < n { return 3; }
    return 0;
}
fn derive_key(password: const u8[:], salt: const u8[:], n: i64, r: i64, p: i64, size: i64, budget: Limits, out: u8[>..]&) -> i64 {
    let rc = validate(n, r, p, size, budget); if rc != 0 { return rc; }
    var key = crypto_pbkdf::Key { .. }; crypto_pbkdf::init(key, "PBKDF2-HMAC-SHA256", password, budget.calls); defer crypto_pbkdf::release(key);
    var b = str(""); if crypto_pbkdf::stretch_key(key, salt, 1, 128 * r * p, b) != 0 { return 5; }
    var v: u32[>..] = []; var x: u32[>..] = []; var scratch: u32[>..] = [];
    v.resize(32 * r * n, 0); x.resize(32 * r, 0); scratch.resize(32 * r, 0);
    for i in p { romix(b[128 * r * i..128 * r * (i + 1)], n, r, v[..], x[..], scratch[..]); }
    let status = crypto_pbkdf::stretch_key(key, b, 1, size, out);
    for i in v.len { v[i] = 0; } for i in x.len { x[i] = 0; scratch[i] = 0; } for i in b.len { b[i] = 0; }
    return if status == 0 { 0 } else { 5 };
}
fn derive_checked(password: const u8[:], salt: const u8[:], n: i64, r: i64, p: i64, expected: const u8[:], budget: Limits, out: u8[>..]&) -> i64 {
    var temp = str(""); let rc = derive_key(password, salt, n, r, p, expected.len, budget, temp); if rc != 0 { return rc; }
    var diff: u8 = 0; for c, i in expected { diff |= temp[i] ^ c; }
    if diff == 0 { out.append(temp); } for i in temp.len { temp[i] = 0; } return if diff == 0 { 0 } else { 4 };
}
