namespace crypto_scrypt;
import std;
import .internal.crypto_pbkdf;
struct Limits { bytes: i64, calls: i64 }
inline fn scrypt_diagnostic(rc: i64) -> const u8[:] { if rc == 0 { return "ok"; } if rc == 1 { return "invalid parameters"; } if rc == 2 { return "memory limit"; } if rc == 3 { return "work limit"; } if rc == 4 { return "confirmation failed"; } return "backend failure"; }

inline fn salsa(x: u32[16]&) {
    var x0 = x[0]; var x1 = x[1]; var x2 = x[2]; var x3 = x[3];
    var x4 = x[4]; var x5 = x[5]; var x6 = x[6]; var x7 = x[7];
    var x8 = x[8]; var x9 = x[9]; var x10 = x[10]; var x11 = x[11];
    var x12 = x[12]; var x13 = x[13]; var x14 = x[14]; var x15 = x[15];
    for r in 4 {
        x4 ^= rotl(x0 + x12, 7);  x8 ^= rotl(x4 + x0, 9);   x12 ^= rotl(x8 + x4, 13);  x0 ^= rotl(x12 + x8, 18);
        x9 ^= rotl(x5 + x1, 7);   x13 ^= rotl(x9 + x5, 9);  x1 ^= rotl(x13 + x9, 13);  x5 ^= rotl(x1 + x13, 18);
        x14 ^= rotl(x10 + x6, 7); x2 ^= rotl(x14 + x10, 9); x6 ^= rotl(x2 + x14, 13);  x10 ^= rotl(x6 + x2, 18);
        x3 ^= rotl(x15 + x11, 7); x7 ^= rotl(x3 + x15, 9);  x11 ^= rotl(x7 + x3, 13);  x15 ^= rotl(x11 + x7, 18);

        x1 ^= rotl(x0 + x3, 7);   x2 ^= rotl(x1 + x0, 9);   x3 ^= rotl(x2 + x1, 13);   x0 ^= rotl(x3 + x2, 18);
        x6 ^= rotl(x5 + x4, 7);   x7 ^= rotl(x6 + x5, 9);   x4 ^= rotl(x7 + x6, 13);   x5 ^= rotl(x4 + x7, 18);
        x11 ^= rotl(x10 + x9, 7); x8 ^= rotl(x11 + x10, 9); x9 ^= rotl(x8 + x11, 13);  x10 ^= rotl(x9 + x8, 18);
        x12 ^= rotl(x15 + x14, 7); x13 ^= rotl(x12 + x15, 9); x14 ^= rotl(x13 + x12, 13); x15 ^= rotl(x14 + x13, 18);
    }
    x[0] += x0; x[1] += x1; x[2] += x2; x[3] += x3; x[4] += x4; x[5] += x5; x[6] += x6; x[7] += x7;
    x[8] += x8; x[9] += x9; x[10] += x10; x[11] += x11; x[12] += x12; x[13] += x13; x[14] += x14; x[15] += x15;
}

inline fn mix(x: u32[:], scratch: u32[:], r: i64) {
    let n = x.len;
    let last_off = n - 16;
    var v: u32[16] = [0; 16];
    if last_off >= 0 && last_off + 16 <= n {
        let tail = x[last_off..last_off + 16];
        for i in 16 { v[i] = tail[i]; }
    }
    let blocks = 2 * r;
    for j in 0..blocks {
        let off = j * 16;
        if off >= 0 && off + 16 <= n {
            let blk = x[off..off + 16];
            for i in 16 { v[i] ^= blk[i]; }
        }
        salsa(v);
        let first = 16 * ((j >> 1) + (j & 1) * r);
        if first >= 0 && first + 16 <= scratch.len {
            let dst = scratch[first..first + 16];
            for i in 16 { dst[i] = v[i]; }
        }
    }
    if scratch.len >= n {
        let src = scratch[0..n];
        for i in n { x[i] = src[i]; }
    }
}

fn romix(b: u8[:], n: i64, r: i64, v: u32[:], x: u32[:], scratch: u32[:]) {
    let size = x.len;
    if b.len >= size * 4 {
        for i in size {
            let o = i * 4;
            let sl = b[o..o + 4];
            x[i] = (sl[0] as u32) | ((sl[1] as u32) << 8) | ((sl[2] as u32) << 16) | ((sl[3] as u32) << 24);
        }
    }
    for j in n {
        let off = j * size;
        if off >= 0 && off + size <= v.len {
            let dst = v[off..off + size];
            for i in size { dst[i] = x[i]; }
        }
        mix(x, scratch, r);
    }
    for j in n {
        let off0 = size - 16;
        var low: u64 = 0; var high: u64 = 0;
        if off0 >= 0 && off0 + 2 <= size { low = x[off0] as u64; high = x[off0 + 1] as u64; }
        let index = ((low | (high << 32)) & ((n - 1) as u64)) as i64;
        let off = index * size;
        if off >= 0 && off + size <= v.len {
            let src = v[off..off + size];
            for i in size { x[i] ^= src[i]; }
        }
        mix(x, scratch, r);
    }
    if b.len >= size * 4 {
        for i in size {
            let w = x[i]; let o = i * 4;
            let sl = b[o..o + 4];
            sl[0] = (w & 255) as! u8; sl[1] = ((w >> 8) & 255) as! u8;
            sl[2] = ((w >> 16) & 255) as! u8; sl[3] = (w >> 24) as! u8;
        }
    }
}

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
    for i in p {
        let lo = 128 * r * i; let hi = lo + 128 * r;
        if lo >= 0 && hi <= b.len { romix(b[lo..hi], n, r, v[..], x[..], scratch[..]); }
    }
    let status = crypto_pbkdf::stretch_key(key, b, 1, size, out);
    for i in v.len { v[i] = 0; } for i in x.len { x[i] = 0; scratch[i] = 0; } for i in b.len { b[i] = 0; }
    return if status == 0 { 0 } else { 5 };
}

fn derive_checked(password: const u8[:], salt: const u8[:], n: i64, r: i64, p: i64, expected: const u8[:], budget: Limits, out: u8[>..]&) -> i64 {
    var temp = str(""); let rc = derive_key(password, salt, n, r, p, expected.len, budget, temp); if rc != 0 { return rc; }
    var diff: u8 = 0; for i in expected.len { if i < temp.len { diff |= temp[i] ^ expected[i]; } }
    if diff == 0 { out.append(temp); } for i in temp.len { temp[i] = 0; } return if diff == 0 { 0 } else { 4 };
}
