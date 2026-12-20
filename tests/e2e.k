import std;
import crypto_scrypt from "..";
fn main() {
    let want = "\x77\xd6\x57\x62\x38\x65\x7b\x20\x3b\x19\xca\x42\xc1\x8a\x04\x97\xf1\x6b\x48\x44\xe3\x07\x4a\xe8\xdf\xdf\xfa\x3f\xed\xe2\x14\x42\xfc\xd0\x06\x9d\xed\x09\x48\xf8\x32\x6a\x75\x3a\x0f\xc8\x1f\x17\xe8\xd3\xe0\xfb\x2e\x0d\x36\x28\xcf\x35\xe2\x0c\x38\xd1\x89\x06"; let budget = crypto_scrypt::Limits { bytes: 4096, calls: 100 };
    var out = str("!"); var bad = str(want); bad[63] ^= 1;
    assert(crypto_scrypt::derive_checked("", "", 16, 1, 1, bad, budget, out) == 4 && out.len == 1);
    assert(crypto_scrypt::scrypt_diagnostic(crypto_scrypt::derive_key("", "", 16, 1, 1, 64, crypto_scrypt::Limits { bytes: 4096, calls: 69 }, out)) == "work limit");
    assert(crypto_scrypt::derive_key("", "", 16, 9223372036854775807, 1, 64, budget, out) == 1);
    assert(crypto_scrypt::derive_key("", "", 4611686018427387904, 8, 1, 64, budget, out) == 2 && out.len == 1);
    assert(crypto_scrypt::derive_checked("", "", 16, 1, 1, want, budget, out) == 0 && out[1..] == want);
    var again = str(""); assert(crypto_scrypt::derive_key("password", "NaCl", 1024, 8, 2, 64, crypto_scrypt::Limits { bytes: 2097152, calls: 70000 }, again) == 0 && again[..] == "\x6d\x1a\x16\xd3\x4e\x55\x43\xff\xa9\xf6\x32\x2d\xe7\xfc\x17\xa0\xe1\xa4\x1b\x56\xe9\xb1\xd2\xa7\x48\x03\xb0\x67\xd2\x4e\x5f\x66\x96\xb6\x05\x30\x00\x9e\xdb\x8d\xd0\xd1\x2c\xa5\xc6\x0a\x38\x3d\x86\x3f\xf0\x24\x43\x7a\x89\xfb\xf2\x3f\x1b\x4c\x70\x69\xba\xcd");
    var pw65: u8[65] = [65; 65]; var salt60: u8[60] = [66; 60]; var salt56: u8[56] = [67; 56]; var o2 = str("");
    assert(crypto_scrypt::derive_key(pw65[..], salt60[..], 16, 1, 1, 32, budget, o2) == 0 && crypto_scrypt::derive_key(pw65[..], salt56[..], 16, 1, 1, 32, budget, o2) == 0);
    print("E2E OK");
}
