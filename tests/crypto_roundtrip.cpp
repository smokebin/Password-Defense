// crypto_roundtrip.cpp — standalone bulletproofing test for vault_crypto.
//
// The only unrecoverable bug in a password manager is "the vault won't
// decrypt." This exercises the real enc:: functions (no GUI, no app) and
// asserts the guarantees the vault depends on:
//   - key derivation is deterministic and salt-sensitive
//   - encrypt -> decrypt returns the exact plaintext
//   - a wrong password / key fails CLEANLY (empty), never garbage
//   - AAD binding stops a blob being swapped between credentials
//   - a single flipped byte is rejected (authentication works)
//   - the key-check lets unlock reject a wrong password on an empty vault
//   - legacy (no-AAD) blobs still round-trip for migration
//
// Build: see tests/build_crypto_test.ps1  (then run tests\crypto_roundtrip.exe)

#include "../credentials/crypto/vault_crypto.h"

#define SODIUM_STATIC
#include <sodium.h>

#include <cstdio>
#include <string>
#include <vector>

static int g_pass = 0;
static int g_fail = 0;

static void check(bool cond, const char* name) {
    if (cond) { g_pass++; std::printf("  [PASS] %s\n", name); }
    else      { g_fail++; std::printf("  [FAIL] %s\n", name); }
}

int main() {
    if (sodium_init() < 0) {
        std::printf("FATAL: sodium_init() failed\n");
        return 2;
    }

    std::printf("vault_crypto round-trip test\n");
    std::printf("============================\n");

    const std::string password = "correct horse battery staple";
    const std::string wrongPw   = "Tr0ub4dor&3";
    const std::vector<uint8_t> salt = enc::generate_salt();

    // --- key derivation -----------------------------------------------------
    std::printf("\nkey derivation\n");
    check(salt.size() == enc::SALT_SIZE, "generate_salt() returns SALT_SIZE bytes");

    std::vector<uint8_t> key  = enc::derive_master_key(password, salt);
    std::vector<uint8_t> key2 = enc::derive_master_key(password, salt);
    check(key.size() == 32, "derived key is 32 bytes");
    check(!key.empty() && key == key2, "same password + salt -> identical key (deterministic)");

    std::vector<uint8_t> saltB = enc::generate_salt();
    std::vector<uint8_t> keyB  = enc::derive_master_key(password, saltB);
    check(!keyB.empty() && keyB != key, "different salt -> different key");

    std::vector<uint8_t> keyWrong = enc::derive_master_key(wrongPw, salt);
    check(!keyWrong.empty() && keyWrong != key, "different password -> different key");

    check(enc::derive_master_key("", salt).empty(), "empty password -> empty key (rejected)");
    check(enc::derive_master_key(password, std::vector<uint8_t>(8)).empty(),
          "bad-length salt -> empty key (rejected)");

    // --- encrypt / decrypt round-trip --------------------------------------
    std::printf("\nencrypt / decrypt\n");
    const std::string uuid  = "11111111-1111-4111-8111-111111111111";
    const std::string uuid2 = "22222222-2222-4222-8222-222222222222";
    const std::string plaintext =
        "{\"username\":\"alice\",\"password\":\"p@ss w\xC3\xB6rd \xF0\x9F\x94\x90\",\"notes\":\"line1\\nline2\"}";

    std::vector<uint8_t> blob = enc::encrypt_credential(plaintext, key, uuid);
    check(!blob.empty(), "encrypt produced a non-empty blob");
    check(blob.size() == 24 + plaintext.size() + 16, "blob = nonce(24) + ciphertext + tag(16)");

    std::string out = enc::decrypt_credential(blob, key, uuid);
    check(out == plaintext, "decrypt with right key + uuid returns exact plaintext (incl. UTF-8/emoji)");

    std::vector<uint8_t> blob2 = enc::encrypt_credential(plaintext, key, uuid);
    check(blob2 != blob, "re-encrypting same text yields a different blob (random nonce)");

    // --- failure paths: must fail CLEANLY (empty string), never garbage -----
    std::printf("\nfailure paths (must return empty, never garbage)\n");
    check(enc::decrypt_credential(blob, keyWrong, uuid).empty(), "wrong key -> decrypt fails");
    check(enc::decrypt_credential(blob, key, uuid2).empty(),     "wrong uuid (AAD) -> decrypt fails (blob-swap blocked)");

    std::vector<uint8_t> corrupt = blob;
    corrupt[corrupt.size() / 2] ^= 0x01;              // flip one bit mid-ciphertext
    check(enc::decrypt_credential(corrupt, key, uuid).empty(), "flipped byte -> decrypt fails (authenticated)");

    std::vector<uint8_t> truncated(blob.begin(), blob.end() - 1);
    check(enc::decrypt_credential(truncated, key, uuid).empty(), "truncated blob -> decrypt fails");

    check(enc::decrypt_credential(std::vector<uint8_t>{}, key, uuid).empty(), "empty blob -> decrypt fails (no crash)");

    // --- empty-vault key check ---------------------------------------------
    std::printf("\nkey check (reject wrong password on an empty vault)\n");
    std::vector<uint8_t> kc = enc::make_key_check(key);
    check(!kc.empty(), "make_key_check produced a blob");
    check(enc::verify_key_check(kc, key),       "verify_key_check accepts the right key");
    check(!enc::verify_key_check(kc, keyWrong), "verify_key_check rejects a wrong key");
    check(!enc::verify_key_check(kc, keyB),     "verify_key_check rejects a differently-salted key");

    // --- legacy (no AAD) migration path ------------------------------------
    std::printf("\nlegacy (no-AAD) migration path\n");
    std::vector<uint8_t> legacyBlob = enc::encrypt_credential_legacy(plaintext, key);
    check(!legacyBlob.empty(), "legacy encrypt produced a blob");
    check(enc::decrypt_credential_legacy(legacyBlob, key) == plaintext, "legacy round-trip returns exact plaintext");
    check(enc::decrypt_credential_legacy(legacyBlob, keyWrong).empty(), "legacy wrong key -> fails");

    // --- hex helpers --------------------------------------------------------
    std::printf("\nhex helpers\n");
    std::string hex = enc::bytes_to_hex(key);
    check(hex.size() == key.size() * 2, "bytes_to_hex length is 2x input");
    check(enc::hex_to_bytes(hex) == key, "hex_to_bytes(bytes_to_hex(x)) == x");

    // --- summary ------------------------------------------------------------
    std::printf("\n============================\n");
    std::printf("%d passed, %d failed\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}
