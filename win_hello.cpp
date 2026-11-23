#include "win_hello.h"

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <wincrypt.h>   // DPAPI: CryptProtectData / CryptUnprotectData
#include <shlobj.h>     // SHGetKnownFolderPath
#include <cstdint>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <thread>
#include <vector>

#include <winrt/Windows.Foundation.h>
#include <winrt/Windows.Security.Credentials.UI.h>

#pragma comment(lib, "Crypt32.lib")
#pragma comment(lib, "WindowsApp.lib")   // WinRT activation (UserConsentVerifier)

namespace fs = std::filesystem;
using namespace winrt::Windows::Security::Credentials::UI;

namespace {

// Run a WinRT operation on a dedicated single-threaded-apartment thread so we
// never fight the UI thread's COM apartment. The Hello prompt is modal, so
// blocking the caller on join() for the duration is fine.
template <class Fn>
bool run_winrt(Fn&& fn) {
    bool result = false;
    std::thread t([&] {
        bool inited = false;
        try {
            winrt::init_apartment(winrt::apartment_type::single_threaded);
            inited = true;
        } catch (...) {
            // Already initialized on this (fresh) thread shouldn't happen, but
            // if it does we simply proceed without owning the init.
        }
        try {
            result = fn();
        } catch (...) {
            result = false;
        }
        if (inited) {
            try { winrt::uninit_apartment(); } catch (...) {}
        }
    });
    t.join();
    return result;
}

// Stable, filesystem-safe name for a vault id (FNV-1a 64-bit, hex).
std::string id_hash(const std::string& s) {
    uint64_t h = 1469598103934665603ULL;
    for (unsigned char c : s) { h ^= c; h *= 1099511628211ULL; }
    char buf[17];
    std::snprintf(buf, sizeof(buf), "%016llx", static_cast<unsigned long long>(h));
    return buf;
}

fs::path hello_dir() {
    PWSTR local = nullptr;
    fs::path dir;
    if (SHGetKnownFolderPath(FOLDERID_LocalAppData, 0, nullptr, &local) == S_OK) {
        dir = fs::path(local) / L"PasswordDefense" / L"hello";
        CoTaskMemFree(local);
    } else {
        dir = fs::current_path() / "hello";
    }
    std::error_code ec;
    fs::create_directories(dir, ec);
    return dir;
}

fs::path secret_path(const std::string& vault_id) {
    return hello_dir() / (id_hash(vault_id) + ".bin");
}

} // namespace

namespace win_hello {

bool IsAvailable() {
    return run_winrt([] {
        auto avail = UserConsentVerifier::CheckAvailabilityAsync().get();
        return avail == UserConsentVerifierAvailability::Available;
    });
}

bool Verify(const std::wstring& message) {
    return run_winrt([&] {
        auto res = UserConsentVerifier::RequestVerificationAsync(winrt::hstring{ message }).get();
        return res == UserConsentVerificationResult::Verified;
    });
}

bool StoreSecret(const std::string& vault_id, const std::string& secret) {
    DATA_BLOB in{};
    in.pbData = reinterpret_cast<BYTE*>(const_cast<char*>(secret.data()));
    in.cbData = static_cast<DWORD>(secret.size());

    DATA_BLOB out{};
    if (!CryptProtectData(&in, L"PasswordDefense vault (Hello)", nullptr, nullptr,
                          nullptr, CRYPTPROTECT_UI_FORBIDDEN, &out)) {
        return false;
    }

    bool ok = false;
    try {
        std::ofstream f(secret_path(vault_id), std::ios::binary | std::ios::trunc);
        if (f) {
            f.write(reinterpret_cast<const char*>(out.pbData), out.cbData);
            ok = static_cast<bool>(f);
        }
    } catch (...) {
        ok = false;
    }
    if (out.pbData) LocalFree(out.pbData);
    return ok;
}

std::optional<std::string> LoadSecret(const std::string& vault_id) {
    std::vector<uint8_t> enc;
    try {
        std::ifstream f(secret_path(vault_id), std::ios::binary);
        if (!f) return std::nullopt;
        enc.assign(std::istreambuf_iterator<char>(f), std::istreambuf_iterator<char>());
    } catch (...) {
        return std::nullopt;
    }
    if (enc.empty()) return std::nullopt;

    DATA_BLOB in{};
    in.pbData = enc.data();
    in.cbData = static_cast<DWORD>(enc.size());

    DATA_BLOB out{};
    if (!CryptUnprotectData(&in, nullptr, nullptr, nullptr, nullptr,
                            CRYPTPROTECT_UI_FORBIDDEN, &out)) {
        return std::nullopt;
    }

    std::string secret(reinterpret_cast<const char*>(out.pbData), out.cbData);
    SecureZeroMemory(out.pbData, out.cbData);
    LocalFree(out.pbData);
    return secret;
}

bool HasSecret(const std::string& vault_id) {
    std::error_code ec;
    return fs::exists(secret_path(vault_id), ec);
}

void DeleteSecret(const std::string& vault_id) {
    std::error_code ec;
    fs::remove(secret_path(vault_id), ec);
}

void ClearAll() {
    std::error_code ec;
    auto dir = hello_dir();
    for (auto it = fs::directory_iterator(dir, ec); it != fs::directory_iterator(); it.increment(ec)) {
        if (ec) break;
        if (it->path().extension() == ".bin") {
            std::error_code rm;
            fs::remove(it->path(), rm);
        }
    }
}

} // namespace win_hello
