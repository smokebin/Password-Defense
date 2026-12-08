#pragma once
#include <string>
#include <optional>

// Windows Hello (PIN / fingerprint / face) unlock support.
//
// Verify() shows the system Hello prompt via the WinRT UserConsentVerifier.
// Secrets (the vault master password) are stored per-vault, DPAPI-encrypted to
// the current Windows user account, and loaded only after a successful Hello
// prompt. Threat model: protects a lost/stolen machine (DPAPI is user-bound and
// access is gated behind Hello), not another admin logged into the same box. A
// stronger binding (a KeyCredentialManager Hello-bound key) is possible later.
namespace win_hello {

// Is Windows Hello configured and usable on this device?
bool IsAvailable();

// Show the Hello prompt. Returns true only when the user is verified.
// NOTE: intentionally an *unowned* WinRT consent dialog. Parenting it to our
// HWND (RequestVerificationForWindowAsync) deadlocks: the broker drives the
// owner window via cross-thread messages while our UI thread is blocked waiting
// on the prompt. The caller instead drops "always on top" + AllowSetForeground
// so the dialog isn't buried. See win-hello-topmost-dialog-freeze note.
bool Verify(const std::wstring& message);

// Store `secret` for `vault_id`, DPAPI-encrypted. False on failure.
bool StoreSecret(const std::string& vault_id, const std::string& secret);

// Load the stored secret for `vault_id` (DPAPI-decrypt). Call Verify() first.
// Returns nullopt when none is stored or on failure.
std::optional<std::string> LoadSecret(const std::string& vault_id);

// Whether a secret is stored for `vault_id`.
bool HasSecret(const std::string& vault_id);

// Remove the stored secret for `vault_id`.
void DeleteSecret(const std::string& vault_id);

// Remove every stored Hello secret (on sign-out / local wipe).
void ClearAll();

} // namespace win_hello
