
// application.cpp — ShellState + VaultState wiring, vault I/O, UI tick logic

#ifndef NOMINMAX
#define NOMINMAX
#endif

#include <windows.h>
#include <shlobj.h>
#include <algorithm>
#include <fstream>
#include <atomic>
#include <ctime>
#include <filesystem>
#include <string>
#include <thread>
#include <mutex>
#include <vector>
#include <map>
#include <unordered_map>
#include <unordered_set>

#include "GUI.h"        // your ImGui/D3D bootstrap
#include "UI.h"         // Shell + Accordion
#include "ui_internal.h"
#include "credentials/credential.h"      // Credential struct
#include "credentials/vault_db.h"
#include "credentials/credential_ops.h"
#include "credentials/twofa_ops.h"
#include "credentials/crypto/vault_crypto.h"
#include <sodium.h>
#include "third_party/json.hpp"
#include "credentials/transfer/pwm_file.h"
#include "credentials/transfer/kdbx_export.h"
#include "tools/utility.h"
#include "tools/totp.h"
#include "tools/save.h"          // Config persistence
#include "win_hello.h"           // Windows Hello unlock
#include "app_internal.h"     // Shared declarations for split TUs
#include "theme_colors.h"
#include "bridge/bridge_server.h"
#include "bridge/bridge_registration.h"

// This TU assumes offline semantics (e.g. trash purge ignores sync state). The
// sync build must not compile it as-is; see purge_trash_older_than in vault_db.h.
#ifndef PD_OFFLINE_BUILD
#error "application.cpp is offline-only: define PD_OFFLINE_BUILD (set in program.vcxproj)"
#endif

// serialize_creds_json / deserialize_creds_json moved to app_import_export.cpp

// VirtualLock pins the buffer in physical RAM so it can't be paged to the swap file.
static void secure_lock(void* ptr, size_t len)
{
    if (ptr && len > 0)
        VirtualLock(ptr, len);
}

// Allow paging again — call before zeroing + freeing.
static void secure_unlock(void* ptr, size_t len)
{
    if (ptr && len > 0)
        VirtualUnlock(ptr, len);
}

static void lock_key(std::vector<uint8_t>& key)
{
    if (!key.empty())
        secure_lock(key.data(), key.size());
}

static void unlock_and_zero_key(std::vector<uint8_t>& key)
{
    if (!key.empty())
    {
        secure_unlock(key.data(), key.size());
        sodium_memzero(key.data(), key.size());
    }
    key.clear();
}

static void lock_string(std::string& s)
{
    if (!s.empty())
        secure_lock(s.data(), s.size());
}

static void unlock_and_zero_string(std::string& s)
{
    if (!s.empty())
    {
        secure_unlock(s.data(), s.size());
        sodium_memzero(s.data(), s.size());
    }
    s.clear();
}

static void secure_clear_credential(Credential& c)
{
    sodium_memzero(c.password.data(), c.password.size());
    sodium_memzero(c.user.data(), c.user.size());
    sodium_memzero(c.email.data(), c.email.size());
    sodium_memzero(c.notes.data(), c.notes.size());
    sodium_memzero(c.totp_secret.data(), c.totp_secret.size());
    sodium_memzero(c.card_number.data(), c.card_number.size());
    sodium_memzero(c.card_cvv.data(), c.card_cvv.size());
    sodium_memzero(c.card_expiry.data(), c.card_expiry.size());
    sodium_memzero(c.cardholder_name.data(), c.cardholder_name.size());
    sodium_memzero(c.card_address.data(), c.card_address.size());
    sodium_memzero(c.card_city.data(), c.card_city.size());
    sodium_memzero(c.card_postal_code.data(), c.card_postal_code.size());
    sodium_memzero(c.id_number.data(), c.id_number.size());
    sodium_memzero(c.phone.data(), c.phone.size());
    sodium_memzero(c.address.data(), c.address.size());
    sodium_memzero(c.date_of_birth.data(), c.date_of_birth.size());
    for (auto& h : c.password_history)
        sodium_memzero(h.password.data(), h.password.size());
}

static void secure_clear_credentials(std::vector<Credential>& creds)
{
    for (auto& c : creds)
        secure_clear_credential(c);
    creds.clear();
}

static void secure_clear_undo_stack(std::vector<std::string>& stack)
{
    for (auto& s : stack)
        sodium_memzero(s.data(), s.size());
    stack.clear();
}


struct VaultState
{
    bool        unlocked = false;
    bool        tofa_pending = false;  // 2FA verification pending after password success
    bool        add_pin = false;
    bool        add_fav = false;
    bool        add_open = false;
    bool        status_is_error = false;
    bool        dirty = false;    // Real dirty system (cached)

    bool add_show_password = false;

    // Edit form state
    bool        edit_open = false;
    bool        edit_pin = false;
    bool        edit_fav = false;
    bool        edit_show_password = false;
    int         edit_id = -1;  // ID of Credential being edited

    uint32_t saved_hash = 0;
    uint32_t current_hash = 0;
    uint32_t last_groups_hash = 0;  // Per-vault group rebuild tracking

    std::string vault_path;              // .db file path

    // External-change (sync) detection: on-disk file stamp captured after load/save
    std::filesystem::file_time_type last_disk_mtime{};
    uintmax_t   last_disk_size = 0;

    std::vector<uint8_t> master_key;     // Derived key (kept in memory while unlocked)
    std::string session_password;        // Password (kept for restore operations)
    std::string add_password_buf{};
    std::string edit_password_buf{};
    std::string status_msg;

    std::vector<std::string> undo_stack;
    std::vector<Credential> creds;
    std::unordered_map<std::string, Credential> saved_snapshot; // keyed by uuid

    // Explicit record of saved rows the user removed from memory this session
    // without a DB action (undo of an add). Save hard-deletes ONLY these; any
    // other live row missing from memory (undecryptable, unparseable, newer
    // schema, added by another device) is left untouched.
    std::unordered_set<std::string> user_removed_uuids;

    // Rows the user permanently deleted from Trash this session. Kept for the whole
    // session (not reset on reload) so undo can never write one back.
    std::unordered_set<std::string> purged_uuids;

    // Live rows on disk that didn't make it into memory at load (decrypt/parse failed).
    int unreadable_count = 0;

    // Trashed rows that don't decrypt/parse with this key. Empty Trash and the
    // retention purge both skip them, so they'd otherwise be invisible forever.
    int unreadable_trash_count = 0;

    // Replace creds with a fresh view of the DB. Resets the removal record, since
    // memory and disk now agree.
    void set_creds_from_db(std::vector<Credential> c)
    {
        creds = std::move(c);
        user_removed_uuids.clear();
        unreadable_count = (std::max)(0, vault_db::count_credentials() - (int)creds.size());
        unreadable_trash_count = cred_ops::count_unreadable_trashed(master_key);
    }

    Credential  add_buf{};
    Credential  edit_buf{};

    helpers::GenOptions add_gen_opt; // optional (if you want persistent toggles)
    helpers::GenOptions edit_gen_opt;

    void init_defaults_once()
    {
        static bool inited = false;
        if (inited) return;
        inited = true;

        add_gen_opt.length = 30;
        add_gen_opt.use_upper = true;
        add_gen_opt.use_lower = true;
        add_gen_opt.use_digit = true;
        add_gen_opt.use_symbol = true;
        add_gen_opt.avoid_ambiguous = false;

        edit_gen_opt.length = 30;
        edit_gen_opt.use_upper = true;
        edit_gen_opt.use_lower = true;
        edit_gen_opt.use_digit = true;
        edit_gen_opt.use_symbol = true;
        edit_gen_opt.avoid_ambiguous = false;
    }

    void set_status(const std::string& msg, bool is_err)
    {
        status_msg = msg;
        status_is_error = is_err;
    }

    void clear_status()
    {
        status_msg.clear();
        status_is_error = false;
    }

    bool is_dirty() const
    {
        return unlocked && dirty;
    }

    void push_undo()
    {
        undo_stack.push_back(serialize_creds_json(creds));
        // cap at 128; zero the evicted entry before erasing
        if (undo_stack.size() > 128)
        {
            sodium_memzero(undo_stack.front().data(), undo_stack.front().size());
            undo_stack.erase(undo_stack.begin());
        }
    }

    void apply_snapshot_json(const std::string& json)
    {
        creds = deserialize_creds_json(json);
    }

    void clear_sensitive()
    {
        unlock_and_zero_key(master_key);
        unlock_and_zero_string(session_password);

        for (auto& [uuid, c] : saved_snapshot)
            secure_clear_credential(c);
        saved_snapshot.clear();

        user_removed_uuids.clear();
        purged_uuids.clear();
        unreadable_count = 0;
        unreadable_trash_count = 0;

        unlocked = false;
        tofa_pending = false;
    }

    void reset_add_form()
    {
        add_buf = Credential{};
        add_password_buf.clear();
        add_pin = false;
        add_fav = false;
        add_show_password = false;
    }

    void reset_edit_form()
    {
        edit_buf = Credential{};
        edit_password_buf.clear();
        edit_pin = false;
        edit_fav = false;
        edit_show_password = false;
        edit_id = -1;
    }

    void begin_edit(const Credential& c, const std::string& password)
    {
        edit_buf = c;
        edit_password_buf = password;
        edit_pin = c.is_pinned;
        edit_fav = c.is_favorite;
        edit_show_password = false;
        edit_id = c.id;
        edit_open = true;
    }
};

struct CredentialModal
{
    enum class Mode { Closed, Add, Edit };
    Mode mode = Mode::Closed;

    // Shared form state
    Credential buf{};
    std::string password_buf{};
    std::string totp_secret_buf{};
    bool totp_nonstandard = false;   // set when a pasted otpauth:// has 8-digit/SHA-256/60s params
    std::string tag_input_buf{};
    bool show_password = false;
    bool is_pinned = false;
    bool is_favorite = false;
    bool is_timed = false;
    int  duration_idx = 4;        // default: 24 hours
    int  expiry_action_idx = 0;   // default: auto-trash
    helpers::GenOptions gen_opt{ 30, true, true, true, true, false };

    CredType selected_type = CredType::Password;

    // Edit-specific
    int edit_id = -1;

    bool IsOpen() const { return mode != Mode::Closed; }
    bool IsAdd()  const { return mode == Mode::Add; }
    bool IsEdit() const { return mode == Mode::Edit; }

    void OpenAdd()
    {
        mode = Mode::Add;
        buf = Credential{};
        password_buf.clear();
        totp_secret_buf.clear();
        totp_nonstandard = false;
        tag_input_buf.clear();
        show_password = false;
        is_pinned = false;
        is_favorite = false;
        is_timed = false;
        duration_idx = 4;
        expiry_action_idx = 0;
        selected_type = CredType::Password;
        edit_id = -1;
        // gen_opt kept persistent across opens
    }

    void OpenEdit(const Credential& c, const std::string& pw)
    {
        mode = Mode::Edit;
        buf = c;
        buf.card_number   = ui::FormatWithPattern(ui::StripNonDigits(c.card_number),   "#### #### #### ####");
        buf.card_expiry   = ui::FormatWithPattern(ui::StripNonDigits(c.card_expiry),   "## / ##");
        buf.date_of_birth = ui::FormatWithPattern(ui::StripNonDigits(c.date_of_birth), "## / ## / ####");
        buf.expiry_date   = ui::FormatWithPattern(ui::StripNonDigits(c.expiry_date),   "## / ## / ####");
        buf.phone         = ui::FormatWithPattern(ui::StripNonDigits(c.phone),         "(###) ###-####");
        password_buf = pw;
        totp_secret_buf = c.totp_secret;
        totp_nonstandard = false;   // stored secret is bare base32; standardness unknown
        tag_input_buf.clear();
        show_password = false;
        is_pinned = c.is_pinned;
        is_favorite = c.is_favorite;
        is_timed = (c.expires_at_ms > 0);
        duration_idx = 4;  // default to 24h when editing
        expiry_action_idx = c.expiry_action;
        selected_type = c.type;
        edit_id = c.id;
    }

    void Close()
    {
        mode = Mode::Closed;
    }

    void Reset()
    {
        mode = Mode::Closed;
        buf = Credential{};
        password_buf.clear();
        totp_secret_buf.clear();
        totp_nonstandard = false;
        tag_input_buf.clear();
        show_password = false;
        is_pinned = false;
        is_favorite = false;
        is_timed = false;
        duration_idx = 4;
        expiry_action_idx = 0;
        selected_type = CredType::Password;
        edit_id = -1;
    }
};

static CredentialModal g_cred_modal;



struct AutoSaveController
{
    bool enabled = true;

    double last_change_time = 0.0;
    double last_interaction_time = 0.0;
    double last_save_time = 0.0;

    bool suspended = false;
};

static AutoSaveController g_autosave;
static bool g_backups_dirty = true;
static VaultState g_vault;
static ui::ShellState g_shell;

static std::string new_db_path();
static std::vector<std::string> list_vaults_next_to_exe();

struct VaultTab
{
    std::string label;   // filename-ish label for the tab
    VaultState  vault;   // path, unlocked, creds, status
    uint32_t    tab_id = 0;  // unique ID for this tab (never changes, even if path is empty)
};

static std::vector<VaultTab> g_tabs;
static int g_active_tab = 0;
static uint32_t g_next_tab_id = 1;  // counter for unique tab IDs

static VaultTab& ActiveTab()
{
    if (g_tabs.empty())
    {
        g_tabs.push_back({});
        g_tabs[0].label = "Vault";
        g_tabs[0].vault.vault_path = new_db_path();
        g_tabs[0].tab_id = g_next_tab_id++;
        g_active_tab = 0;
    }
    g_active_tab = ImClamp(g_active_tab, 0, (int)g_tabs.size() - 1);
    return g_tabs[g_active_tab];
}

static VaultState& ActiveVault() { return ActiveTab().vault; }

// UI layer needs the master key when setting up 2FA.
std::vector<uint8_t> Get2FAMasterKey()
{
    return ActiveVault().master_key;
}

const std::vector<Credential>& GetActiveVaultCreds()
{
    return ActiveVault().creds;
}

// Settings (Session Security card) enrolls Windows Hello, which needs the active
// vault's path + plaintext master password while it's unlocked.
std::string GetActiveVaultPath() { return ActiveVault().vault_path; }
const std::string& GetActiveVaultSessionPassword() { return ActiveVault().session_password; }

static uint32_t GetVaultKey(const VaultTab& tab)
{
    // prefer path-based key so identity survives tab reorder; fall back to stable tab_id
    if (!tab.vault.vault_path.empty())
        return helpers::fnv1a_32(tab.vault.vault_path.c_str());
    return tab.tab_id;
}

static uint32_t GetActiveVaultKey()
{
    return GetVaultKey(ActiveTab());
}

#include <winhttp.h>
#pragma comment(lib, "winhttp.lib")

struct HttpResponse { bool success = false; int status_code = 0; std::string body; std::string error; };

static HttpResponse win_http_request(const char* method, const char* host, int port, bool https, const std::string& path)
{
    HttpResponse r;
    HINTERNET hSession = WinHttpOpen(L"PasswordDefense/1.0", WINHTTP_ACCESS_TYPE_DEFAULT_PROXY, nullptr, nullptr, 0);
    if (!hSession) { r.error = "WinHttpOpen failed"; return r; }

    std::wstring wHost(host, host + strlen(host));
    HINTERNET hConnect = WinHttpConnect(hSession, wHost.c_str(), (INTERNET_PORT)port, 0);
    if (!hConnect) { WinHttpCloseHandle(hSession); r.error = "WinHttpConnect failed"; return r; }

    std::wstring wPath(path.begin(), path.end());
    std::wstring wMethod(method, method + strlen(method));
    DWORD flags = https ? WINHTTP_FLAG_SECURE : 0;
    HINTERNET hRequest = WinHttpOpenRequest(hConnect, wMethod.c_str(), wPath.c_str(), nullptr, WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES, flags);
    if (!hRequest) { WinHttpCloseHandle(hConnect); WinHttpCloseHandle(hSession); r.error = "WinHttpOpenRequest failed"; return r; }

    if (!WinHttpSendRequest(hRequest, WINHTTP_NO_ADDITIONAL_HEADERS, 0, WINHTTP_NO_REQUEST_DATA, 0, 0, 0) ||
        !WinHttpReceiveResponse(hRequest, nullptr)) {
        r.error = "Request failed"; WinHttpCloseHandle(hRequest); WinHttpCloseHandle(hConnect); WinHttpCloseHandle(hSession); return r;
    }

    DWORD statusCode = 0, sz = sizeof(statusCode);
    WinHttpQueryHeaders(hRequest, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER, nullptr, &statusCode, &sz, nullptr);
    r.status_code = (int)statusCode;

    DWORD bytesRead = 0;
    char buf[4096];
    while (WinHttpReadData(hRequest, buf, sizeof(buf), &bytesRead) && bytesRead > 0) {
        r.body.append(buf, bytesRead);
        bytesRead = 0;
    }

    r.success = true;
    WinHttpCloseHandle(hRequest); WinHttpCloseHandle(hConnect); WinHttpCloseHandle(hSession);
    return r;
}

// HIBP k-anonymity breach check — runs on a background thread.
static void CheckBreachedPasswords(ui::ShellState& shell, const std::vector<Credential>& creds)
{
    std::unordered_map<std::string, std::vector<int>> pw_to_ids;
    for (const auto& c : creds) {
        if (!c.is_deleted() && c.type == CredType::Password && !c.password.empty())
            pw_to_ids[c.password].push_back(c.id);
    }

    shell.sec_breach_checking = true;
    shell.sec_breach_checked  = 0;
    shell.sec_breach_total    = (int)pw_to_ids.size();
    shell.sec_breach_error.clear();

    std::thread([&shell, pw_map = std::move(pw_to_ids)]() {
        std::unordered_set<int> exposed_ids;
        int exposed_count = 0;
        int checked = 0;
        std::string error;  // accumulate locally; written to shell atomically at end

        for (const auto& [pw, ids] : pw_map) {
            uint8_t digest[20];
            totp::sha1_digest((const uint8_t*)pw.data(), pw.size(), digest);

            char hex[41];
            for (int i = 0; i < 20; i++)
                snprintf(hex + i * 2, 3, "%02X", digest[i]);
            hex[40] = '\0';

            std::string prefix(hex, 5);
            std::string suffix(hex + 5);

            std::string path = "/range/" + prefix;
            auto resp = win_http_request("GET", "api.pwnedpasswords.com", 443, true, path);

            if (resp.success && resp.status_code == 200) {
                // each line is "SUFFIX:COUNT\r\n"
                size_t pos = 0;
                while (pos < resp.body.size()) {
                    size_t eol = resp.body.find('\n', pos);
                    if (eol == std::string::npos) eol = resp.body.size();
                    std::string line = resp.body.substr(pos, eol - pos);
                    if (!line.empty() && line.back() == '\r') line.pop_back();

                    size_t colon = line.find(':');
                    if (colon != std::string::npos) {
                        std::string line_suffix = line.substr(0, colon);
                        if (line_suffix == suffix) {
                            for (int id : ids) exposed_ids.insert(id);
                            exposed_count += (int)ids.size();
                            break;
                        }
                    }
                    pos = eol + 1;
                }
            } else {
                error = resp.error.empty()
                    ? "HIBP API returned " + std::to_string(resp.status_code)
                    : resp.error;
                break;
            }

            checked++;
            shell.sec_breach_checked = checked;

            Sleep(1500);  // HIBP free tier: ~1 req/s
        }

        // staging fields are only written here; UI thread promotes them on sec_breach_done
        shell.sec_exposed_ids_staging   = std::move(exposed_ids);
        shell.sec_exposed_count_staging = exposed_count;
        shell.sec_breach_error_staging  = std::move(error);
        shell.sec_breach_done.store(true, std::memory_order_release);
        shell.sec_breach_checking.store(false, std::memory_order_release);
    }).detach();
}

static void PushScreen(ui::ShellState& shell, ui::Screen next)
{
    if (shell.active_screen == next)
        return;
    shell.screen_stack.push_back(shell.active_screen);
    shell.active_screen = next;
}

static void PopScreen(ui::ShellState& shell)
{
    if (shell.screen_stack.empty())
        return;
    shell.active_screen = shell.screen_stack.back();
    shell.screen_stack.pop_back();
}

static void ResetScreen(ui::ShellState& shell, ui::Screen next)
{
    shell.screen_stack.clear();
    shell.active_screen = next;
}


// folder containing the exe, read as UTF-16 (GetModuleFileNameA mangles non-ASCII)
static std::filesystem::path exe_dir_path()
{
    wchar_t buf[32768];
    const DWORD n = GetModuleFileNameW(NULL, buf, (DWORD)(sizeof(buf) / sizeof(buf[0])));
    return std::filesystem::path(std::wstring(buf, n)).parent_path();
}

static std::string new_db_path()
{
    const std::filesystem::path exe_parent_path = exe_dir_path();

    const std::string prefix = "vault-";

    // next index = highest existing vault-<N>.db + 1. The old "count the files" scheme
    // returned an existing name after a deletion (vault-0 gone, vault-1 present ->
    // "vault-1.db"), and create would then clobber that vault's salt.
    int next = 0;
    std::error_code ec;
    for (std::filesystem::directory_iterator it(exe_parent_path, ec), end; !ec && it != end; it.increment(ec))
    {
        std::error_code fe;
        if (!it->is_regular_file(fe)) continue;
        const std::string name = helpers::PathToU8(it->path().filename());
        if (name.rfind(prefix, 0) != 0 || it->path().extension() != ".db") continue;

        const std::string mid = name.substr(prefix.size(), name.size() - prefix.size() - 3);
        if (mid.empty() || mid.size() > 6) continue;
        if (!std::all_of(mid.begin(), mid.end(), [](char ch) { return ch >= '0' && ch <= '9'; })) continue;
        next = (std::max)(next, std::stoi(mid) + 1);
    }

    // belt and braces: never hand out a name that's taken, including stale sidecars
    auto taken = [&](int n) {
        const std::string p = helpers::PathToU8(exe_parent_path / (prefix + std::to_string(n) + ".db"));
        std::error_code e;
        return std::filesystem::exists(helpers::U8Path(p), e)
            || std::filesystem::exists(helpers::U8Path(p + "-wal"), e)
            || std::filesystem::exists(helpers::U8Path(p + "-shm"), e);
    };
    while (taken(next)) ++next;

    return helpers::PathToU8(exe_parent_path / (prefix + std::to_string(next) + ".db"));
}

static std::vector<std::string> list_vaults_next_to_exe()
{
    std::vector<std::string> vaults;

    const std::filesystem::path exe_parent_path = exe_dir_path();

    try
    {
        for (const auto& entry : std::filesystem::directory_iterator(exe_parent_path))
        {
            if (!entry.is_regular_file()) continue;
            if (entry.path().extension() == ".db")
            {
                vaults.push_back(helpers::PathToU8(entry.path()));
            }
        }
    }
    catch (...)
    {
        // directory_iterator can throw on permission errors — just return empty
    }

    std::sort(vaults.begin(), vaults.end());

    return vaults;
}

// Lowercase + forward-slash normalisation for case/slash-insensitive dedup.
static std::string norm_vault_path(const std::string& p)
{
    std::string s = p;
    for (char& c : s) {
        if (c == '/') c = '\\';
        if (c >= 'A' && c <= 'Z') c = char(c + 32);
    }
    return s;
}

// Friendly group label for the vault picker. Returns BESIDE APP, a known
// sync-provider name, or the raw parent path as fallback.
static std::string vault_group_label(const std::string& vault_path,
                                     const std::filesystem::path& exe_dir)
{
    namespace fs = std::filesystem;
    fs::path p = helpers::U8Path(vault_path);
    fs::path parent = p.parent_path();

    // equivalent() handles symlinks/relative paths; string fallback for missing files
    std::error_code ec;
    if (fs::exists(parent, ec) && fs::exists(exe_dir, ec) &&
        fs::equivalent(parent, exe_dir, ec))
        return "BESIDE APP";
    if (norm_vault_path(helpers::PathToU8(parent)) == norm_vault_path(helpers::PathToU8(exe_dir)))
        return "BESIDE APP";

    // known providers first — Dropbox\Backup\ → DROPBOX, not BACKUP
    for (const auto& comp : parent)
    {
        std::string c = helpers::PathToU8(comp);
        std::string low; low.reserve(c.size());
        for (char ch : c) low += char((ch >= 'A' && ch <= 'Z') ? ch + 32 : ch);

        if (low == "dropbox")                                       return "DROPBOX";
        if (low.rfind("onedrive", 0) == 0)                          return "ONEDRIVE";
        if (low == "google drive" || low == "googledrive" ||
            low == "my drive")                                      return "GOOGLE DRIVE";
        if (low.rfind("icloud", 0) == 0)                            return "ICLOUD";
        if (low == "box" || low == "box sync")                      return "BOX";
        if (low == "mega" || low == "megasync")                     return "MEGA";
        if (low == "pcloud" || low == "pcloud drive")               return "PCLOUD";
        if (low == "sync")                                          return "SYNC";
    }

    // generic-drive heuristics — second pass so known providers win
    for (const auto& comp : parent)
    {
        std::string c = helpers::PathToU8(comp);
        std::string low; low.reserve(c.size());
        for (char ch : c) low += char((ch >= 'A' && ch <= 'Z') ? ch + 32 : ch);

        if (low.find("usb")      != std::string::npos)              return "USB DRIVE";
        if (low.find("external") != std::string::npos)              return "EXTERNAL";
        if (low.find("backup")   != std::string::npos)              return "BACKUP";
        if (low == "vault" || low == "vaults")                      return "VAULTS";
    }

    return helpers::PathToU8(parent);
}

static int vault_group_priority(const std::string& label)
{
    if (label == "BESIDE APP")    return 0;
    if (label == "DROPBOX")       return 1;
    if (label == "ONEDRIVE")      return 2;
    if (label == "GOOGLE DRIVE")  return 3;
    if (label == "ICLOUD")        return 4;
    if (label == "BOX")           return 5;
    if (label == "MEGA")          return 6;
    if (label == "PCLOUD")        return 7;
    if (label == "SYNC")          return 8;
    if (label == "USB DRIVE")     return 50;
    if (label == "EXTERNAL")      return 51;
    if (label == "BACKUP")        return 52;
    if (label == "VAULTS")        return 53;
    return 100;  // raw-path fallback, sorted alphabetically
}

// Sub-path hint shown beside the filename: everything after the matched
// provider component (e.g. Dropbox\Shared\Family). Empty for BESIDE APP,
// single-level vaults, and raw-path fallback groups.
static std::string vault_path_hint(const std::string& vault_path,
                                   const std::filesystem::path& exe_dir,
                                   const std::string& group_label)
{
    namespace fs = std::filesystem;
    fs::path p = helpers::U8Path(vault_path);
    fs::path parent = p.parent_path();

    if (group_label == "BESIDE APP") return "";

    if (norm_vault_path(group_label) == norm_vault_path(helpers::PathToU8(parent))) return "";

    auto matches = [](const std::string& low, const std::string& lbl) -> bool {
        if (lbl == "DROPBOX")      return low == "dropbox";
        if (lbl == "ONEDRIVE")     return low.rfind("onedrive", 0) == 0;
        if (lbl == "GOOGLE DRIVE") return low == "google drive" || low == "googledrive" || low == "my drive";
        if (lbl == "ICLOUD")       return low.rfind("icloud", 0) == 0;
        if (lbl == "BOX")          return low == "box" || low == "box sync";
        if (lbl == "MEGA")         return low == "mega" || low == "megasync";
        if (lbl == "PCLOUD")       return low == "pcloud" || low == "pcloud drive";
        if (lbl == "SYNC")         return low == "sync";
        if (lbl == "USB DRIVE")    return low.find("usb")      != std::string::npos;
        if (lbl == "EXTERNAL")     return low.find("external") != std::string::npos;
        if (lbl == "BACKUP")       return low.find("backup")   != std::string::npos;
        if (lbl == "VAULTS")       return low == "vault" || low == "vaults";
        return false;
    };

    std::vector<std::string> components;
    for (const auto& c : parent) components.push_back(helpers::PathToU8(c));

    int match_idx = -1;
    for (int i = 0; i < (int)components.size(); ++i)
    {
        std::string low; low.reserve(components[i].size());
        for (char ch : components[i]) low += char((ch >= 'A' && ch <= 'Z') ? ch + 32 : ch);
        if (matches(low, group_label)) { match_idx = i; break; }
    }

    if (match_idx < 0 || match_idx + 1 >= (int)components.size()) return "";

    std::string hint;
    for (int i = match_idx + 1; i < (int)components.size(); ++i)
    {
        if (!hint.empty()) hint += "\\";
        hint += components[i];
    }

    constexpr size_t kMaxHintLen = 28;
    if (hint.size() > kMaxHintLen)
    {
        size_t cut = hint.size() - (kMaxHintLen - 1);
        while (cut < hint.size() && ((unsigned char)hint[cut] & 0xC0) == 0x80) ++cut;  // UTF-8 boundary
        hint = "…" + hint.substr(cut);
    }
    return hint;
}

// Combines exe-dir scan with remembered recent/external vaults, deduped.
// Missing recent entries are kept so the user can remove them.
static std::vector<std::string> build_vault_list()
{
    std::vector<std::string> out = list_vaults_next_to_exe();

    std::unordered_set<std::string> seen;
    for (const auto& p : out) seen.insert(norm_vault_path(p));

    for (const auto& p : cfg::get_recent_vaults())
        if (seen.insert(norm_vault_path(p)).second)
            out.push_back(p);

    return out;
}

static std::string BasenameNoExt(const std::string& path)
{
    size_t slash = path.find_last_of("\\/");
    std::string name = (slash == std::string::npos) ? path : path.substr(slash + 1);

    size_t dot = name.find_last_of('.');
    if (dot != std::string::npos) name = name.substr(0, dot);
    if (name.empty()) name = "Vault";
    return name;
}

static void CreatePreOpBackup(const VaultState& v, const char* tag)
{
    if (v.vault_path.empty()) return;
    if (!cfg::get_auto_backup()) return;
    if (tag && strcmp(tag, "EXPIRY") == 0) return;

    std::string dir = helpers::GetDefaultBackupDir();

    helpers::create_directories(dir);

    std::string base = BasenameNoExt(v.vault_path);
    std::string ts = helpers::now_iso8601_local();
    helpers::SanitizeFilename(ts);

    std::string dst =
        dir + "\\" + base + "_PRE-" + tag + "_" + ts + ".lbdb";

    helpers::CopyFileAtomic(v.vault_path, dst);
    helpers::EnforceBackupRetentionForVault(v.vault_path, (size_t)cfg::get_backup_keep_count());
    g_backups_dirty = true;
}

static void SyncShellTabsFromVaultTabs()
{
    g_shell.db_labels.clear();
    g_shell.db_labels.reserve(g_tabs.size());

    for (auto& t : g_tabs)
        g_shell.db_labels.push_back(t.label.empty() ? "Vault" : t.label);

    g_shell.active_db = ImClamp(g_active_tab, 0, (int)g_shell.db_labels.size() - 1);
}

static void ApplyShellActiveTab()
{
    g_active_tab = ImClamp(g_shell.active_db, 0, (int)g_tabs.size() - 1);
}

static int FindTabByPath(const std::string& path)
{
    for (int i = 0; i < (int)g_tabs.size(); ++i)
        if (g_tabs[i].vault.vault_path == path)
            return i;
    return -1;
}

static void HandleOpenDB()
{
    std::string path = PickOpenFilePath_DB();
    if (path.empty()) return;
    cfg::add_recent_vault(path);

    int existing = FindTabByPath(path);
    if (existing != -1)
    {
        g_active_tab = existing;
        return;
    }

    VaultTab t{};
    t.vault.vault_path = path;
    t.vault.unlocked = false;
    t.label = BasenameNoExt(path);
    t.tab_id = g_next_tab_id++;

    g_tabs.push_back(std::move(t));
    g_active_tab = (int)g_tabs.size() - 1;

}

static void HandleNewDB()
{
    std::string path = PickSaveFilePath_DB();
    if (path.empty()) return;

    // Never overwrite: an existing vault is offered as "open instead", anything else
    // is refused. (The save dialog no longer has an overwrite prompt.)
    {
        std::error_code ec;
        if (std::filesystem::exists(helpers::U8Path(path), ec))
        {
            if (!vault_db::looks_like_vault(path))
            {
                ui::ShowToast("A file that isn't a vault already exists there", ui::ToastType::Error);
                return;
            }
            if (MessageBoxA(GetActiveWindow(), "A vault already exists there.\n\nOpen it instead?",
                            "Password Defense", MB_YESNO | MB_ICONQUESTION) != IDYES)
                return;
        }
    }

    cfg::add_recent_vault(path);

    int existing = FindTabByPath(path);
    if (existing != -1)
    {
        g_active_tab = existing;
        return;
    }

    VaultTab t{};
    t.vault.vault_path = path;
    t.vault.unlocked = false;
    t.label = BasenameNoExt(path);
    t.tab_id = g_next_tab_id++;

    g_tabs.push_back(std::move(t));
    g_active_tab = (int)g_tabs.size() - 1;

}

static uint32_t HashGroupsOnly(const std::vector<Credential>& creds)
{
    uint32_t h = 2166136261u;
    for (auto& c : creds)
    {
        for (char ch : c.group) { h ^= (uint8_t)ch; h *= 16777619u; }
        h ^= 0x9E; h *= 16777619u;
    }
    return h ? h : 1u;
}

static uint32_t HashCredsNow(const std::vector<Credential>& creds)
{
    std::string json = serialize_creds_json(creds);
    return helpers::fnv1a_32(json.c_str());
}

static void VaultRecomputeDirty(VaultState& v)
{
    v.current_hash = HashCredsNow(v.creds);
    v.dirty = (v.current_hash != v.saved_hash);
}

static void VaultMarkSaved(VaultState& v)
{
    v.saved_hash = HashCredsNow(v.creds);
    v.current_hash = v.saved_hash;
    v.dirty = false;

    v.saved_snapshot.clear();  // rebuilt for per-row change highlighting
    for (const auto& c : v.creds)
    {
        if (!c.uuid.empty())
            v.saved_snapshot[c.uuid] = c;
    }
}

static void VaultMarkChanged(VaultState& v, const char* preTagForBackup)
{
    // first edit after a clean save — snapshot before anything is changed
    // Expiry moves creds to trash without snapshotting the expiring secrets to a backup file
    if (!v.dirty && v.unlocked && !v.vault_path.empty())
    {
        if (!preTagForBackup || strcmp(preTagForBackup, "EXPIRY") != 0)
            CreatePreOpBackup(v, preTagForBackup ? preTagForBackup : "EDIT");
    }

    VaultRecomputeDirty(v);

    g_autosave.last_change_time = ImGui::GetTime();
}


static void rebuild_groups(ui::ShellState& s, const std::vector<Credential>& creds)
{
    std::unordered_set<std::string> uniq;
    uniq.reserve(creds.size());

    for (const auto& c : creds)
        if (!c.group.empty())
            uniq.insert(c.group);

    std::vector<std::string> out;
    out.reserve(7 + uniq.size());
    out.push_back("Filter");
    out.push_back("@Passwords");
    out.push_back("@Cards");
    out.push_back("@Identity");
    out.push_back("@Notes");
    out.push_back("---");  // separator sentinel

    std::vector<std::string> tmp;
    tmp.reserve(uniq.size());
    for (const auto& g : uniq) tmp.push_back(g);
    std::sort(tmp.begin(), tmp.end());

    for (auto& g : tmp) out.push_back(g);

    s.groups = std::move(out);

    std::set<std::string> pruned;
    for (const auto& g : s.selected_groups)
        if (std::find(s.groups.begin(), s.groups.end(), g) != s.groups.end())
            pruned.insert(g);
    s.selected_groups = std::move(pruned);
}

static void rebuild_tags(ui::ShellState& s, const std::vector<Credential>& creds)
{
    std::unordered_set<std::string> uniq;
    for (const auto& c : creds)
        for (const auto& t : c.tags)
            if (!t.empty()) uniq.insert(t);

    std::vector<std::string> out(uniq.begin(), uniq.end());
    std::sort(out.begin(), out.end());
    s.all_tags = std::move(out);

    std::set<std::string> pruned;
    for (const auto& t : s.selected_tags)
        if (std::find(s.all_tags.begin(), s.all_tags.end(), t) != s.all_tags.end())
            pruned.insert(t);
    s.selected_tags = std::move(pruned);
}

void ReloadVaultCredentials()
{
    VaultState& v = ActiveVault();
    if (v.master_key.empty()) return;
    v.set_creds_from_db(cred_ops::load_all(v.master_key));
    VaultMarkSaved(v);
    rebuild_groups(g_shell, v.creds);
    rebuild_tags(g_shell, v.creds);
    ui::ForgetVaultRowState(GetActiveVaultKey());
}

// Trash UI hard-deleted this row. Record it so an undo that brings the entry back
// into memory can't write it to disk again.
void NotePermanentlyDeleted(const std::string& uuid)
{
    if (uuid.empty()) return;
    VaultState& v = ActiveVault();
    v.purged_uuids.insert(uuid);
    v.user_removed_uuids.erase(uuid);
}

static bool save_vault_to_disk(VaultState& v);
static bool restore_recovery_snapshot_if_newer(VaultState& v);

// Before a DB operation that is followed by a reload from disk (trash restore,
// import): write pending memory changes first, so the reload can't discard unsaved
// edits or an unsaved removal (which would resurrect the entry). False = save failed;
// the caller must not proceed.
bool FlushVaultBeforeDbOp()
{
    VaultState& v = ActiveVault();
    if (!v.unlocked) return false;
    if (!v.is_dirty() && v.user_removed_uuids.empty()) return true;
    return save_vault_to_disk(v);
}

static void render_tag_editor(float width)
{
    auto& tags = g_cred_modal.buf.tags;
    const float pillH = 20.0f;
    const float pillPad = 4.0f;
    const float pillGap = 4.0f;
    const float pillRounding = 10.0f;
    bool dark = g_shell.dark_theme;

    ImDrawList* dl = ImGui::GetWindowDrawList();

    float startX = ImGui::GetCursorScreenPos().x;
    float curX = startX;
    float curY = ImGui::GetCursorScreenPos().y;
    float maxX = startX + width;
    int removeIdx = -1;

    for (int i = 0; i < (int)tags.size(); i++)
    {
        const auto& t = tags[i];
        ImVec2 tSz = ImGui::CalcTextSize(t.c_str());
        ImVec2 xSz = ImGui::CalcTextSize(ICON_MDI_CLOSE);
        float pillW = pillPad * 2 + tSz.x + 4.0f + xSz.x + 2.0f;

        if (curX + pillW > maxX && curX > startX)
        {
            curX = startX;
            curY += pillH + 2.0f;
        }

        ImVec2 pMin(curX, curY);
        ImVec2 pMax(curX + pillW, curY + pillH);

        ImU32 pillBg = dark ? IM_COL32(255, 255, 255, 20) : IM_COL32(0, 0, 0, 15);
        dl->AddRectFilled(pMin, pMax, pillBg, pillRounding);

        float textY = curY + (pillH - tSz.y) * 0.5f;
        dl->AddText(ImVec2(curX + pillPad, textY), ImGui::GetColorU32(ImGuiCol_Text), t.c_str());

        float xX = curX + pillPad + tSz.x + 4.0f;
        dl->AddText(ImVec2(xX, textY), ImGui::GetColorU32(ImGuiCol_TextDisabled), ICON_MDI_CLOSE);

        ImGui::SetCursorScreenPos(pMin);
        char btnId[32];
        snprintf(btnId, sizeof(btnId), "##tagpill_%d", i);
        ImGui::InvisibleButton(btnId, ImVec2(pillW, pillH));
        if (ImGui::IsItemClicked()) removeIdx = i;
        if (ImGui::IsItemHovered()) ui::SetTooltipPadded("Remove tag");

        curX += pillW + pillGap;
    }

    if (removeIdx >= 0)
        tags.erase(tags.begin() + removeIdx);

    if (!tags.empty())
    {
        curY += pillH + 4.0f;
        ImGui::SetCursorScreenPos(ImVec2(startX, curY));
    }

    {
        std::vector<std::string> availTags;  // exclude already-added tags
        for (const auto& t : g_shell.all_tags)
        {
            bool already = false;
            for (const auto& existing : tags)
                if (existing == t) { already = true; break; }
            if (!already)
                availTags.push_back(t);
        }

        static std::string s_tag_input;
        ImGui::SetNextItemWidth(width);
        bool picked = ui::SearchableCombo("Add tag...##modal_tags", s_tag_input, availTags, &g_shell.sb_tag_counts);

        bool addTag = picked
                    || (ImGui::IsItemActive() && ImGui::IsKeyPressed(ImGuiKey_Enter));

        if (addTag && !s_tag_input.empty())
        {
            std::string trimmed = s_tag_input;
            while (!trimmed.empty() && trimmed.front() == ' ') trimmed.erase(trimmed.begin());
            while (!trimmed.empty() && trimmed.back() == ' ') trimmed.pop_back();
            if (!trimmed.empty())
            {
                bool exists = false;
                for (const auto& t : tags)
                    if (t == trimmed) { exists = true; break; }
                if (!exists)
                    tags.push_back(trimmed);
            }
            s_tag_input.clear();
        }
    }
}

static void render_group_input(float width)
{
    auto& group = g_cred_modal.buf.group;

    std::vector<std::string> userGroups;  // strip @-prefixed types and sentinels
    for (const auto& g : g_shell.groups)
    {
        if (g.empty() || g[0] == '@' || g == "---" || g == "Filter" || g == "All") continue;
        userGroups.push_back(g);
    }

    ImGui::SetNextItemWidth(width);
    ui::SearchableCombo("Group##modal_group", group, userGroups, &g_shell.sb_group_counts);
}

// Group + Tags as one top-aligned row. Each column is wrapped in a group so
// SameLine spans the whole field: SearchableCombo nudges the cursor internally
// for its chevron hit-area, and without the group wrap SameLine keyed off that
// chevron item, leaving the tag field misaligned with the group field.
static void render_group_tags_row(float halfW, float colGap)
{
    // The Dummy()s settle SearchableCombo's trailing SetCursorScreenPos (used to
    // restore layout after its chevron hit-area). Without an item afterwards,
    // EndGroup's boundary check asserts that a SetCursorPos extended the group.
    ImGui::BeginGroup();
    render_group_input(halfW);
    ImGui::Dummy(ImVec2(0.0f, 0.0f));
    ImGui::EndGroup();

    ImGui::SameLine(0, colGap);

    ImGui::BeginGroup();
    render_tag_editor(halfW);
    ImGui::Dummy(ImVec2(0.0f, 0.0f));
    ImGui::EndGroup();
}

static void render_credential_modal(VaultState& v)
{
    if (!g_cred_modal.IsOpen()) return;

    static constexpr int64_t timer_dur_ms[] = {
        time_ms::MINUTE,            //   1 min  (short — ephemeral shares)
        30 * time_ms::MINUTE,       //  30 min
        time_ms::HOUR,              //   1 hour
        6 * time_ms::HOUR,          //   6 hours
        time_ms::DAY,               //   1 day
        time_ms::WEEK,              //   7 days
        30 * time_ms::DAY,          //  30 days
        90 * time_ms::DAY,          //  90 days
    };

    const bool dark = g_shell.dark_theme;
    const ImU32 popupBg = dark
        ? theme::ModalBg.dark
        : theme::ModalBg.light;
    const ImU32 dimBg = colors::DimOverlayLight;

    ImGui::PushStyleVar(ImGuiStyleVar_WindowPadding, ImVec2(24, 20));
    ImGui::PushStyleVar(ImGuiStyleVar_WindowRounding, 10.0f);
    ImGui::PushStyleVar(ImGuiStyleVar_FramePadding, ImVec2(8, 6));
    ImGui::PushStyleColor(ImGuiCol_PopupBg, popupBg);
    ImGui::PushStyleColor(ImGuiCol_ModalWindowDimBg, dimBg);

    const float modalW = 560.0f;  // wide enough for two-column layout
    ImGui::SetNextWindowSizeConstraints(ImVec2(modalW, 0), ImVec2(modalW, FLT_MAX));

    ImVec2 center = ImGui::GetMainViewport()->GetCenter();
    ImGui::SetNextWindowPos(center, ImGuiCond_Always, ImVec2(0.5f, 0.5f));

    bool modal_open = true;
    if (ImGui::BeginPopupModal("Add/Edit###cred_modal", &modal_open, ImGuiWindowFlags_AlwaysAutoResize | ImGuiWindowFlags_NoTitleBar | ImGuiWindowFlags_NoMove))
    {

        bool escape_pressed = ImGui::IsKeyPressed(ImGuiKey_Escape);
        bool submit_shortcut = ImGui::IsKeyDown(ImGuiMod_Ctrl) && ImGui::IsKeyPressed(ImGuiKey_Enter);

        const float fieldW = ImGui::GetContentRegionAvail().x;

        ImGui::PushFont(render::FontLarge);
        ImGui::TextUnformatted(g_cred_modal.IsAdd() ? "Add Credential" : "Edit Credential");
        ImGui::PopFont();
        {
            ImVec2 closeSz = ImGui::CalcTextSize(ICON_MDI_CLOSE);
            ImGui::SameLine(ImGui::GetWindowContentRegionMax().x - closeSz.x);
            ImGui::PushStyleColor(ImGuiCol_Text, ImGui::GetStyleColorVec4(ImGuiCol_TextDisabled));
            ImGui::TextUnformatted(ICON_MDI_CLOSE);
            ImGui::PopStyleColor();
            if (ImGui::IsItemHovered() && ImGui::IsMouseClicked(0) || escape_pressed)
            {
                g_cred_modal.Close();
                ImGui::CloseCurrentPopup();
            }

            //ImGui::Dummy(ImVec2(0, 6));
        }
        ImGui::Dummy(ImVec2(0, 8));

        {
            const CredType ct = g_cred_modal.selected_type;
            if (g_cred_modal.IsAdd())
            {
                struct TypeBtn { CredType t; const char* icon; const char* label; };
                TypeBtn btns[] = {
                    { CredType::Password,   ICON_MDI_KEY,         "Password"    },
                    { CredType::CreditCard, ICON_MDI_CREDIT_CARD, "Card"        },
                    { CredType::Identity,   ICON_MDI_CARD_ACCOUNT_DETAILS,     "Identity"    },
                    { CredType::SecureNote, ICON_MDI_NOTE_TEXT, "Note"        },
                };

                const int numTabs = 4;
                const float tabH = 30.0f;
                const float pillR = 7.0f;
                const float cardR = 5.0f;
                const float pillPad = 2.0f;
                bool dark = g_shell.dark_theme;

                ImU32 pillBg = dark ? IM_COL32(40, 40, 44, 255) : IM_COL32(232, 232, 236, 255);
                ImU32 cardBg = dark ? IM_COL32(60, 60, 66, 255) : IM_COL32(255, 255, 255, 255);
                ImU32 cardShadow = dark ? IM_COL32(0, 0, 0, 70) : IM_COL32(0, 0, 0, 35);

                ImDrawList* dl = ImGui::GetWindowDrawList();
                ImVec2 pillPos = ImGui::GetCursorScreenPos();
                float pillW = fieldW;

                dl->AddRectFilled(pillPos, ImVec2(pillPos.x + pillW, pillPos.y + tabH), pillBg, pillR);

                float segW = pillW / numTabs;

                int activeIdx = 0;
                for (int i = 0; i < numTabs; i++)
                    if (ct == btns[i].t) { activeIdx = i; break; }

                {
                    float cardX = pillPos.x + activeIdx * segW + pillPad;
                    float cardY = pillPos.y + pillPad;
                    float cardW = segW - pillPad * 2.0f;
                    float cardH = tabH - pillPad * 2.0f;
                    ImVec2 cMin(cardX, cardY);
                    ImVec2 cMax(cardX + cardW, cardY + cardH);

                    dl->AddRectFilled(
                        ImVec2(cMin.x + 0.5f, cMin.y + 1.0f),
                        ImVec2(cMax.x + 0.5f, cMax.y + 1.0f),
                        cardShadow, cardR);
                    dl->AddRectFilled(cMin, cMax, cardBg, cardR);
                }

                for (int i = 0; i < numTabs; i++)
                {
                    bool active = (ct == btns[i].t);
                    float segX = pillPos.x + i * segW;

                    char bid[32]; snprintf(bid, sizeof(bid), "##type_%d", i);
                    ImGui::SetCursorScreenPos(ImVec2(segX, pillPos.y));
                    ImGui::PushID(bid);
                    ImGui::InvisibleButton("##tb", ImVec2(segW, tabH));
                    bool hovered = ImGui::IsItemHovered();
                    if (ImGui::IsItemClicked())
                        g_cred_modal.selected_type = btns[i].t;
                    ImGui::PopID();

                    if (hovered && !active)
                    {
                        ImU32 hovCol = dark ? IM_COL32(255, 255, 255, 10) : IM_COL32(0, 0, 0, 8);
                        dl->AddRectFilled(
                            ImVec2(segX + pillPad, pillPos.y + pillPad),
                            ImVec2(segX + segW - pillPad, pillPos.y + tabH - pillPad),
                            hovCol, cardR);
                    }

                    char lbl[48]; snprintf(lbl, sizeof(lbl), "%s %s", btns[i].icon, btns[i].label);
                    ImVec2 ts = ImGui::CalcTextSize(lbl);
                    ImVec2 tp(segX + (segW - ts.x) * 0.5f, pillPos.y + (tabH - ts.y) * 0.5f);
                    ImU32 tcol = active
                        ? ImGui::GetColorU32(ImGuiCol_Text)
                        : ImGui::GetColorU32(ImGuiCol_TextDisabled);
                    dl->AddText(tp, tcol, lbl);
                }

                ImGui::SetCursorScreenPos(ImVec2(pillPos.x, pillPos.y + tabH));
                ImGui::Dummy(ImVec2(0, 4));
            }
            else
            {
                ImGui::TextDisabled("%s", CredTypeLabel(ct));
                ImGui::Dummy(ImVec2(0, 2));
            }
        }

        const CredType ct = g_cred_modal.selected_type;

        const float colGap = 12.0f;
        const float halfW = (fieldW - colGap) * 0.5f;

        ImGui::SetNextItemWidth(fieldW);
        ui::InputTextString("Title##modal_title", &g_cred_modal.buf.title);
        ImGui::Spacing();

        if (ct == CredType::Password)
        {
            ImGui::SetNextItemWidth(halfW);
            ui::InputTextString("Email##modal_email", &g_cred_modal.buf.email);
            ImGui::SameLine(0, colGap);
            ImGui::SetNextItemWidth(halfW);
            ui::InputTextString("User##modal_user", &g_cred_modal.buf.user);
            ImGui::Spacing();

            ui::PasswordFieldRow("##modal_pw", g_cred_modal.password_buf,
                g_cred_modal.show_password, g_cred_modal.gen_opt, fieldW);
            ImGui::Spacing();

            ImGui::SetNextItemWidth(fieldW);
            ui::InputTextString("Website##modal_website", &g_cred_modal.buf.website);
            ImGui::Spacing();

            render_group_tags_row(halfW, colGap);
            ImGui::Spacing();
        }
        else if (ct == CredType::CreditCard)
        {
            ImGui::SetNextItemWidth(halfW);
            ui::InputTextString("Cardholder Name##modal_cardholder", &g_cred_modal.buf.cardholder_name);
            ImGui::SameLine(0, colGap);
            ImGui::SetNextItemWidth(halfW);
            ui::InputTextString("Brand##modal_brand", &g_cred_modal.buf.card_brand);
            ImGui::Spacing();

            ImGui::SetNextItemWidth(halfW);
            ui::InputTextFormatted("Card Number##modal_cardnum", &g_cred_modal.buf.card_number, "#### #### #### ####");
            ImGui::SameLine(0, colGap);
            ImGui::SetNextItemWidth(halfW);
            ui::InputTextString("Street Address##modal_card_addr", &g_cred_modal.buf.card_address);
            ImGui::Spacing();

            ImGui::SetNextItemWidth(halfW);
            ui::InputTextFormatted("Expiry (MM/YY)##modal_expiry", &g_cred_modal.buf.card_expiry, "## / ##");
            ImGui::SameLine(0, colGap);
            ImGui::SetNextItemWidth(halfW);
            ui::InputTextString("CVV##modal_cvv", &g_cred_modal.buf.card_cvv);
            ImGui::Spacing();

            ImGui::SetNextItemWidth(halfW);
            ui::InputTextString("City##modal_card_city", &g_cred_modal.buf.card_city);
            ImGui::SameLine(0, colGap);
            ImGui::SetNextItemWidth(halfW);
            ui::InputTextString("Postal Code##modal_card_postal", &g_cred_modal.buf.card_postal_code);
            ImGui::Spacing();

            render_group_tags_row(halfW, colGap);
            ImGui::Spacing();
        }
        else if (ct == CredType::Identity)
        {
            ImGui::SetNextItemWidth(halfW);
            ui::InputTextString("Full Name##modal_fullname", &g_cred_modal.buf.full_name);
            ImGui::SameLine(0, colGap);
            ImGui::SetNextItemWidth(halfW);
            ui::InputTextString("Country##modal_country", &g_cred_modal.buf.country);
            ImGui::Spacing();

            ImGui::SetNextItemWidth(halfW);
            ui::InputTextString("ID Type##modal_idtype", &g_cred_modal.buf.id_type);
            ImGui::SameLine(0, colGap);
            ImGui::SetNextItemWidth(halfW);
            ui::InputTextString("ID Number##modal_idnum", &g_cred_modal.buf.id_number);
            ImGui::Spacing();

            ImGui::SetNextItemWidth(halfW);
            ui::InputTextFormatted("Date of Birth##modal_dob", &g_cred_modal.buf.date_of_birth, "## / ## / ####");
            ImGui::SameLine(0, colGap);
            ImGui::SetNextItemWidth(halfW);
            ui::InputTextFormatted("Expiry##modal_idexpiry", &g_cred_modal.buf.expiry_date, "## / ## / ####");
            ImGui::Spacing();

            ImGui::SetNextItemWidth(halfW);
            ui::InputTextString("Address##modal_address", &g_cred_modal.buf.address);
            ImGui::SameLine(0, colGap);
            ImGui::SetNextItemWidth(halfW);
            ui::InputTextFormatted("Phone##modal_phone", &g_cred_modal.buf.phone, "(###) ###-####");
            ImGui::Spacing();

            render_group_tags_row(halfW, colGap);
            ImGui::Spacing();
        }
        else
        {
            render_group_tags_row(halfW, colGap);
            ImGui::Spacing();
        }

        ImGui::TextDisabled("Notes");
        float notesH = (ct == CredType::SecureNote) ? 180.0f : 60.0f;
        ui::InputTextMultilineString("##modal_notes", &g_cred_modal.buf.notes,
            ImVec2(fieldW, notesH), 0);

        ImGui::Spacing();

        if (ct == CredType::Password)
        {
            //ImGui::TextDisabled(ICON_MDI_CLOCK " TOTP Secret");
            ImGui::SetNextItemWidth(fieldW - 110.0f);
            bool totp_edited = ui::InputTextString(ICON_MDI_CLOCK " TOTP Secret", &g_cred_modal.totp_secret_buf);

            // on edit: auto-parse a pasted otpauth:// URI — pull the secret, back-fill
            // empty title/user/email from issuer+account, and flag non-standard codes.
            // a hand-typed bare secret clears the flag.
            if (totp_edited)
            {
                if (g_cred_modal.totp_secret_buf.find("otpauth://") != std::string::npos)
                {
                    totp::OtpauthInfo info = totp::parse_otpauth_full(g_cred_modal.totp_secret_buf);
                    if (info.valid)
                    {
                        g_cred_modal.totp_secret_buf = info.secret;
                        g_cred_modal.totp_nonstandard = info.non_standard;
                        if (g_cred_modal.buf.title.empty() && !info.issuer.empty())
                            g_cred_modal.buf.title = info.issuer;
                        if (!info.account.empty())
                        {
                            if (info.account.find('@') != std::string::npos) {
                                if (g_cred_modal.buf.email.empty()) g_cred_modal.buf.email = info.account;
                            } else {
                                if (g_cred_modal.buf.user.empty()) g_cred_modal.buf.user = info.account;
                            }
                        }
                    }
                }
                else
                {
                    g_cred_modal.totp_nonstandard = false;
                }
            }

            // non-standard code warning (set at paste time, persists until re-edited)
            if (g_cred_modal.totp_nonstandard)
            {
                ImGui::PushStyleColor(ImGuiCol_Text, ImVec4(0.95f, 0.65f, 0.20f, 1.0f));
                ImGui::TextWrapped(ICON_MDI_ALERT " Non-standard code (8-digit, SHA-256, or 60s). The secret is saved, but the code shown may not match \xE2\x80\x94 keep using your current authenticator.");
                ImGui::PopStyleColor();
            }

            if (!g_cred_modal.totp_secret_buf.empty())
            {
                auto bytes = totp::base32_decode(g_cred_modal.totp_secret_buf);
                if (bytes.size() >= 10) {
                    std::string code = totp::generate_code_now(bytes);
                    int secs = totp::seconds_remaining_now();
                    ImGui::SameLine();
                    ImGui::TextColored(colors::Green, "%s (%ds)", code.c_str(), secs);
                } else {
                    ImGui::SameLine();
                    ImGui::TextColored(colors::Red, "Invalid");
                }
            }
        }

        if (g_cred_modal.IsEdit() && ct == CredType::Password &&
            g_shell.sec_aging_ids.count(g_cred_modal.edit_id))
        {
            int64_t pw_set_at = g_cred_modal.buf.created_at_ms;
            if (!g_cred_modal.buf.password_history.empty() &&
                g_cred_modal.buf.password_history[0].changed_at_ms > 0)
                pw_set_at = g_cred_modal.buf.password_history[0].changed_at_ms;

            if (pw_set_at > 0) {
                int64_t age_days = (helpers::now_unix_ms() - pw_set_at) / (24LL * 3600 * 1000);
                char age_label[128];
                snprintf(age_label, sizeof(age_label),
                    ICON_MDI_CLOCK_ALERT " Password unchanged for %lld day%s",
                    (long long)age_days, age_days == 1 ? "" : "s");
                ImGui::Dummy(ImVec2(0, 2));
                ImGui::PushStyleColor(ImGuiCol_Text, colors::StatusAging);
                ImGui::TextUnformatted(age_label);
                ImGui::PopStyleColor();
            }
        }

        ImGui::Dummy(ImVec2(0, 6));
        ui::CheckboxBg("Pinned", &g_cred_modal.is_pinned);
        ImGui::SameLine(0, 16);
        ui::CheckboxBg("Favorite", &g_cred_modal.is_favorite);
        ImGui::SameLine(0, 16);
        ui::CheckboxBg("Timed", &g_cred_modal.is_timed);

        if (g_cred_modal.is_timed)
        {
            static const char* timer_duration_labels[] = { "1 min", "30 min", "1 hour", "6 hours", "24 hours", "7 days", "30 days", "90 days" };
            static const char* expiry_action_labels[]  = { "Auto-trash", "Flag only" };

            ImGui::Dummy(ImVec2(0, 2));
            ImGui::TextDisabled("Expires after");
            ImGui::SameLine(0, 8);
            ui::AnimatedComboDot("##timer_dur",
                timer_duration_labels[g_cred_modal.duration_idx],
                timer_duration_labels, IM_ARRAYSIZE(timer_duration_labels),
                &g_cred_modal.duration_idx, 100.0f, 28.0f, true);
            ImGui::SameLine(0, 16);
            ImGui::TextDisabled("then");
            ImGui::SameLine(0, 8);
            ui::AnimatedComboDot("##timer_act",
                expiry_action_labels[g_cred_modal.expiry_action_idx],
                expiry_action_labels, IM_ARRAYSIZE(expiry_action_labels),
                &g_cred_modal.expiry_action_idx, 110.0f, 28.0f, true);
        }

        bool can_submit = false;
        switch (ct)
        {
        case CredType::Password:
            can_submit = (!g_cred_modal.buf.title.empty() ||
                          !g_cred_modal.buf.email.empty() ||
                          !g_cred_modal.buf.user.empty()) &&
                         !g_cred_modal.password_buf.empty();
            break;
        case CredType::CreditCard:
            can_submit = !g_cred_modal.buf.title.empty() &&
                         !g_cred_modal.buf.card_number.empty();
            break;
        case CredType::Identity:
            can_submit = !g_cred_modal.buf.title.empty() &&
                         !g_cred_modal.buf.id_number.empty();
            break;
        case CredType::SecureNote:
            can_submit = !g_cred_modal.buf.title.empty();
            break;
        }

        struct Collisions {
            bool reused = false; int reuse_count = 0;
            bool dup_title = false; bool dup_account = false;
            bool any() const { return reused || dup_title || dup_account; }
        } coll;
        {
            auto trim_lower = [](std::string s) {
                size_t b = s.find_first_not_of(" \t\r\n");
                if (b == std::string::npos) return std::string();
                size_t e = s.find_last_not_of(" \t\r\n");
                s = s.substr(b, e - b + 1);
                for (char& ch : s) if (ch >= 'A' && ch <= 'Z') ch = char(ch + 32);
                return s;
            };
            auto norm_site = [&](std::string s) {
                s = trim_lower(s);
                for (const char* pre : { "https://", "http://" })
                    if (s.rfind(pre, 0) == 0) { s.erase(0, std::string(pre).size()); break; }
                if (s.rfind("www.", 0) == 0) s.erase(0, 4);
                while (!s.empty() && s.back() == '/') s.pop_back();
                return s;
            };

            const std::string my_title = trim_lower(g_cred_modal.buf.title);
            const std::string& my_pw   = g_cred_modal.password_buf;
            const std::string my_site  = norm_site(g_cred_modal.buf.website);
            const std::string my_email = trim_lower(g_cred_modal.buf.email);
            const std::string my_user  = trim_lower(g_cred_modal.buf.user);
            const bool is_pw_type = (ct == CredType::Password);

            for (const auto& c : v.creds) {
                if (c.is_deleted()) continue;
                if (g_cred_modal.IsEdit() && c.id == g_cred_modal.edit_id) continue; // skip self

                if (!my_title.empty() && trim_lower(c.title) == my_title)
                    coll.dup_title = true;

                if (is_pw_type && c.type == CredType::Password) {
                    if (!my_pw.empty() && c.password == my_pw) {
                        coll.reused = true; coll.reuse_count++;
                    }
                    // same login on same service — matched by site or title
                    const bool same_email = !my_email.empty() && trim_lower(c.email) == my_email;
                    const bool same_user  = !my_user.empty()  && trim_lower(c.user)  == my_user;
                    const bool same_site  = !my_site.empty()  && norm_site(c.website) == my_site;
                    const bool same_title = !my_title.empty() && trim_lower(c.title)  == my_title;
                    if ((same_email || same_user) && (same_site || same_title))
                        coll.dup_account = true;
                }
            }
        }

        const float btnW = 80.0f;
        const float btnH = 32.0f;

        if (coll.any())
        {
            const float iconW = ImGui::CalcTextSize(ICON_MDI_ALERT).x;
            ImGui::SameLine(ImGui::GetWindowContentRegionMax().x - btnW - 10.0f - iconW);
            ImGui::SetCursorPosY(ImGui::GetCursorPosY() + (btnH - ImGui::GetTextLineHeight()) * 0.5f);
            ImGui::TextColored(ImVec4(0.95f, 0.65f, 0.20f, 1.0f), ICON_MDI_ALERT);
            if (ImGui::IsItemHovered())
            {
                std::string tip;
                if (coll.reused) {
                    char line[80];
                    snprintf(line, sizeof(line), "This password is reused by %d other %s",
                             coll.reuse_count, coll.reuse_count == 1 ? "entry" : "entries");
                    tip += line;
                }
                if (coll.dup_title) {
                    if (!tip.empty()) tip += "\n";
                    tip += "Another entry already uses this title";
                }
                if (coll.dup_account) {
                    if (!tip.empty()) tip += "\n";
                    tip += "A duplicate account with this username/email already exists";
                }
                ui::SetTooltipPadded("%s", tip.c_str());
            }
        }

        ImGui::SameLine(ImGui::GetWindowContentRegionMax().x - btnW);

        ImGui::BeginDisabled(!can_submit);
        const char* submitLabel = g_cred_modal.IsAdd() ? ICON_MDI_PLUS " Add" : ICON_MDI_CONTENT_SAVE " Save";
        bool submit_clicked = ui::StyledButtonLight("##modal_submit", submitLabel, ImVec2(btnW, btnH));

        if ((submit_clicked || submit_shortcut) && can_submit)
        {
            v.push_undo();

            if (g_cred_modal.IsAdd())
            {
                Credential c = g_cred_modal.buf;
                c.card_number   = ui::StripNonDigits(c.card_number);
                c.card_expiry   = ui::StripNonDigits(c.card_expiry);
                c.date_of_birth = ui::StripNonDigits(c.date_of_birth);
                c.expiry_date   = ui::StripNonDigits(c.expiry_date);
                c.phone         = ui::StripNonDigits(c.phone);
                c.type = g_cred_modal.selected_type;
                c.password = g_cred_modal.password_buf;
                c.totp_secret = g_cred_modal.totp_secret_buf;
                c.is_pinned = g_cred_modal.is_pinned;
                c.is_favorite = g_cred_modal.is_favorite;

                {
                    if (g_cred_modal.is_timed) {
                        int64_t now = helpers::now_unix_ms();
                        c.expires_at_ms = now + timer_dur_ms[g_cred_modal.duration_idx];
                        c.expiry_action = g_cred_modal.expiry_action_idx;
                    } else {
                        c.expires_at_ms = 0;
                        c.expiry_action = 0;
                    }
                }

                int max_id = 0;
                for (const auto& cr : v.creds)
                    if (cr.id > max_id) max_id = cr.id;
                c.id = max_id + 1;

                const int64_t now_ms = helpers::now_unix_ms();
                if (c.created_at_ms == 0)
                    c.created_at_ms = now_ms;
                c.updated_at_ms = now_ms;

                v.creds.push_back(c);
                v.set_status("Added.", false);
                ui::ShowToast("Credential added", ui::ToastType::Success);
            }
            else
            {
                for (auto& c : v.creds)
                {
                    if (c.id == g_cred_modal.edit_id)
                    {
                        if (!c.password.empty() && c.password != g_cred_modal.password_buf) {
                            Credential::PasswordHistoryEntry entry;
                            entry.password = c.password;
                            entry.changed_at_ms = helpers::now_unix_ms();
                            c.password_history.insert(c.password_history.begin(), std::move(entry));
                            if (c.password_history.size() > 5)
                                c.password_history.resize(5);
                        }

                        c.title = g_cred_modal.buf.title;
                        c.email = g_cred_modal.buf.email;
                        c.user = g_cred_modal.buf.user;
                        c.password = g_cred_modal.password_buf;
                        c.website = g_cred_modal.buf.website;
                        c.group = g_cred_modal.buf.group;
                        c.notes = g_cred_modal.buf.notes;
                        c.tags = g_cred_modal.buf.tags;
                        c.totp_secret = g_cred_modal.totp_secret_buf;
                        c.is_pinned = g_cred_modal.is_pinned;
                        c.is_favorite = g_cred_modal.is_favorite;
                        if (g_cred_modal.is_timed) {
                            c.expires_at_ms = helpers::now_unix_ms() + timer_dur_ms[g_cred_modal.duration_idx];
                            c.expiry_action = g_cred_modal.expiry_action_idx;
                        } else {
                            c.expires_at_ms = 0;
                            c.expiry_action = 0;
                        }
                        c.card_number     = ui::StripNonDigits(g_cred_modal.buf.card_number);
                        c.card_expiry     = ui::StripNonDigits(g_cred_modal.buf.card_expiry);
                        c.card_cvv        = g_cred_modal.buf.card_cvv;
                        c.card_brand      = g_cred_modal.buf.card_brand;
                        c.cardholder_name = g_cred_modal.buf.cardholder_name;
                        c.card_address    = g_cred_modal.buf.card_address;
                        c.card_city       = g_cred_modal.buf.card_city;
                        c.card_postal_code = g_cred_modal.buf.card_postal_code;
                        c.full_name     = g_cred_modal.buf.full_name;
                        c.id_type       = g_cred_modal.buf.id_type;
                        c.id_number     = g_cred_modal.buf.id_number;
                        c.date_of_birth = ui::StripNonDigits(g_cred_modal.buf.date_of_birth);
                        c.expiry_date   = ui::StripNonDigits(g_cred_modal.buf.expiry_date);
                        c.country       = g_cred_modal.buf.country;
                        c.address       = g_cred_modal.buf.address;
                        c.phone         = ui::StripNonDigits(g_cred_modal.buf.phone);
                        c.updated_at_ms = helpers::now_unix_ms();
                        break;
                    }
                }
                v.set_status("Saved.", false);
            }

            VaultMarkChanged(v, "EDIT");
            g_autosave.last_change_time = ImGui::GetTime();
            rebuild_groups(g_shell, v.creds); rebuild_tags(g_shell, v.creds);

            g_cred_modal.Close();
            ImGui::CloseCurrentPopup();
        }
        ImGui::EndDisabled();

        if (ImGui::IsItemHovered() && can_submit)
            ui::SetTooltipPadded("Ctrl+Enter");

        ImGui::EndPopup();
    }

    ImGui::PopStyleColor(2);
    ImGui::PopStyleVar(3);

    if (!modal_open)
        g_cred_modal.Close();
}


static const char* GetPasswordForRow(int id)
{
    auto& v = ActiveVault();
    for (auto& c : v.creds)
        if (c.id == id)
            return (c.type == CredType::Password) ? c.password.c_str() : "";
    return "";
}

namespace {
    double g_last_activity_time = 0.0;
    ImVec2 g_last_mouse_pos = ImVec2(0, 0);
}

// external-change (sync) detection state
static bool g_vault_conflict = false;       // a sync changed the file under us
static bool g_conflict_force_save = false;   // user chose "Overwrite" — bypass the guard once

static void capture_disk_stamp(VaultState& v)
{
    v.last_disk_mtime = {};
    v.last_disk_size = 0;
    if (v.vault_path.empty() || v.vault_path == "NONE") return;
    std::error_code ec;
    auto mt = std::filesystem::last_write_time(helpers::U8Path(v.vault_path), ec);
    if (ec) return;
    auto sz = std::filesystem::file_size(helpers::U8Path(v.vault_path), ec);
    if (ec) return;
    v.last_disk_mtime = mt;
    v.last_disk_size = (uintmax_t)sz;
}

// true if the on-disk file changed since we last stamped it (sync from another device)
static bool disk_stamp_changed(const VaultState& v)
{
    if (v.last_disk_size == 0) return false;   // never stamped — don't false-alarm
    if (v.vault_path.empty() || v.vault_path == "NONE") return false;
    std::error_code ec;
    auto mt = std::filesystem::last_write_time(helpers::U8Path(v.vault_path), ec);
    if (ec) return false;
    auto sz = std::filesystem::file_size(helpers::U8Path(v.vault_path), ec);
    if (ec) return false;
    return mt != v.last_disk_mtime || (uintmax_t)sz != v.last_disk_size;
}

// Final unlock status. If some live rows couldn't be decrypted/parsed, say so and
// say what to do: they're untouched on disk (save only hard-deletes rows the user
// removed this session), backups are raw file copies that still contain them, and
// exports can't include them. The status line isn't visible once unlocked, so the
// guidance is shown in a dialog.
static void set_unlocked_status(VaultState& v, bool via_recovery = false)
{
    const char* ok_msg = via_recovery ? "Vault recovered." : "Vault unlocked.";
    if (v.unreadable_count <= 0)
    {
        v.set_status(ok_msg, false);
        return;
    }
    const int n = v.unreadable_count;
    const bool one = (n == 1);

    char status[160];
    snprintf(status, sizeof(status), "%s %d entr%s couldn't be decrypted (kept on disk).",
             ok_msg, n, one ? "y" : "ies");
    v.set_status(status, true);

    char msg[1024];
    snprintf(msg, sizeof(msg),
        "%d entr%s in this vault couldn't be decrypted or read.\n\n"
        "%s kept on disk unchanged: saving will not delete %s, and automatic "
        "backups (full file copies) still contain %s.\n\n"
        "What to do next:\n"
        "  - Restore an earlier backup: Settings > Backup > Restore.\n"
        "%s"
        "  - Don't rely on exports (CSV/PWM/KDBX) until this is resolved; "
        "they can't include %s.",
        n, one ? "y" : "ies",
        one ? "It's" : "They're", one ? "it" : "them", one ? "it" : "them",
        via_recovery ? ""
                     : "  - If this vault may have been saved under a different password, "
                       "lock and unlock with your recovery key instead.\n",
        one ? "it" : "them");
    MessageBoxA(GetActiveWindow(), msg, "Password Defense - unreadable entries",
                MB_OK | MB_ICONWARNING);
}

// Persistent (every frame while unlocked) notice for rows that are in the file but
// not in the app: unreadable live entries and unreadable trashed entries. Nothing in
// the app removes them (save, Empty Trash and the retention purge all skip them),
// so without this they'd be invisible.
static void render_unreadable_banner(const VaultState& v)
{
    if (!v.unlocked) return;
    const int live_n = (std::max)(0, v.unreadable_count);
    const int trash_n = (std::max)(0, v.unreadable_trash_count);
    const int n = live_n + trash_n;
    if (n <= 0) return;

    char text[192];
    if (trash_n == 0)
        snprintf(text, sizeof(text), "%d unreadable entr%s remain%s in this vault",
                 n, n == 1 ? "y" : "ies", n == 1 ? "s" : "");
    else if (live_n == 0)
        snprintf(text, sizeof(text), "%d unreadable entr%s remain%s in this vault (in Trash)",
                 n, n == 1 ? "y" : "ies", n == 1 ? "s" : "");
    else
        snprintf(text, sizeof(text), "%d unreadable entries remain in this vault (%d in Trash)",
                 n, trash_n);

    const ImVec4 amber(0.95f, 0.65f, 0.20f, 1.0f);
    ImGui::PushID("##unreadable_banner");
    ImGui::AlignTextToFramePadding();
    ImGui::TextColored(amber, ICON_MDI_ALERT "  %s", text);
    if (ImGui::IsItemHovered())
        ImGui::SetTooltip("These rows are kept in the vault file and its backups exactly as they are.\n"
                          "Saving, Empty Trash and automatic trash cleanup never remove them,\n"
                          "and exports can't include them.");
    ImGui::SameLine();
    if (ImGui::SmallButton("Details"))
    {
        char msg[1024];
        snprintf(msg, sizeof(msg),
            "This vault file contains %d entr%s the app can't decrypt or read with the current key "
            "(%d active, %d in Trash).\n\n"
            "They are left untouched: saving, Empty Trash and automatic trash cleanup never "
            "remove them, and automatic backups still contain them. Exports can't include them.\n\n"
            "Common causes: entries saved under a different master password, or by a newer "
            "version of the app.\n\n"
            "What to do:\n"
            "  - Lock and unlock with your recovery key, or with an older password.\n"
            "  - Or restore an earlier backup: Settings > Backup > Restore.",
            n, n == 1 ? "y" : "ies", live_n, trash_n);
        MessageBoxA(GetActiveWindow(), msg, "Password Defense - unreadable entries",
                    MB_OK | MB_ICONWARNING);
    }
    ImGui::PopID();
}

// Exports are built from memory, so rows that couldn't be decrypted can't be in
// them. Ask BEFORE writing anything, rather than letting the count look complete.
// True = proceed (nothing missing, or the user accepted an incomplete export).
static bool ConfirmExportIncomplete(const VaultState& v)
{
    if (v.unreadable_count <= 0) return true;
    const int n = v.unreadable_count;
    char msg[512];
    snprintf(msg, sizeof(msg),
             "%d entr%s can't be exported because %s couldn't be decrypted.\n\n"
             "The export will be incomplete. %s still in the vault file and its backups.\n\n"
             "Continue?",
             n, n == 1 ? "y" : "ies", n == 1 ? "it" : "they",
             n == 1 ? "It is" : "They are");
    return MessageBoxA(GetActiveWindow(), msg, "Password Defense - incomplete export",
                       MB_YESNO | MB_ICONWARNING | MB_DEFBUTTON2) == IDYES;
}

static bool load_vault_from_disk(const std::string& path, const std::string& password, VaultState& v)
{
    v.clear_status();

    if (path.empty() || password.empty())
    {
        v.set_status("Path + password required.", true);
        return false;
    }

    // init() would silently create an empty database at a missing path
    {
        std::error_code ec;
        if (!std::filesystem::exists(helpers::U8Path(path), ec))
        {
            v.set_status("Vault file not found.", true);
            return false;
        }
    }

    vault_db::close();

    if (!vault_db::init(path))
    {
        v.set_status("Failed to open vault database.", true);
        return false;
    }

    // warn on corruption but let the user in so they can salvage data
    if (!vault_db::quick_integrity_check())
        v.set_status("Warning: database may be corrupted. Consider restoring from backup.", true);

    std::vector<uint8_t> salt = vault_db::get_cached_salt();
    if (salt.empty())
    {
        vault_db::close();
        v.set_status("Vault has no encryption salt (corrupt or wrong format).", true);
        return false;
    }

    bool high_sec = (vault_db::get_meta("kdf_level") == "sensitive");  // legacy vaults default to moderate

    std::vector<uint8_t> master_key = enc::derive_master_key(password, salt, high_sec);
    if (master_key.empty())
    {
        vault_db::close();
        v.set_status("Failed to derive encryption key.", true);
        return false;
    }

    // key-check is the authoritative password test; unlike the credential-decrypt
    // check below it also works for empty vaults
    const std::vector<uint8_t> key_check = vault_db::get_key_check();
    const bool has_key_check = !key_check.empty();
    if (has_key_check && !enc::verify_key_check(key_check, master_key))
    {
        enc::secure_zero(master_key);
        vault_db::close();
        v.set_status("Incorrect master password.", true);
        return false;
    }

    std::vector<Credential> creds = cred_ops::load_all(master_key);

    // credentials in DB but none decrypted → wrong password
    if (creds.empty() && vault_db::count_credentials() > 0)
    {
        enc::secure_zero(master_key);
        vault_db::close();
        v.set_status("Failed to decrypt credentials (wrong password?).", true);
        return false;
    }

    // some (not all) rows failed: they stay on disk untouched (save only hard-deletes
    // rows the user removed this session). set_creds_from_db records the count and
    // set_unlocked_status tells the user what to do, once unlock completes.

    bool wrote_on_open = false;

    // legacy vault (pre key-check): stamp one, but only once the password is proven
    // by decrypting real data. A legacy vault with no live or trashed entries can't
    // be verified; it gets stamped on its first save with content.
    if (!has_key_check)
    {
        bool verified = !creds.empty();
        if (!verified && !vault_db::get_deleted_credentials().empty())
        {
            if (cred_ops::load_deleted(master_key).empty())
            {
                enc::secure_zero(master_key);
                vault_db::close();
                v.set_status("Incorrect master password.", true);
                return false;
            }
            verified = true;
        }
        if (verified && vault_db::set_key_check(enc::make_key_check(master_key)))
            wrote_on_open = true;
    }

    v.vault_path = path;
    v.master_key = std::move(master_key);
    lock_key(v.master_key);
    v.session_password = password;     // kept for backup-restore re-open
    lock_string(v.session_password);
    v.set_creds_from_db(std::move(creds));

    // auto-purge old trash items: only rows that decrypt and parse with this key.
    // Unreadable trashed rows are kept regardless of age (this runs before the user
    // has seen any unreadable-entries warning).
    {
        int days = cfg::get_trash_retention_days();
        if (days > 0) {
            int64_t cutoff = helpers::now_unix_ms() - (int64_t)days * time_ms::DAY;
            if (cred_ops::purge_trash_older_than(v.master_key, cutoff) > 0)
                wrote_on_open = true;
        }
    }

    // fold open-time writes into the main file before the disk stamp is taken,
    // so they don't later look like an external change (sync conflict)
    if (wrote_on_open)
        vault_db::checkpoint_truncate();

    if (twofa_ops::is_enabled())
    {
        v.tofa_pending = true;
        v.set_status("Enter your two-factor authentication code.", false);
        return false;
    }

    VaultMarkSaved(v);

    secure_clear_undo_stack(v.undo_stack);
    v.unlocked = true;

    ui::SetRepromptMasterPassword(password);
    ui::ResetRepromptLockout();

    g_autosave.last_change_time = ImGui::GetTime();
    g_autosave.last_save_time = ImGui::GetTime();
    g_last_activity_time = ImGui::GetTime();

    capture_disk_stamp(v);
    restore_recovery_snapshot_if_newer(v);
    set_unlocked_status(v);
    return true;
}

static void complete_2fa_unlock(const std::string& code, VaultState& v)
{
    if (!v.tofa_pending) return;

    bool ok = twofa_ops::verify_totp(code, v.master_key);
    if (!ok)
        ok = twofa_ops::verify_recovery(code, v.master_key);

    if (!ok)
    {
        v.set_status("Invalid code. Try again.", true);
        return;
    }

    VaultMarkSaved(v);

    secure_clear_undo_stack(v.undo_stack);
    v.unlocked = true;
    v.tofa_pending = false;
    restore_recovery_snapshot_if_newer(v);

    ui::SetRepromptMasterPassword(v.session_password);
    ui::ResetRepromptLockout();

    g_autosave.last_change_time = ImGui::GetTime();
    g_autosave.last_save_time = ImGui::GetTime();
    g_last_activity_time = ImGui::GetTime();

    set_unlocked_status(v);
}

static bool create_new_vault_on_disk(const std::string& path, const std::string& password, VaultState& v)
{
    v.clear_status();

    if (path.empty() || password.empty())
    {
        v.set_status("Path + password required.", true);
        return false;
    }

    // Never "create" over an existing file: init() opens it in place and the salt
    // write below would replace its salt, making every existing entry (and its
    // recovery blob) permanently undecryptable. Stale sidecars are refused too, since
    // SQLite could replay an old WAL into the new file.
    {
        std::error_code ec;
        for (const char* suffix : { "-wal", "-shm", "-journal" })
        {
            if (std::filesystem::exists(helpers::U8Path(path + suffix), ec))
            {
                v.set_status("A leftover database file exists at that path. Choose a different name.", true);
                return false;
            }
        }
    }

    vault_db::close();

    // The main file is claimed atomically: CREATE_NEW fails if anything already
    // exists, so two instances (or any other process) can't both pass a
    // check-then-open. Only after this succeeds do we own the path.
    {
        HANDLE h = CreateFileW(helpers::Utf8ToWide(path).c_str(), GENERIC_WRITE, 0,
                               nullptr, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (h == INVALID_HANDLE_VALUE)
        {
            const DWORD err = GetLastError();
            v.set_status((err == ERROR_FILE_EXISTS || err == ERROR_ALREADY_EXISTS)
                ? "A file already exists at that path. Choose a different name."
                : "Couldn't create the vault file (check the folder exists and is writable).", true);
            return false;   // nothing created, nothing to clean up
        }
        CloseHandle(h);
    }

    // From here on, this call created the (empty) main file, and the sidecars didn't
    // exist beforehand (checked above), so on any failure remove what we made. A
    // half-built file (salt but no key-check) would otherwise open with any password.
    // abort_create is never reachable for a path that existed before this call.
    // copy: path may alias v.vault_path
    const std::string created_path = path;
    auto abort_create = [&](const char* msg) {
        vault_db::close();
        std::error_code ec;
        for (const char* suffix : { "", "-wal", "-shm", "-journal" })
            std::filesystem::remove(helpers::U8Path(created_path + suffix), ec);
        v.set_status(msg, true);
        return false;
    };

    if (!vault_db::init(path))
        return abort_create("Failed to create vault database.");

    std::vector<uint8_t> salt = enc::generate_salt();

    if (!vault_db::set_cached_salt(salt))
        return abort_create("Failed to store encryption salt.");

    bool high_sec = cfg::get_high_security_kdf();
    std::vector<uint8_t> master_key = enc::derive_master_key(password, salt, high_sec);
    if (master_key.empty())
        return abort_create("Failed to derive encryption key.");

    // must persist: if it were lost, the next open would derive with the wrong params
    if (!vault_db::set_meta("kdf_level", high_sec ? "sensitive" : "moderate"))
    {
        enc::secure_zero(master_key);
        return abort_create("Failed to store key-derivation settings.");
    }

    if (!vault_db::set_key_check(enc::make_key_check(master_key)))
    {
        enc::secure_zero(master_key);
        return abort_create("Failed to store password key-check.");
    }

    v.vault_path = path;
    v.master_key = std::move(master_key);
    lock_key(v.master_key);
    v.session_password = password;
    lock_string(v.session_password);
    v.set_creds_from_db({});

    VaultMarkSaved(v);

    secure_clear_undo_stack(v.undo_stack);
    v.unlocked = true;

    ui::SetRepromptMasterPassword(password);
    ui::ResetRepromptLockout();

    g_autosave.last_change_time = ImGui::GetTime();
    g_autosave.last_save_time = ImGui::GetTime();
    g_last_activity_time = ImGui::GetTime();

    {
        // generate recovery key: 32 random bytes → BLAKE2b-derived enc key
        std::vector<uint8_t> recovery_raw(32);
        randombytes_buf(recovery_raw.data(), 32);

        std::vector<uint8_t> rec_enc_key(32);
        crypto_generichash(rec_enc_key.data(), 32,
                           recovery_raw.data(), 32, nullptr, 0);

        std::string mk_hex = enc::bytes_to_hex(v.master_key);
        auto blob = enc::encrypt_credential(mk_hex, rec_enc_key, "vault-recovery");
        enc::secure_zero(mk_hex);
        enc::secure_zero(rec_enc_key);

        vault_db::set_recovery_blob(blob, helpers::now_unix_ms());

        // display format: xxxx-xxxx-... (16 groups of 4 hex chars)
        std::string hex = enc::bytes_to_hex(recovery_raw);
        enc::secure_zero(recovery_raw);
        std::string display;
        for (size_t i = 0; i < hex.size(); i++) {
            if (i > 0 && i % 4 == 0) display += '-';
            display += hex[i];
        }
        enc::secure_zero(hex);

        g_shell.recovery_key_display = std::move(display);
        g_shell.recovery_key_modal_open = true;
    }

    vault_db::checkpoint_truncate();
    capture_disk_stamp(v);
    v.set_status("New vault created.", false);
    return true;
}

static bool save_vault_to_disk(VaultState& v)
{
    v.clear_status();

    if (!v.unlocked)
    {
        v.set_status("Vault is locked.", true);
        return false;
    }

    if (v.vault_path.empty() || v.master_key.empty())
    {
        v.set_status("Missing vault path or encryption key.", true);
        return false;
    }

    if (!vault_db::is_open())
    {
        if (!vault_db::init(v.vault_path))
        {
            v.set_status("Failed to open vault database.", true);
            return false;
        }
    }

    // bail if the file changed under us (synced from another device) unless user chose Overwrite
    if (!g_conflict_force_save && disk_stamp_changed(v))
    {
        g_vault_conflict = true;
        v.set_status("Vault changed on disk - resolve before saving.", true);
        return false;
    }

    // one transaction: inserts, updates, undo-restores, explicit hard-deletes only.
    // On any failure (incl. COMMIT) it rolls back and un-assigns new uuids, so memory
    // still matches the unchanged DB and the next save retries cleanly.
    const auto snap_removed = v.user_removed_uuids;
    const cred_ops::SaveResult r =
        cred_ops::save_all(v.creds, v.master_key, snap_removed, v.purged_uuids);
    if (!r.ok)
    {
        v.set_status(r.error, true);
        ui::ShowToast("Save failed", ui::ToastType::Error);
        return false;
    }

    // committed: erase only the snapshotted removals so concurrent deletions are preserved
    for (const auto& u : snap_removed)
    {
        v.user_removed_uuids.erase(u);
    }

    // collapse WAL into .db so the at-rest file is sync-clean and the stamp is accurate
    vault_db::checkpoint_truncate();
    capture_disk_stamp(v);

    VaultMarkSaved(v);
    v.set_status("Saved.", false);
    ui::ShowToast("Vault saved", ui::ToastType::Success);
    return true;
}

static void TickConflictCheck()
{
    VaultState& v = ActiveVault();
    if (!v.unlocked || g_vault_conflict) return;
    if (v.is_dirty()) return;            // save-time guard covers our own pending edits
    static double s_last = 0.0;
    const double now = ImGui::GetTime();
    if (now - s_last < 1.5) return;      // ~1 stat/sec
    s_last = now;
    if (disk_stamp_changed(v))
        g_vault_conflict = true;
}

static void RenderConflictModal()
{
    if (!g_vault_conflict) return;
    VaultState& v = ActiveVault();

    const char* id = "Vault changed on disk##conflict";
    if (!ImGui::IsPopupOpen(id))
        ImGui::OpenPopup(id);

    ImVec2 center = ImGui::GetMainViewport()->GetCenter();
    ImGui::SetNextWindowPos(center, ImGuiCond_Always, ImVec2(0.5f, 0.5f));
    if (ImGui::BeginPopupModal(id, nullptr,
            ImGuiWindowFlags_AlwaysAutoResize | ImGuiWindowFlags_NoMove))
    {
        ImGui::TextUnformatted("This vault's file changed on disk - likely synced");
        ImGui::TextUnformatted("from another device.");
        ImGui::Dummy(ImVec2(0, 6));
        ImGui::TextDisabled("Reload uses the on-disk version. Overwrite keeps this");
        ImGui::TextDisabled("session's data. Cancel dismisses (next save overwrites).");
        ImGui::Dummy(ImVec2(0, 10));

        const float bw = 120.0f;
        if (ui::StyledButtonLight("##conflict_reload", "Reload", ImVec2(bw, 32.0f)))
        {
            std::string pw = v.session_password;
            std::string path = v.vault_path;
            if (load_vault_from_disk(path, pw, v))
            {
                rebuild_groups(g_shell, v.creds);
                rebuild_tags(g_shell, v.creds);
                ui::ShowToast("Vault reloaded from disk", ui::ToastType::Success);
            }
            g_vault_conflict = false;
            ImGui::CloseCurrentPopup();
        }
        ImGui::SameLine();
        if (ui::StyledButtonLight("##conflict_overwrite", "Overwrite", ImVec2(bw, 32.0f)))
        {
            vault_db::close();           // drop stale handle to the changed file
            g_conflict_force_save = true;
            save_vault_to_disk(v);       // re-opens + writes this session's data
            g_conflict_force_save = false;
            g_vault_conflict = false;
            ImGui::CloseCurrentPopup();
        }
        ImGui::SameLine();
        if (ui::StyledButtonLight("##conflict_cancel", "Cancel", ImVec2(bw, 32.0f)))
        {
            capture_disk_stamp(v);       // accept current on-disk stamp; stop nagging
            g_vault_conflict = false;
            ImGui::CloseCurrentPopup();
        }
        ImGui::EndPopup();
    }
}

static void TickAutosave()
{
    VaultState& v = ActiveVault();
    if (!g_shell.autosave_enabled) return;
    if (g_autosave.suspended) return;
    if (!v.unlocked) return;
    if (g_vault_conflict) return;        // wait for the user to resolve the on-disk conflict
    if (!v.is_dirty()) return;

    const double now = ImGui::GetTime();

    if (now - g_autosave.last_change_time >= 1.2)
    {
        // preserve any error/info status the user should still see
        const bool had_status = !v.status_msg.empty();
        const bool was_error = v.status_is_error;
        const std::string saved_status = v.status_msg;

        save_vault_to_disk(v);
        g_autosave.last_save_time = now;

        if (had_status && (was_error || !saved_status.empty()))
        {
            v.status_msg = saved_status;
            v.status_is_error = was_error;
        }
    }
}

static std::unordered_map<std::string, bool> g_autolock_save_failed_by_vault;
static std::unordered_map<std::string, std::string> g_autolock_recovery_file_by_vault;

static bool write_recovery_snapshot_file(
    const std::vector<Credential>& creds,
    const std::unordered_set<std::string>& user_removed_uuids,
    const std::vector<uint8_t>& master_key,
    const std::string& v_key)
{
    try {
        auto rec_dir_w = cfg::get_recovery_directory_path();
        if (rec_dir_w.empty()) return false;
        std::filesystem::path rec_dir(rec_dir_w);
        std::error_code ec;
        std::filesystem::create_directories(rec_dir, ec);

        int64_t now_ms = helpers::now_unix_ms();
        std::string filename = "vault_recovery_" + std::to_string(now_ms) + ".rec";
        std::filesystem::path rec_file = rec_dir / filename;

        nlohmann::json j;
        nlohmann::json creds_arr = nlohmann::json::array();
        for (const auto& c : creds) {
            // Canonical content fields (one source of truth with the DB blob), plus the
            // uuid + timestamps the snapshot must carry itself — on restore there's no
            // DB row to read those from.
            nlohmann::json cj = cred_ops::to_json(c);
            cj["uuid"]       = c.uuid;
            cj["created_at"] = c.created_at_ms;
            cj["updated_at"] = c.updated_at_ms;
            cj["deleted_at"] = c.deleted_at_ms;
            creds_arr.push_back(std::move(cj));
        }
        j["creds"] = creds_arr;
        nlohmann::json removed_arr = nlohmann::json::array();
        for (const auto& u : user_removed_uuids) {
            removed_arr.push_back(u);
        }
        j["user_removed_uuids"] = removed_arr;
        std::string serialized = j.dump();
        auto enc_blob = enc::encrypt_credential(serialized, master_key, "recovery_snapshot");
        if (!enc_blob.empty()) {
            // PathToU8: bytes_to_file treats its arg as UTF-8 (converts via U8Path);
            // path::string() would hand it ANSI bytes / throw on a non-ASCII profile path.
            const std::string rec_file_u8 = helpers::PathToU8(rec_file);
            if (helpers::bytes_to_file(rec_file_u8.c_str(), enc_blob)) {
                g_autolock_save_failed_by_vault[v_key] = true;
                g_autolock_recovery_file_by_vault[v_key] = rec_file_u8;
                return true;
            }
        }
    }
    catch (...) {}
    return false;
}

static bool restore_recovery_snapshot_if_newer(VaultState& v)
{
    if (!v.unlocked || v.master_key.empty()) return false;

    auto rec_dir_w = cfg::get_recovery_directory_path();
    if (rec_dir_w.empty()) return false;
    std::filesystem::path rec_dir(rec_dir_w);
    std::error_code ec;
    if (!std::filesystem::exists(rec_dir, ec)) return false;

    bool restored_any = false;
    std::vector<std::filesystem::path> rec_files_to_remove;

    for (const auto& entry : std::filesystem::directory_iterator(rec_dir, ec)) {
        if (!entry.is_regular_file()) continue;
        if (entry.path().extension() != ".rec") continue;

        auto enc_blob = helpers::file_to_vec(helpers::PathToU8(entry.path()));
        if (enc_blob.empty()) continue;

        std::string plain = enc::decrypt_credential(enc_blob, v.master_key, "recovery_snapshot");
        if (plain.empty()) continue; // Not this vault's key

        try {
            auto j = nlohmann::json::parse(plain);
            nlohmann::json creds_arr;
            if (j.is_array()) {
                creds_arr = j;
            } else if (j.is_object() && j.contains("creds") && j["creds"].is_array()) {
                creds_arr = j["creds"];
            } else {
                continue;
            }

            for (const auto& it : creds_arr) {
                std::string u = it.value("uuid", "");
                if (u.empty()) continue;

                int64_t rec_updated = it.value("updated_at", int64_t(0));

                Credential* existing = nullptr;
                for (auto& c_item : v.creds) {
                    if (c_item.uuid == u) {
                        existing = &c_item;
                        break;
                    }
                }

                if (existing != nullptr) {
                    // Stale-recovery guard: only overwrite if the snapshot is strictly
                    // newer than the local row; then it fully replaces the content.
                    if (rec_updated > existing->updated_at_ms) {
                        cred_ops::from_json(it, *existing);
                        existing->uuid = u;
                        existing->updated_at_ms = rec_updated;
                        existing->deleted_at_ms = it.value("deleted_at", existing->deleted_at_ms);
                        // created_at_ms: keep the row's original creation time
                        restored_any = true;
                    }
                } else {
                    Credential c;
                    cred_ops::from_json(it, c);
                    c.uuid = u;
                    c.created_at_ms = it.value("created_at", helpers::now_unix_ms());
                    c.updated_at_ms = rec_updated;
                    c.deleted_at_ms = it.value("deleted_at", int64_t(0));  // trashed stays trashed
                    v.creds.push_back(std::move(c));
                    restored_any = true;
                }
            }

            if (j.is_object() && j.contains("user_removed_uuids") && j["user_removed_uuids"].is_array()) {
                for (const auto& u_val : j["user_removed_uuids"]) {
                    if (u_val.is_string()) {
                        v.user_removed_uuids.insert(u_val.get<std::string>());
                    }
                }
            }

            rec_files_to_remove.push_back(entry.path());
        }
        catch (...) {}
    }

    std::string v_key = v.vault_path.empty() ? "default" : v.vault_path;
    if (restored_any) {
        v.dirty = true;
        // Delete the .rec ONLY after the restored state is committed!
        bool committed = save_vault_to_disk(v);
        if (committed) {
            for (const auto& p : rec_files_to_remove) {
                std::filesystem::remove(p, ec);
            }
            g_autolock_save_failed_by_vault[v_key] = false;
        }
    } else if (!rec_files_to_remove.empty()) {
        for (const auto& p : rec_files_to_remove) {
            std::filesystem::remove(p, ec);
        }
        g_autolock_save_failed_by_vault[v_key] = false;
    }

    return restored_any;
}

static bool safe_autolock_save(VaultState& vv)
{
    std::string v_key = vv.vault_path.empty() ? "default" : vv.vault_path;
    if (!vv.is_dirty()) {
        return true;
    }

    // Synchronous save.
    if (save_vault_to_disk(vv)) {
        g_autolock_save_failed_by_vault[v_key] = false;
        return true;
    }

    // Save failed: write an encrypted recovery snapshot synchronously so this
    // session's edits survive to the next unlock.
    //
    // This used to spin up a detached worker that slept 150ms and retried the
    // save. That retry ran cred_ops::save_all on the shared global SQLite handle
    // (g_db) off the main thread, racing vault_db::close() from the lock/overwrite
    // paths — a use-after-free on g_db (and a data race on the status maps, which
    // the render thread reads every frame). The retry bought little: the snapshot
    // is the actual safety net, and writing it here on the calling thread keeps
    // every g_db and map access single-threaded.
    write_recovery_snapshot_file(vv.creds, vv.user_removed_uuids, vv.master_key, v_key);
    g_autolock_save_failed_by_vault[v_key] = true;
    return false;
}

static void TickAutoLock()
{
    VaultState& v = ActiveVault();
    if (!v.unlocked) return;

    const int timeout = cfg::get_auto_lock_timeout();
    if (timeout == 0) return; // "Never" - disabled

    const double now = ImGui::GetTime();
    const ImGuiIO& io = ImGui::GetIO();

    bool has_activity = false;

    // small threshold to ignore sub-pixel jitter
    ImVec2 mouse_delta = ImVec2(io.MousePos.x - g_last_mouse_pos.x, io.MousePos.y - g_last_mouse_pos.y);
    if (fabsf(mouse_delta.x) > 2.0f || fabsf(mouse_delta.y) > 2.0f)
        has_activity = true;
    g_last_mouse_pos = io.MousePos;

    for (int i = 0; i < IM_ARRAYSIZE(io.MouseDown); ++i)
        if (io.MouseDown[i]) has_activity = true;

    if (io.InputQueueCharacters.Size > 0)
        has_activity = true;

    for (int i = ImGuiKey_NamedKey_BEGIN; i < ImGuiKey_NamedKey_END; ++i)
        if (ImGui::IsKeyDown((ImGuiKey)i)) has_activity = true;

    if (has_activity)
    {
        g_last_activity_time = now;
        return;
    }

    if (g_last_activity_time == 0.0)
    {
        g_last_activity_time = now;
        return;
    }

    if (now - g_last_activity_time >= (double)timeout)
    {
        VaultState& vv = ActiveVault();
        safe_autolock_save(vv);
        g_shell.footer_close_anyway = true;
        g_last_activity_time = now;  // reset to prevent repeated triggers
        ui::ShowToast("Vault locked due to inactivity", ui::ToastType::Info);
    }
}

static void TickCredentialExpiry()
{
    VaultState& v = ActiveVault();
    if (!v.unlocked) return;

    static double s_last_expiry_check = 0.0;
    const double now_sec = ImGui::GetTime();
    if (now_sec - s_last_expiry_check < 1.0) return;
    s_last_expiry_check = now_sec;

    const int64_t now_ms = helpers::now_unix_ms();
    bool changed = false;
    std::vector<int> trashed_ids;  // auto-trashed creds to drop from memory after the loop

    for (auto& c : v.creds) {
        if (c.expires_at_ms <= 0) continue;           // no timer or already flagged
        if (c.is_deleted()) continue;                  // already in trash
        if (now_ms < c.expires_at_ms) continue;        // not yet expired

        if (!changed) v.push_undo();  // one snapshot per tick covers all expirations
        changed = true;

        if (c.expiry_action == 0) {
            // mirror a manual trash: persist the soft-delete straight to the DB so it
            // lands in Trash (recoverable), then drop it from memory below. Just setting
            // c.deleted_at_ms here is lost on save (update_credential ignores that column)
            // and would even be restored on the next save (see the restore check in save_vault_to_disk).
            if (!c.uuid.empty())
                cred_ops::remove(c.uuid);
            trashed_ids.push_back(c.id);
            char toast[256];
            snprintf(toast, sizeof(toast), "Timed credential trashed: %s", DisplayTitle(c.title));
            ui::ShowToast(toast, ui::ToastType::Destruct);
        } else {
            // flag only: negate expires_at_ms to mark as expired without trashing
            c.expires_at_ms = -c.expires_at_ms;
            c.updated_at_ms = now_ms;
            char toast[256];
            snprintf(toast, sizeof(toast), "Credential expired: %s", DisplayTitle(c.title));
            ui::ShowToast(toast, ui::ToastType::Error);
        }
    }

    // erase auto-trashed creds from memory after iterating (mirrors manual delete);
    // leaving them in v.creds would make the next save restore them out of Trash
    if (!trashed_ids.empty()) {
        std::unordered_set<int> drop(trashed_ids.begin(), trashed_ids.end());
        v.creds.erase(
            std::remove_if(v.creds.begin(), v.creds.end(),
                [&](const Credential& c) { return drop.count(c.id) != 0; }),
            v.creds.end());
    }

    if (changed) {
        VaultMarkChanged(v, "EXPIRY");
        g_autosave.last_change_time = ImGui::GetTime();
        // refresh the view so trashed/expired creds drop out live (mirrors manual trash)
        rebuild_groups(g_shell, v.creds);
        rebuild_tags(g_shell, v.creds);
        ui::ForgetVaultRowState(GetActiveVaultKey());
    }
}

static void do_undo(VaultState& v)
{
    v.clear_status();

    if (!v.unlocked)
    {
        v.set_status("Vault is locked.", true);
        return;
    }

    if (v.undo_stack.empty())
    {
        v.set_status("Nothing to undo.", true);
        return;
    }

    const std::string snap = v.undo_stack.back();
    v.undo_stack.pop_back();

    // record which saved rows this undo drops from memory (e.g. undoing an add that
    // was already saved). Save hard-deletes only UUIDs in this set. Entries the user
    // permanently deleted from Trash are dropped from the restored snapshot.
    std::vector<Credential> before = v.creds;

    v.apply_snapshot_json(snap);
    cred_ops::reconcile_after_undo(before, v.creds, v.user_removed_uuids, v.purged_uuids);

    for (auto& c : before)
        secure_clear_credential(c);
    before.clear();

    ui::ForgetVaultRowState(GetActiveVaultKey());

    g_autosave.last_change_time = ImGui::GetTime();

    VaultRecomputeDirty(v);

    v.set_status("Undo applied.", false);
}

static void render_locked_screen()
{
    VaultState& v = ActiveVault();

    if (v.tofa_pending)
    {
        static std::string s_tofa_code;

        render::BeginCenteredColumn("##tofa_col", 400.0f);
        ImGui::Dummy(ImVec2(0, 80));
        render::BeginSoftContainer(20.0f, 10.0f);

        ImGui::Dummy(ImVec2(0, 8));
        ImGui::PushFont(render::FontLarge);
        ImGui::TextUnformatted("Vault Two-Factor Authentication");
        ImGui::PopFont();

        ImGui::Dummy(ImVec2(0, 4));
        ImGui::TextWrapped("Enter the 6-digit code from your authenticator app, or a recovery code.");
        ImGui::Dummy(ImVec2(0, 8));

        ImGui::SetNextItemWidth(-1);
        bool enter = ui::InputTextString(
            "##tofa_input", &s_tofa_code,
            ImGuiInputTextFlags_EnterReturnsTrue
        );

        ImGui::Dummy(ImVec2(0, 6));

        bool canVerify = !s_tofa_code.empty();
        float btnW = (ImGui::GetContentRegionAvail().x - ImGui::GetStyle().ItemSpacing.x) * 0.5f;

        if (!canVerify) ImGui::BeginDisabled();
        bool verify = ui::StyledButtonLight("##tofa_verify", "Verify", ImVec2(btnW, 34.0f));
        if (!canVerify) ImGui::EndDisabled();

        ImGui::SameLine();

        if (ui::StyledButtonLight("##tofa_cancel", "Cancel", ImVec2(btnW, 34.0f)))
        {
            s_tofa_code.clear();
            vault_db::close();
            v.clear_sensitive();
            secure_clear_credentials(v.creds);
            secure_clear_undo_stack(v.undo_stack);
            v.vault_path.clear();
        }

        if ((enter && canVerify) || verify)
        {
            complete_2fa_unlock(s_tofa_code, v);
            if (v.unlocked)
            {
                s_tofa_code.clear();
                rebuild_groups(g_shell, v.creds); rebuild_tags(g_shell, v.creds);
                ui::ForgetVaultRowState(GetActiveVaultKey());
            }
        }

        if (!v.status_msg.empty())
        {
            ImGui::Dummy(ImVec2(0, 4));
            if (v.status_is_error) ImGui::TextColored(colors::Red, "%s", v.status_msg.c_str());
            else                   ImGui::TextColored(colors::Green, "%s", v.status_msg.c_str());
        }

        ImGui::Dummy(ImVec2(0, 8));
        render::EndSoftContainer();
        render::EndCenteredColumn();
        return;
    }

    static std::vector<std::string> s_pw;
    static std::vector<std::string> s_cached_vaults;
    static int s_selected_vault_idx = -1;
    static std::string s_search_filter;


    if ((int)s_pw.size() < (int)g_tabs.size())
        s_pw.resize(g_tabs.size());

    const int ti = ImClamp(g_active_tab, 0, (int)g_tabs.size() - 1);

    render::BeginCenteredColumn("##locked_col", 450.0f);
    ImGui::Dummy(ImVec2(0, 50));
    render::BeginSoftContainer(20.0f, 10.0f);

    {
        std::string cur_v_key = v.vault_path.empty() ? "default" : v.vault_path;
        if (g_autolock_save_failed_by_vault[cur_v_key]) {
            ImGui::PushStyleColor(ImGuiCol_Text, colors::Orange);
            ImGui::TextWrapped("Warning: Auto-lock save failed. An encrypted recovery snapshot was created and will be restored when unlocked.");
            ImGui::PopStyleColor();
            ImGui::Dummy(ImVec2(0, 6));
        }
    }

    if (s_cached_vaults.empty())
        s_cached_vaults = build_vault_list();


    {
        static bool s_auto_open_done = false;
        if (!s_auto_open_done)
        {
            s_auto_open_done = true;
            if (g_shell.auto_open_vault
                && cfg::_path != "NONE" && !cfg::_path.empty()
                && helpers::file_exists(cfg::_path))
            {
                v.vault_path = cfg::_path;
                for (int i = 0; i < (int)s_cached_vaults.size(); i++)
                {
                    if (s_cached_vaults[i] == cfg::_path)
                    {
                        s_selected_vault_idx = i;
                        break;
                    }
                }
            }
        }
    }

    // add to recents, make it the active path and select it in the list (no unlock)
    auto select_existing_vault = [&](const std::string& path)
    {
        cfg::add_recent_vault(path);
        v.vault_path = path;
        s_cached_vaults = build_vault_list();
        s_selected_vault_idx = -1;
        for (int i = 0; i < (int)s_cached_vaults.size(); i++)
            if (s_cached_vaults[i] == path) { s_selected_vault_idx = i; break; }
    };

    auto create_vault_at = [&](const std::string& path)
    {
        if (path.empty()) return;

        // Never overwrite. If something is already there, offer to open it (if it's a
        // vault) or refuse; there is deliberately no replace option.
        std::error_code ec;
        if (std::filesystem::exists(helpers::U8Path(path), ec))
        {
            if (vault_db::looks_like_vault(path))
            {
                if (MessageBoxA(GetActiveWindow(), "A vault already exists there.\n\nOpen it instead?",
                                "Password Defense", MB_YESNO | MB_ICONQUESTION) == IDYES)
                {
                    select_existing_vault(path);
                    // the typed password was meant for a new vault; don't reuse it here
                    sodium_memzero(s_pw[ti].data(), s_pw[ti].size());
                    s_pw[ti].clear();
                    v.set_status("Enter this vault's password to unlock it.", false);
                }
            }
            else
            {
                v.set_status("A file that isn't a vault already exists there. Choose a different name.", true);
            }
            return;
        }

        if (s_pw[ti].empty()) { v.set_status("Enter a password to create a new vault.", true); return; }
        v.vault_path = path;
        create_new_vault_on_disk(v.vault_path, s_pw[ti], v);
        if (v.unlocked)
        {
            cfg::_path = v.vault_path; cfg::update_db_path();
            cfg::add_recent_vault(v.vault_path);
            sodium_memzero(s_pw[ti].data(), s_pw[ti].size());
            s_pw[ti].clear();
            rebuild_groups(g_shell, v.creds); rebuild_tags(g_shell, v.creds);
            ui::ForgetVaultRowState(GetActiveVaultKey());
        }
        s_cached_vaults = build_vault_list();
        s_selected_vault_idx = -1;
    };

    ImGui::Dummy(ImVec2(0, 8));
    {
        char headerBuf[128];
        int total_vaults = (int)s_cached_vaults.size();
        snprintf(headerBuf, sizeof(headerBuf), "Vaults (%d)", total_vaults);
        ImGui::PushFont(render::FontRegular);
        ImGui::TextUnformatted(headerBuf);
        ImGui::PopFont();

        const float icon = 34.0f;  // match input field height
        const float gap = ImGui::GetStyle().ItemSpacing.x;
        const float reservedRight = (icon * 3.0f) + (gap * 3.0f);

        float avail = ImGui::GetContentRegionAvail().x;
        float searchW = ImMax(120.0f, avail - reservedRight);

        ImGui::SetNextItemWidth(searchW);
        ui::InputTextString("Search in this folder", &s_search_filter);
        ImGui::SameLine();

        float labelAreaH = ImGui::GetFontSize() * 0.82f + 2.0f;
        float btnY = ImGui::GetCursorPosY() + labelAreaH;
        ImGui::SetCursorPosY(btnY);

        if (ui::IconButtonSquare("refresh_list", ICON_MDI_REFRESH, icon, true))
        {
            s_cached_vaults = build_vault_list();
            s_selected_vault_idx = -1;
        }
        if (ImGui::IsItemHovered()) ui::SetTooltipPadded("Refresh vault list");

        ImGui::SameLine();
        ImGui::SetCursorPosY(btnY);

        if (ui::IconButtonSquare("open_from", ICON_MDI_FOLDER_OPEN, icon, true))
        {
            std::string picked = PickOpenFilePath_DB();
            if (!picked.empty())
                select_existing_vault(picked);
        }
        if (ImGui::IsItemHovered()) ui::SetTooltipPadded("Open a vault from a folder (e.g. your synced drive)");

        ImGui::SameLine();
        ImGui::SetCursorPosY(btnY);

        if (ui::IconButtonSquare("add_tolist", ICON_MDI_FILE_PLUS, icon, true))
            ImGui::OpenPopup("##new_vault_menu");
        if (ImGui::IsItemHovered()) ui::SetTooltipPadded("Create new vault");

        {
            bool dark = g_shell.dark_theme;
            ImGui::PushStyleVar(ImGuiStyleVar_WindowPadding, ImVec2(8, 8));
            ImGui::PushStyleVar(ImGuiStyleVar_PopupRounding, 8.0f);
            ImGui::PushStyleVar(ImGuiStyleVar_PopupBorderSize, 1.0f);
            ImGui::PushStyleVar(ImGuiStyleVar_ItemSpacing, ImVec2(8, 6));
            ImGui::PushStyleColor(ImGuiCol_PopupBg, dark ? theme::PopupBg.dark : theme::PopupBg.light);
            ImGui::PushStyleColor(ImGuiCol_Border, dark ? theme::PopupBorder.dark : theme::PopupBorder.light);
            if (ImGui::BeginPopup("##new_vault_menu"))
            {
                if (ImGui::MenuItem("New beside app"))
                    create_vault_at(new_db_path());
                if (ImGui::MenuItem("New at location..."))
                    create_vault_at(PickSaveFilePath_DB());
                ImGui::EndPopup();
            }
            ImGui::PopStyleColor(2);
            ImGui::PopStyleVar(4);
        }
    }

    ImGui::Dummy(ImVec2(0, 4)); // tighter than 6/8

    std::vector<int> filtered_indices;
    filtered_indices.reserve(s_cached_vaults.size());

    for (int i = 0; i < (int)s_cached_vaults.size(); i++)
    {
        std::string filename = helpers::Basename(s_cached_vaults[i]);

        if (s_search_filter.empty() ||
            ImStristr(filename.c_str(), nullptr, s_search_filter.c_str(), nullptr))
        {
            filtered_indices.push_back(i);
        }
    }

    const float footerH = 68.0f;     // taller to fit outlined input + label area
    const float statusH = (!v.status_msg.empty()) ? 20.0f : 0.0f;

    float listAvail = ImGui::GetContentRegionAvail().y - footerH - statusH - 8.0f;
    float listH = ImClamp(listAvail, 160.0f, 215.0f);  // cap so the screen stays "picker"-sized

    const float rowH = 32.0f;

    ImGui::BeginChild("##vault_list", ImVec2(-1, listH));

    if (filtered_indices.empty())
    {
        float h = ImGui::GetContentRegionAvail().y;
        ImGui::Dummy(ImVec2(0, h * 0.35f));
        ImGui::PushStyleColor(ImGuiCol_Text, ImGui::GetColorU32(ImGuiCol_TextDisabled));

        const char* emptyMsg = s_cached_vaults.empty()
            ? "No vaults found next to the exe."
            : "No vaults match search.";

        float msgW = ImGui::CalcTextSize(emptyMsg).x;
        ImGui::SetCursorPosX((ImGui::GetContentRegionAvail().x - msgW) * 0.5f);
        ImGui::TextUnformatted(emptyMsg);

        if (s_cached_vaults.empty())
        {
            ImGui::Dummy(ImVec2(0, 4));
            const char* hint = "Enter a password and click " ICON_MDI_FILE_PLUS " to create one";
            float hintW = ImGui::CalcTextSize(hint).x;
            ImGui::SetCursorPosX((ImGui::GetContentRegionAvail().x - hintW) * 0.5f);
            ImGui::PushFont(render::FontSmall);
            ImGui::TextUnformatted(hint);
            ImGui::PopFont();
        }

        ImGui::PopStyleColor();
    }
    else
    {
        std::unordered_set<std::string> recent_set;  // recent entries can be right-click removed
        for (const auto& p : cfg::get_recent_vaults())
            recent_set.insert(norm_vault_path(p));

        const std::filesystem::path exe_dir = exe_dir_path();

        struct VaultGroup { std::string label; std::vector<int> indices; };
        std::vector<VaultGroup> groups;
        auto bucket_for = [&](const std::string& label) -> std::vector<int>* {
            for (auto& g : groups) if (g.label == label) return &g.indices;
            groups.push_back({ label, {} });
            return &groups.back().indices;
        };
        for (int idx : filtered_indices)
        {
            std::string label = vault_group_label(s_cached_vaults[idx], exe_dir);
            bucket_for(label)->push_back(idx);
        }

        std::stable_sort(groups.begin(), groups.end(),
            [](const VaultGroup& a, const VaultGroup& b) {
                int pa = vault_group_priority(a.label);
                int pb = vault_group_priority(b.label);
                if (pa != pb) return pa < pb;
                return a.label < b.label;
            });

        for (size_t gi = 0; gi < groups.size(); ++gi)
        {
            const VaultGroup& g = groups[gi];

            if (gi > 0) ImGui::Dummy(ImVec2(0, 4));

            ImGui::PushFont(render::FontSmall);
            ImGui::PushStyleColor(ImGuiCol_Text, ImGui::GetStyleColorVec4(ImGuiCol_TextDisabled));
            ImGui::SetCursorPosX(ImGui::GetCursorPosX() + 4.0f);
            ImGui::TextUnformatted(g.label.c_str());
            ImGui::PopStyleColor();
            ImGui::PopFont();

            ImGui::Indent(12.0f);

            for (int vaultIdx : g.indices)
            {
                const std::string& vaultPath = s_cached_vaults[vaultIdx];
                std::string filename = helpers::Basename(vaultPath);

                bool is_selected = (s_selected_vault_idx == vaultIdx);
                bool exists      = helpers::file_exists(vaultPath);
                bool is_recent   = recent_set.count(norm_vault_path(vaultPath)) > 0;

                std::string label = filename;
                if (!exists) label += "   (missing)";
                // same filename in different groups → same ImGui ID; disambiguate with index
                label += "##v" + std::to_string(vaultIdx);

                if (!exists)
                    ImGui::PushStyleColor(ImGuiCol_Text, ImGui::GetStyleColorVec4(ImGuiCol_TextDisabled));
                // declared in imgui_widgets.cpp; left-aligns label so filenames sit under their group header
                extern const ImGuiSelectableFlags PDSelectableFlags_LeftAlignText;
                bool clicked = ImGui::Selectable2(label.c_str(), is_selected,
                                                  PDSelectableFlags_LeftAlignText,
                                                  ImVec2(0, rowH));
                if (!exists)
                    ImGui::PopStyleColor();

                std::string hint = vault_path_hint(vaultPath, exe_dir, g.label);
                if (!hint.empty())
                {
                    ImGui::PushFont(render::FontSmall);
                    const ImVec2 ts = ImGui::CalcTextSize(hint.c_str());
                    const ImVec2 rmin = ImGui::GetItemRectMin();
                    const ImVec2 rmax = ImGui::GetItemRectMax();
                    const float x = rmax.x - ts.x - 10.0f;
                    const float y = rmin.y + (rmax.y - rmin.y - ts.y) * 0.5f;
                    const ImU32 col = ImGui::GetColorU32(ImGuiCol_TextDisabled);
                    ImGui::GetWindowDrawList()->AddText(ImVec2(x, y), col, hint.c_str());
                    ImGui::PopFont();
                }

                if (clicked)
                {
                    if (exists)
                    {
                        s_selected_vault_idx = vaultIdx;
                        v.vault_path = vaultPath;
                    }
                    else
                    {
                        v.set_status("Vault file not found (moved, deleted, or sync offline).", true);
                    }
                }

                if (ImGui::IsItemHovered(ImGuiHoveredFlags_Stationary))
                    ui::SetTooltipPadded("%s", vaultPath.c_str());

                // PushStyleVar before BeginPopupContextItem so the popup window picks up the padding
                ImGui::PushStyleVar(ImGuiStyleVar_WindowPadding, ImVec2(10, 8));
                ImGui::PushStyleVar(ImGuiStyleVar_FramePadding,  ImVec2(8, 4));
                if (is_recent && ImGui::BeginPopupContextItem())
                {
                    if (ImGui::MenuItem("Remove from list"))
                    {
                        cfg::remove_recent_vault(vaultPath);
                        s_cached_vaults = build_vault_list();
                        s_selected_vault_idx = -1;
                    }
                    ImGui::EndPopup();
                }
                ImGui::PopStyleVar(2);

                if (exists && ImGui::IsItemHovered() && ImGui::IsMouseDoubleClicked(0))
                {
                    s_selected_vault_idx = vaultIdx;
                    v.vault_path = vaultPath;

                    if (!s_pw[ti].empty())
                    {
                        load_vault_from_disk(v.vault_path, s_pw[ti], v);
                        if (v.unlocked)
                        {
                            sodium_memzero(s_pw[ti].data(), s_pw[ti].size());
                            s_pw[ti].clear();

                            cfg::_path = v.vault_path;
                            cfg::update_db_path();
                            cfg::add_recent_vault(v.vault_path);

                            rebuild_groups(g_shell, v.creds); rebuild_tags(g_shell, v.creds);
                            ui::ForgetVaultRowState(GetActiveVaultKey());
                        }
                    }
                    else
                    {
                        v.set_status("Enter password to unlock.", true);
                    }
                }
            }

            ImGui::Unindent(12.0f);
        }
    }

    ImGui::EndChild();

    ImGui::Dummy(ImVec2(0, 6)); // tight spacing between list and footer

    {
        bool hasVault = !v.vault_path.empty();
        bool hasPw = !s_pw[ti].empty();
        bool canUnlock = hasVault && hasPw;

        static bool s_show_pw = false;

        const float icon = 34.0f; // match input field height
        const float gap = ImGui::GetStyle().ItemSpacing.x;

        float avail = ImGui::GetContentRegionAvail().x;
        float pwW = ImMax(140.0f, avail - (icon * 2.0f) - (gap * 2.0f));

        ImGui::SetNextItemWidth(pwW);
        bool enterPressed;
        if (s_show_pw)
        {
            enterPressed = ui::InputTextString(
                "Vault Password##vault_pw",
                &s_pw[ti],
                ImGuiInputTextFlags_EnterReturnsTrue
            );
        }
        else
        {
            enterPressed = ui::InputTextPasswordReveal(
                "Vault Password##vault_pw",
                &s_pw[ti],
                ImGuiInputTextFlags_EnterReturnsTrue
            );
        }

        ImGui::SameLine();

        float labelAreaH = ImGui::GetFontSize() * 0.82f + 2.0f;
        float btnY = ImGui::GetCursorPosY() + labelAreaH;
        ImGui::SetCursorPosY(btnY);

        if (ui::IconButtonSquare("show_pw", s_show_pw ? ICON_MDI_EYE_OFF : ICON_MDI_EYE, icon, true))
            s_show_pw = !s_show_pw;

        ImGui::SameLine();
        ImGui::SetCursorPosY(btnY);

        if (!canUnlock) ImGui::BeginDisabled();
        bool clickUnlock = ui::IconButtonSquare("unlock_vault", ICON_MDI_LOCK_OPEN, icon, true);
        if (!canUnlock) ImGui::EndDisabled();

        if ((enterPressed && canUnlock) || clickUnlock)
        {
            if (!v.vault_path.empty())
            {
                load_vault_from_disk(v.vault_path, s_pw[ti], v);
                if (v.unlocked)
                {
                    sodium_memzero(s_pw[ti].data(), s_pw[ti].size());
                    s_pw[ti].clear();

                    cfg::_path = v.vault_path;
                    cfg::update_db_path();
                    cfg::add_recent_vault(v.vault_path);

                    rebuild_groups(g_shell, v.creds); rebuild_tags(g_shell, v.creds);
                    ui::ForgetVaultRowState(GetActiveVaultKey());
                }
            }
            else
            {
                v.set_status("Please select a vault first.", true);
            }
        }

        if (!hasVault && ImGui::IsItemHovered(ImGuiHoveredFlags_Stationary))
            ui::SetTooltipPadded("Select a vault first.");
        if (hasVault && !hasPw && ImGui::IsItemHovered(ImGuiHoveredFlags_Stationary))
            ImGui::SetTooltip("Enter your password.");
    }

    // ============================================================
    // Windows Hello unlock option
    // ============================================================
    // Enroll / disable now lives in Settings -> Session Security. The lock screen
    // only offers the unlock action for an already-enrolled vault.
    {
        // Availability hits WinRT (spawns a thread), so probe it once.
        static int s_hello_avail = -1;
        if (s_hello_avail < 0) s_hello_avail = win_hello::IsAvailable() ? 1 : 0;

        if (s_hello_avail == 1 && !v.unlocked)
        {
            bool enrolled = !v.vault_path.empty() && win_hello::HasSecret(v.vault_path);
            if (enrolled)
            {
                ImGui::Dummy(ImVec2(0, 4));
                float w = ImGui::GetContentRegionAvail().x;
                if (ui::StyledButton("##hello_unlock", ICON_MDI_FINGERPRINT "  Unlock with Windows Hello", ImVec2(w, 32)))
                {
                    // The Hello prompt is an unowned system dialog. Drop "always
                    // on top" for its duration so a topmost main window can't bury
                    // it (which looked like a freeze), and let the broker process
                    // take the foreground so it pops to the front on its own.
                    // (Parenting it to our HWND instead deadlocks - see win_hello.h.)
                    const bool was_topmost = g_shell.always_on_top;
                    if (was_topmost)
                        ::SetWindowPos(render::hwnd, HWND_NOTOPMOST, 0, 0, 0, 0,
                                       SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE);
                    // AllowSetForegroundWindow grants only a single foreground
                    // steal, so a wrong-PIN *reprompt* would open behind us. Our UI
                    // thread is blocked for the whole prompt, so we can't re-grant
                    // between tries - instead drop the system foreground-lock
                    // timeout to 0 for the duration (restored after) so EVERY
                    // (re)prompt can come forward.
                    DWORD prev_fg_timeout = 0;
                    ::SystemParametersInfoW(SPI_GETFOREGROUNDLOCKTIMEOUT, 0, &prev_fg_timeout, 0);
                    ::SystemParametersInfoW(SPI_SETFOREGROUNDLOCKTIMEOUT, 0, (PVOID)0, SPIF_SENDCHANGE);
                    ::AllowSetForegroundWindow(ASFW_ANY);
                    const bool verified = win_hello::Verify(L"Unlock your Password Defense vault");
                    ::SystemParametersInfoW(SPI_SETFOREGROUNDLOCKTIMEOUT, 0,
                                            (PVOID)(UINT_PTR)prev_fg_timeout, SPIF_SENDCHANGE);
                    if (was_topmost)
                        ::SetWindowPos(render::hwnd, HWND_TOPMOST, 0, 0, 0, 0,
                                       SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE);
                    if (verified)
                    {
                        auto pw = win_hello::LoadSecret(v.vault_path);
                        if (pw)
                        {
                            load_vault_from_disk(v.vault_path, *pw, v);
                            sodium_memzero(pw->data(), pw->size());  // don't linger
                            if (v.unlocked)
                            {
                                sodium_memzero(s_pw[ti].data(), s_pw[ti].size());
                                s_pw[ti].clear();
                                cfg::_path = v.vault_path;
                                cfg::update_db_path();
                                cfg::add_recent_vault(v.vault_path);
                                rebuild_groups(g_shell, v.creds); rebuild_tags(g_shell, v.creds);
                                ui::ForgetVaultRowState(GetActiveVaultKey());
                            }
                            else
                            {
                                // Stored secret no longer opens the vault (e.g. the master
                                // password changed) - drop it so we don't keep offering a
                                // dead credential.
                                win_hello::DeleteSecret(v.vault_path);
                                v.set_status("Saved Windows Hello sign-in is out of date — enter your password.", true);
                            }
                        }
                    }
                }
            }
        }
    }

    {
        static bool s_show_recovery = false;
        static std::string s_recovery_input;

        bool vault_has_recovery = false;
        if (!v.vault_path.empty()) {
            if (vault_db::is_open())
                vault_has_recovery = vault_db::has_recovery_key();
            else if (vault_db::exists(v.vault_path) && vault_db::init(v.vault_path)) {
                vault_has_recovery = vault_db::has_recovery_key();
                vault_db::close();
            }
        }

        if (vault_has_recovery)
        {
            ImGui::Dummy(ImVec2(0, 4));

            {
                const char* linkLabel = s_show_recovery ? "Use password instead" : "Use Recovery Key";
                const char* chevron = " " ICON_MDI_CHEVRON_DOWN;
                ImVec2 textSz = ImGui::CalcTextSize(linkLabel);
                ImVec2 chevSz = ImGui::CalcTextSize(chevron);
                ImVec2 totalSz(textSz.x + chevSz.x, textSz.y);

                ImVec2 pos = ImGui::GetCursorScreenPos();
                ImGui::InvisibleButton("##recovery_link", totalSz);
                bool clicked = ImGui::IsItemClicked();
                bool hovered = ImGui::IsItemHovered();

                ImU32 col = ImGui::GetColorU32(hovered ? ImGuiCol_Text : ImGuiCol_TextDisabled);
                ImDrawList* dl = ImGui::GetWindowDrawList();
                dl->AddText(pos, col, linkLabel);
                dl->AddText(ImVec2(pos.x + textSz.x, pos.y), col, chevron);

                if (hovered)
                {
                    float y = pos.y + textSz.y + 1.0f;
                    dl->AddLine(ImVec2(pos.x, y), ImVec2(pos.x + textSz.x, y), col, 1.0f);
                }

                if (clicked)
                {
                    s_show_recovery = !s_show_recovery;
                    s_recovery_input.clear();
                }
            }

            if (s_show_recovery)
            {
                ImGui::Dummy(ImVec2(0, 4));
                float btnW = 75.0f;
                float gap = ImGui::GetStyle().ItemSpacing.x;
                ImGui::SetNextItemWidth(ImGui::GetContentRegionAvail().x - btnW - gap);
                bool enterRec = ui::InputTextString(
                    "Recovery Key##rec_input", &s_recovery_input,
                    ImGuiInputTextFlags_EnterReturnsTrue);

                ImGui::SameLine();
                float labelAreaH = ImGui::GetFontSize() * 0.82f + 2.0f;
                ImGui::SetCursorPosY(ImGui::GetCursorPosY() + labelAreaH);

                bool canRecover = !s_recovery_input.empty() && !v.vault_path.empty();
                if (!canRecover) ImGui::BeginDisabled();
                bool clickRecover = ui::StyledButtonLight("##recover_btn", "Recover", ImVec2(btnW, 34.0f));
                if (!canRecover) ImGui::EndDisabled();

                if ((enterRec && canRecover) || clickRecover)
                {
                    std::string clean;
                    for (char ch : s_recovery_input)
                        if (ch != '-' && ch != ' ') clean += ch;

                    std::vector<uint8_t> recovery_raw = enc::hex_to_bytes(clean);
                    enc::secure_zero(clean);

                    if (recovery_raw.size() == 32)
                    {
                        if (!vault_db::is_open())
                            vault_db::init(v.vault_path);

                        std::vector<uint8_t> rec_enc_key(32);
                        crypto_generichash(rec_enc_key.data(), 32,
                                           recovery_raw.data(), 32, nullptr, 0);
                        enc::secure_zero(recovery_raw);

                        auto blob = vault_db::get_recovery_blob();
                        std::string mk_hex = enc::decrypt_credential(blob, rec_enc_key, "vault-recovery");
                        enc::secure_zero(rec_enc_key);

                        if (!mk_hex.empty())
                        {
                            std::vector<uint8_t> master_key = enc::hex_to_bytes(mk_hex);
                            enc::secure_zero(mk_hex);

                            auto creds = cred_ops::load_all(master_key);

                            v.master_key = std::move(master_key);
                            lock_key(v.master_key);
                            v.session_password.clear();  // no password known after recovery
                            v.set_creds_from_db(std::move(creds));
                            v.tofa_pending = false;  // recovery bypasses 2FA

                            // same rule as password unlock: readable rows only
                            int days = cfg::get_trash_retention_days();
                            if (days > 0) {
                                int64_t cutoff = helpers::now_unix_ms() - (int64_t)days * time_ms::DAY;
                                cred_ops::purge_trash_older_than(v.master_key, cutoff);
                            }

                            VaultMarkSaved(v);
                            secure_clear_undo_stack(v.undo_stack);
                            v.unlocked = true;

                            ui::SetRepromptMasterPassword("");
                            ui::ResetRepromptLockout();

                            g_autosave.last_change_time = ImGui::GetTime();
                            g_autosave.last_save_time = ImGui::GetTime();
                            g_last_activity_time = ImGui::GetTime();

                            rebuild_groups(g_shell, v.creds); rebuild_tags(g_shell, v.creds);
                            ui::ForgetVaultRowState(GetActiveVaultKey());

                            s_recovery_input.clear();
                            s_show_recovery = false;
                            restore_recovery_snapshot_if_newer(v);
                            set_unlocked_status(v, /*via_recovery=*/true);
                            ui::ShowToast("Vault unlocked via recovery key", ui::ToastType::Success);
                        }
                        else
                        {
                            v.set_status("Invalid recovery key.", true);
                        }
                    }
                    else
                    {
                        enc::secure_zero(recovery_raw);
                        v.set_status("Invalid recovery key format.", true);
                    }
                }
            }
        }
    }

    if (!v.status_msg.empty())
    {
        ImGui::Dummy(ImVec2(0, 4));
        if (v.status_is_error) ImGui::TextColored(colors::Red, "%s", v.status_msg.c_str());
        else                   ImGui::TextColored(colors::Green, "%s", v.status_msg.c_str());
    }

    ImGui::Dummy(ImVec2(0, 8));

    render::EndSoftContainer();

    render::EndCenteredColumn();
}

static void render_settings_modal()
{
    const float SETTINGS_MODAL_WIDTH = 660.0f;
    const float SETTINGS_MODAL_HEIGHT = 550.0f;
    const ImVec2 SETTINGS_MODAL_PADDING = ImVec2(20.0f, 20.0f);

    ImVec2 center = ImGui::GetMainViewport()->GetCenter();
    ImGui::SetNextWindowPos(center, ImGuiCond_Always, ImVec2(0.5f, 0.5f));
    ImGui::SetNextWindowSize(ImVec2(SETTINGS_MODAL_WIDTH, SETTINGS_MODAL_HEIGHT), ImGuiCond_Always);

    const bool dark = g_shell.dark_theme;
    const ImU32 popupBg = dark ? theme::ModalBg.dark : theme::ModalBg.light;
    const ImU32 dimBg = colors::DimOverlayLight;

    ImGui::PushStyleVar(ImGuiStyleVar_WindowPadding, SETTINGS_MODAL_PADDING);
    ImGui::PushStyleVar(ImGuiStyleVar_WindowRounding, 10.0f);
    ImGui::PushStyleVar(ImGuiStyleVar_FramePadding, ImVec2(8, 6));
    ImGui::PushStyleColor(ImGuiCol_PopupBg, popupBg);
    ImGui::PushStyleColor(ImGuiCol_ModalWindowDimBg, dimBg);

    if (ImGui::BeginPopupModal("Settings###settings_modal", nullptr, ImGuiWindowFlags_NoTitleBar | ImGuiWindowFlags_NoMove | ImGuiWindowFlags_NoResize))
    {
        ui::RenderSettingsPage(g_shell);
        ImGui::EndPopup();
    }

    ImGui::PopStyleColor(2);
    ImGui::PopStyleVar(3);
}

static void render_unlocked_screen()
{
    ActiveTab();
    SyncShellTabsFromVaultTabs();

    RECT screen_rect;
    GetWindowRect(GetDesktopWindow(), &screen_rect);

    const float x = float(screen_rect.right - WINDOW_WIDTH) * 0.5f;
    const float y = float(screen_rect.bottom - WINDOW_HEIGHT) * 0.5f;

    ImGui::SetNextWindowPos(ImVec2(x, y), ImGuiCond_Once);
    ImGui::SetNextWindowSize(ImVec2(WINDOW_WIDTH, WINDOW_HEIGHT), ImGuiCond_Always);

    ui::BeginShell(g_shell, "Password Manager");

    const int prev_active_tab = g_active_tab;
    ApplyShellActiveTab();

    if (g_active_tab != prev_active_tab)
    {
        g_shell.footer_close_confirming = false;
        g_shell.footer_close_anyway = false;
        g_shell.footer_close_cancel = false;
    }

    VaultState& v = ActiveVault();
    const uint32_t activeVaultKey = GetActiveVaultKey();

    if ((g_shell.active_screen == ui::Screen::Settings ||
         g_shell.active_screen == ui::Screen::Unlocked) && v.unlocked)
    {
        std::unordered_map<std::string, int> pw_freq;
        for (const auto& c : v.creds) {
            if (!c.is_deleted() && c.type == CredType::Password && !c.password.empty())
                pw_freq[c.password]++;
        }
        int reused = 0;
        g_shell.sec_reused_ids.clear();
        for (const auto& c : v.creds) {
            if (!c.is_deleted() && c.type == CredType::Password && !c.password.empty() && pw_freq[c.password] > 1) {
                reused++;
                g_shell.sec_reused_ids.insert(c.id);
            }
        }

        int weak = 0;
        g_shell.sec_weak_ids.clear();
        for (const auto& c : v.creds) {
            if (!c.is_deleted() && c.type == CredType::Password && !c.password.empty())
                if (helpers::analyze_password(c.password).score <= 1) {
                    weak++;
                    g_shell.sec_weak_ids.insert(c.id);
                }
        }

        g_shell.sec_reused_count  = reused;
        g_shell.sec_weak_count    = weak;

        int aging = 0;
        g_shell.sec_aging_ids.clear();
        {
            int64_t now_ms = helpers::now_unix_ms();
            int64_t max_age_ms = (int64_t)g_shell.password_max_age_days * 24 * 3600 * 1000LL;
            for (const auto& c : v.creds) {
                if (!c.is_deleted() && c.type == CredType::Password && !c.password.empty()) {
                    int64_t pw_set_at = c.created_at_ms;
                    if (!c.password_history.empty() && c.password_history[0].changed_at_ms > 0)
                        pw_set_at = c.password_history[0].changed_at_ms;

                    if (pw_set_at > 0 && (now_ms - pw_set_at) > max_age_ms) {
                        aging++;
                        g_shell.sec_aging_ids.insert(c.id);
                    }
                }
            }
        }
        g_shell.sec_aging_count = aging;

        // acquire pairs with the release in the background thread
        if (g_shell.sec_breach_done.load(std::memory_order_acquire)) {
            g_shell.sec_exposed_ids   = std::move(g_shell.sec_exposed_ids_staging);
            g_shell.sec_exposed_count = g_shell.sec_exposed_count_staging;
            g_shell.sec_breach_error  = std::move(g_shell.sec_breach_error_staging);
            g_shell.sec_breach_done.store(false, std::memory_order_relaxed);
        }

        // only contacts pwnedpasswords.com if the user opted in
        if (g_shell.sec_breach_trigger && !g_shell.sec_breach_checking) {
            g_shell.sec_breach_trigger = false;
            if (cfg::get_online_breach_check())
                CheckBreachedPasswords(g_shell, v.creds);
            else
                g_shell.sec_breach_error = "Online breach check is disabled. Enable it in Settings > Security > Network & Privacy.";
        }
    }

    if (!v.unlocked &&
        g_shell.active_screen != ui::Screen::Locked)
    {
        g_shell.settings_modal_open = false;
        ResetScreen(g_shell, ui::Screen::Locked);
    }
    else if (v.unlocked && g_shell.active_screen == ui::Screen::Locked)
    {
        ResetScreen(g_shell, ui::Screen::Unlocked);
    }

    if (g_shell.active_screen != ui::Screen::Locked &&
        g_shell.active_screen != ui::Screen::Settings)
    {
        ui::BeginShellHeader();
        ui::DrawListControlsRow(g_shell, activeVaultKey);
        render_unreadable_banner(v);
        ui::EndShellHeader();
        //ImGui::Dummy(ImVec2(0, 4));
    }

    const bool render_scroll = (g_shell.active_screen != ui::Screen::Settings);
    if (render_scroll)
        ui::BeginShellScroll();

    g_shell.dirty = v.is_dirty();
    g_shell.can_undo = !v.undo_stack.empty();

    g_shell.footer_status_text = v.status_msg.empty()
        ? (v.unlocked ? "Vault unlocked." : "Locked — enter password.")
        : v.status_msg;

    g_shell.footer_status_is_error = v.status_is_error;

    auto stamp_saved_status = [&]()
        {
            // "YYYY-MM-DDTHH:MM:SS-08:00" → "YYYY-MM-DD HH:MM"
            std::string t = helpers::now_iso8601_local();
            if (t.size() >= 16) {
                t[10] = ' ';
                t = t.substr(0, 16);
            }
            v.set_status("Saved • " + t, false);
        };

    if (!g_shell.read_only && ImGui::IsKeyDown(ImGuiMod_Ctrl) && ImGui::IsKeyPressed(ImGuiKey_S, false))
    {
        save_vault_to_disk(v);
        g_autosave.last_save_time = ImGui::GetTime();
        stamp_saved_status();
    }

    static std::string s_last_backup_vault;

    auto rebuild_footer_backups = [&]()
        {
            g_shell.footer_backups.clear();
            g_shell.footer_backup_paths.clear();
            g_shell.footer_backup_meta.clear();

            const auto paths = helpers::ListBackupsForVault(v.vault_path);
            g_shell.footer_backup_paths = paths;

            const int n = (int)g_shell.footer_backup_paths.size();
            g_shell.footer_backups.reserve(n);
            g_shell.footer_backup_meta.resize(n);

            std::string vaultBase = helpers::Basename(v.vault_path);
            if (auto dot = vaultBase.find_last_of('.'); dot != std::string::npos)
                vaultBase = vaultBase.substr(0, dot);

            const std::string stripPrefix = vaultBase + "_";

            for (int i = 0; i < n; ++i)
            {
                const std::string fn = helpers::Basename(g_shell.footer_backup_paths[i]);

                std::string label = fn;
                if (label.rfind(stripPrefix, 0) == 0)
                    label = label.substr(stripPrefix.size());

                g_shell.footer_backups.push_back(label);

                uint64_t bytes = 0;
                std::string t;
                if (!helpers::GetFileInfo(g_shell.footer_backup_paths[i], bytes, t))
                {
                    bytes = 0;
                    t.clear();
                }

                g_shell.footer_backup_meta[i].sizeBytes = bytes;
                g_shell.footer_backup_meta[i].localTime = t;
            }

            if (n <= 0) g_shell.footer_backup_index = 0;
            else
            {
                if (g_shell.footer_backup_index < 0 || g_shell.footer_backup_index >= n)
                    g_shell.footer_backup_index = 0;

                if (g_shell.backup_select_newest_on_refresh)
                    g_shell.footer_backup_index = 0;
            }
        };

    auto update_last_backup_label = [&]()
        {
            g_shell.last_backup_label.clear();
            if (g_shell.footer_backup_paths.empty() || g_shell.footer_backup_meta.empty())
                return;

            const auto& m = g_shell.footer_backup_meta[0];  // ListBackupsForVault sorts newest first
            if (m.localTime.empty())
                return;

            // Bullet separator as explicit UTF-8 bytes (U+2022). A \u2022 escape in
            // a narrow literal gets mangled to a lone CP-1252 byte (0x95) by MSVC
            // without /utf-8, which ImGui renders as a fallback '?'.
            g_shell.last_backup_label = "Last backup: " + m.localTime + " \xE2\x80\xA2 " + helpers::FormatBytes(m.sizeBytes);
        };

    if (g_shell.footer_refresh_backups_clicked || g_backups_dirty || s_last_backup_vault != v.vault_path)
    {
        rebuild_footer_backups();
        update_last_backup_label();

        s_last_backup_vault = v.vault_path;
        g_shell.footer_refresh_backups_clicked = false;
        g_backups_dirty = false;
    }

    if (g_shell.footer_set_read_only)
    {
        g_shell.footer_set_read_only = false;
        g_shell.read_only = g_shell.footer_set_read_only_value;

        g_shell.footer_status_text = g_shell.read_only ? "Read-only enabled" : "Read-only disabled";
        g_shell.footer_status_is_error = false;

    }

    if (g_shell.footer_create_backup_clicked)
    {
        g_shell.footer_create_backup_clicked = false;

        auto res = helpers::CreateBackupNow(v.vault_path, (size_t)g_shell.backup_keep_count);
        if (res.ok)
        {
            g_shell.backup_select_newest_on_refresh = true;

            v.set_status("Backup created.", false);
            g_backups_dirty = true;
        }
        else
        {
            v.set_status(res.err.empty() ? "Backup failed." : res.err.c_str(), true);
        }
    }

    if (ui::IsRepromptLockedOut() && v.unlocked)
        g_shell.footer_close_anyway = true;

    if (g_shell.footer_browse_backup_clicked)
    {
        g_shell.footer_browse_backup_clicked = false;
        char file[MAX_PATH] = { 0 };
        OPENFILENAMEA ofn{};
        ofn.lStructSize  = sizeof(ofn);
        ofn.hwndOwner    = nullptr;
        ofn.lpstrFile    = file;
        ofn.nMaxFile     = MAX_PATH;
        ofn.lpstrFilter  = "Vault Backup (*.lbdb)\0*.lbdb\0All Files\0*.*\0";
        ofn.nFilterIndex = 1;
        // Open the picker on the app's backups folder so the user lands right on
        // the .lbdb files instead of wherever Explorer was last.
        std::string initDir = helpers::GetDefaultBackupDir();
        if (!initDir.empty()) ofn.lpstrInitialDir = initDir.c_str();
        ofn.Flags        = OFN_PATHMUSTEXIST | OFN_FILEMUSTEXIST | OFN_NOCHANGEDIR;
        if (GetOpenFileNameA(&ofn))
            g_shell.footer_browse_backup_path = std::string(file);
    }

    if (g_shell.footer_restore_clicked && g_shell.read_only)
    {
        g_shell.footer_restore_clicked = false;
        v.set_status("Blocked: Read-only mode.", true);
    }

    if (g_shell.footer_save_clicked && g_shell.read_only)
    {
        g_shell.footer_save_clicked = false;
        v.set_status("Blocked: Read-only mode.", true);
    }

    if (g_shell.read_only)
    {
        g_shell.add_clicked = false;
        g_shell.undo_clicked = false;
        g_shell.bulk_delete_clicked = false;
        g_shell.bulk_pin_clicked = false;
        g_shell.bulk_unpin_clicked = false;
        g_shell.bulk_fav_clicked = false;
        g_shell.bulk_unfav_clicked = false;
        g_shell.bulk_set_group_clicked = false;
    }

    const uint32_t gh = HashGroupsOnly(v.creds);
    if (gh != v.last_groups_hash)
    {
        rebuild_groups(g_shell, v.creds); rebuild_tags(g_shell, v.creds);
        v.last_groups_hash = gh;
    }

    if (g_shell.add_clicked && !g_shell.read_only && g_shell.active_screen == ui::Screen::Unlocked)
    {
        g_cred_modal.OpenAdd();
        ImGui::OpenPopup("Add/Edit###cred_modal");
    }

    if (g_shell.undo_clicked)
        do_undo(v);

    if (g_shell.settings_clicked)
    {
        g_shell.settings_modal_open = true;
        g_shell.settings_clicked = false;
    }




    if (g_shell.export_csv_clicked)
    {
        g_shell.export_csv_clicked = false;
        std::string path = ConfirmExportIncomplete(v) ? PickSaveFilePath_CSV() : std::string();
        if (!path.empty())
        {
            auto csv_quote = [](const std::string& s) -> std::string {
                std::string out = "\"";
                for (char c : s) {
                    if (c == '"') out += "\"\"";
                    else out += c;
                }
                out += '"';
                return out;
            };

            std::string csv;
            csv += "Type,Title,Username,Password,Email,URL,Group,Notes,Favorite,Pinned,"
                   "CardholderName,CardNumber,CardExpiry,CardCVV,CardBrand,"
                   "CardAddress,CardCity,CardPostalCode,"
                   "FullName,IDType,IDNumber,DateOfBirth,ExpiryDate,Country,Address,Phone,"
                   "Created,Modified,ExpiresAt,TOTP\n";

            int count = 0;
            for (const auto& c : v.creds) {
                if (c.is_deleted()) continue;
                csv += csv_quote(CredTypeLabel(c.type)) + ','
                     + csv_quote(c.title) + ','
                     + csv_quote(c.user) + ','
                     + csv_quote(c.password) + ','
                     + csv_quote(c.email) + ','
                     + csv_quote(c.website) + ','
                     + csv_quote(c.group) + ','
                     + csv_quote(c.notes) + ','
                     + (c.is_favorite ? "True" : "False") + ','
                     + (c.is_pinned ? "True" : "False") + ','
                     + csv_quote(c.cardholder_name) + ','
                     + csv_quote(c.card_number) + ','
                     + csv_quote(c.card_expiry) + ','
                     + csv_quote(c.card_cvv) + ','
                     + csv_quote(c.card_brand) + ','
                     + csv_quote(c.card_address) + ','
                     + csv_quote(c.card_city) + ','
                     + csv_quote(c.card_postal_code) + ','
                     + csv_quote(c.full_name) + ','
                     + csv_quote(c.id_type) + ','
                     + csv_quote(c.id_number) + ','
                     + csv_quote(c.date_of_birth) + ','
                     + csv_quote(c.expiry_date) + ','
                     + csv_quote(c.country) + ','
                     + csv_quote(c.address) + ','
                     + csv_quote(c.phone) + ','
                     + csv_quote(helpers::unix_ms_to_iso8601(c.created_at_ms)) + ','
                     + csv_quote(helpers::unix_ms_to_iso8601(c.updated_at_ms)) + ','
                     + (c.expires_at_ms > 0 ? csv_quote(helpers::unix_ms_to_iso8601(c.expires_at_ms)) : "") + ','
                     + csv_quote(c.totp_secret) + '\n';
                count++;
            }

            helpers::str_to_file(path, csv);
            sodium_memzero(csv.data(), csv.size());

            char msg[128];
            snprintf(msg, sizeof(msg), "Exported %d credentials to CSV", count);
            ui::ShowToast(msg, ui::ToastType::Success);
        }
    }

    {
        static bool    s_pwm_export_modal = false;
        static std::string s_pwm_export_pw1;
        static std::string s_pwm_export_pw2;
        static std::string s_pwm_export_error;

        static bool    s_pwm_import_modal = false;
        static std::string s_pwm_import_pw;
        static std::string s_pwm_import_path;
        static std::string s_pwm_import_error;

        if (g_shell.export_pwm_clicked)
        {
            g_shell.export_pwm_clicked = false;
            if (ConfirmExportIncomplete(v))
            {
                s_pwm_export_modal = true;
                unlock_and_zero_string(s_pwm_export_pw1);
                unlock_and_zero_string(s_pwm_export_pw2);
                s_pwm_export_error.clear();
                g_shell.settings_modal_open = false;   // close Settings first — this modal is a sibling top-level popup (flashes behind it otherwise)
                ImGui::OpenPopup("Export PWM###pwm_export_modal");
            }
        }

        if (s_pwm_export_modal)
        {
            ImVec2 center = ImGui::GetMainViewport()->GetCenter();
            ImGui::SetNextWindowPos(center, ImGuiCond_Always, ImVec2(0.5f, 0.5f));

            const bool dark = g_shell.dark_theme;
            ImU32 dimBg = colors::DimOverlay;
            ImU32 popupBg = dark ? theme::ModalBg.dark : theme::ModalBg.light;
            ImGui::PushStyleColor(ImGuiCol_ModalWindowDimBg, dimBg);
            ImGui::PushStyleColor(ImGuiCol_PopupBg, popupBg);
            ImGui::PushStyleVar(ImGuiStyleVar_WindowPadding, ImVec2(20, 16));
            ImGui::PushStyleVar(ImGuiStyleVar_WindowRounding, 10.0f);

            const float modalW = 380.0f;
            ImGui::SetNextWindowSizeConstraints(ImVec2(modalW, 0), ImVec2(modalW, FLT_MAX));

            bool modal_open = true;
            if (ImGui::BeginPopupModal("Export PWM###pwm_export_modal", &modal_open,
                ImGuiWindowFlags_AlwaysAutoResize | ImGuiWindowFlags_NoTitleBar | ImGuiWindowFlags_NoMove))
            {
                bool escape_pressed = ImGui::IsKeyPressed(ImGuiKey_Escape);
                bool submit_shortcut = ImGui::IsKeyDown(ImGuiMod_Ctrl) && ImGui::IsKeyPressed(ImGuiKey_Enter);

                ImGui::PushFont(render::FontLarge);
                ImGui::TextUnformatted(ICON_MDI_LOCK "  Export Encrypted Backup");
                ImGui::PopFont();
                ImGui::Dummy(ImVec2(0, 12));

                const float fieldW = ImGui::GetContentRegionAvail().x;

                ImGui::SetNextItemWidth(fieldW);
                ui::InputTextPasswordReveal("File Password##pwm_export_pw1", &s_pwm_export_pw1);

                ImGui::Dummy(ImVec2(0, 4));

                ImGui::SetNextItemWidth(fieldW);
                ui::InputTextPasswordReveal("Confirm Password##pwm_export_pw2", &s_pwm_export_pw2);

                if (!s_pwm_export_error.empty()) {
                    ImGui::Dummy(ImVec2(0, 8));
                    ImGui::PushStyleColor(ImGuiCol_Text, colors::StatusWeak);
                    ImGui::TextWrapped("%s", s_pwm_export_error.c_str());
                    ImGui::PopStyleColor();
                }

                ImGui::Dummy(ImVec2(0, 12));

                const float btnW = 100.0f;
                const float btnH = 32.0f;
                float totalBtnW = btnW * 2 + 8.0f;
                ImGui::SetCursorPosX(ImGui::GetCursorPosX() + fieldW - totalBtnW);

                if (ui::StyledButtonLight("##pwm_export_cancel", "Cancel", ImVec2(btnW, btnH)) || escape_pressed)
                {
                    unlock_and_zero_string(s_pwm_export_pw1);
                    unlock_and_zero_string(s_pwm_export_pw2);
                    s_pwm_export_error.clear();
                    s_pwm_export_modal = false;
                    ImGui::CloseCurrentPopup();
                }

                ImGui::SameLine(0, 8.0f);

                bool can_submit = s_pwm_export_pw1[0] != '\0';
                bool pw_match = (s_pwm_export_pw1 == s_pwm_export_pw2);

                if (!can_submit) ImGui::BeginDisabled();
                bool do_export = ui::StyledButtonLight("##pwm_export_ok", "Export", ImVec2(btnW, btnH)) || (submit_shortcut && can_submit);
                if (!can_submit) ImGui::EndDisabled();

                if (do_export && can_submit)
                {
                    if (!pw_match) {
                        s_pwm_export_error = "Passwords do not match.";
                    } else {
                        std::string path = PickSaveFilePath_PWM();
                        if (!path.empty())
                        {
                            auto result = pwm_file::export_pwm(v.creds, std::string(s_pwm_export_pw1), path.c_str());
                            unlock_and_zero_string(s_pwm_export_pw1);
                            unlock_and_zero_string(s_pwm_export_pw2);

                            if (result.ok) {
                                char msg[128];
                                snprintf(msg, sizeof(msg), "Exported %d credentials", result.count);
                                ui::ShowToast(msg, ui::ToastType::Success);
                                s_pwm_export_error.clear();
                                s_pwm_export_modal = false;
                                ImGui::CloseCurrentPopup();
                            } else {
                                s_pwm_export_error = "Export failed: " + result.error;
                            }
                        }
                    }
                }

                ImGui::EndPopup();
            }

            if (!modal_open)
            {
                unlock_and_zero_string(s_pwm_export_pw1);
                unlock_and_zero_string(s_pwm_export_pw2);
                s_pwm_export_error.clear();
                s_pwm_export_modal = false;
            }

            ImGui::PopStyleVar(2);
            ImGui::PopStyleColor(2);

            // Modal just closed → return to the Settings page it was launched from.
            if (!s_pwm_export_modal)
                g_shell.settings_modal_open = true;
        }

        if (g_shell.import_pwm_clicked)
        {
            g_shell.import_pwm_clicked = false;
            s_pwm_import_path = PickOpenFilePath_PWM();
            if (!s_pwm_import_path.empty())
            {
                s_pwm_import_modal = true;
                unlock_and_zero_string(s_pwm_import_pw);
                s_pwm_import_error.clear();
                g_shell.settings_modal_open = false;   // close Settings first — this modal is a sibling top-level popup (flashes behind it otherwise)
                ImGui::OpenPopup("Import PWM###pwm_import_modal");
            }
        }

        if (s_pwm_import_modal)
        {
            ImVec2 center = ImGui::GetMainViewport()->GetCenter();
            ImGui::SetNextWindowPos(center, ImGuiCond_Always, ImVec2(0.5f, 0.5f));

            const bool dark = g_shell.dark_theme;
            ImU32 dimBg = colors::DimOverlay;
            ImU32 popBg = dark ? theme::ModalBg.dark : theme::ModalBg.light;
            ImGui::PushStyleColor(ImGuiCol_ModalWindowDimBg, dimBg);
            ImGui::PushStyleColor(ImGuiCol_PopupBg, popBg);
            ImGui::PushStyleVar(ImGuiStyleVar_WindowPadding, ImVec2(20, 16));
            ImGui::PushStyleVar(ImGuiStyleVar_WindowRounding, 10.0f);

            const float modalW = 380.0f;
            ImGui::SetNextWindowSizeConstraints(ImVec2(modalW, 0), ImVec2(modalW, FLT_MAX));

            bool modal_open = true;
            if (ImGui::BeginPopupModal("Import PWM###pwm_import_modal", &modal_open,
                ImGuiWindowFlags_AlwaysAutoResize | ImGuiWindowFlags_NoTitleBar | ImGuiWindowFlags_NoMove))
            {
                bool escape_pressed = ImGui::IsKeyPressed(ImGuiKey_Escape);
                bool submit_shortcut = ImGui::IsKeyDown(ImGuiMod_Ctrl) && ImGui::IsKeyPressed(ImGuiKey_Enter);

                ImGui::PushFont(render::FontLarge);
                ImGui::TextUnformatted(ICON_MDI_FILE_IMPORT "  Import Encrypted Backup");
                ImGui::PopFont();
                ImGui::Dummy(ImVec2(0, 12));

                const float fieldW = ImGui::GetContentRegionAvail().x;

                ImGui::SetNextItemWidth(fieldW);
                ui::InputTextPasswordReveal("File Password##pwm_import_pw", &s_pwm_import_pw);

                if (!s_pwm_import_error.empty()) {
                    ImGui::Dummy(ImVec2(0, 8));
                    ImGui::PushStyleColor(ImGuiCol_Text, colors::StatusWeak);
                    ImGui::TextWrapped("%s", s_pwm_import_error.c_str());
                    ImGui::PopStyleColor();
                }

                ImGui::Dummy(ImVec2(0, 12));

                const float btnW = 100.0f;
                const float btnH = 32.0f;
                float totalBtnW = btnW * 2 + 8.0f;
                ImGui::SetCursorPosX(ImGui::GetCursorPosX() + fieldW - totalBtnW);

                if (ImGui::Button("Cancel", ImVec2(btnW, btnH)) || escape_pressed)
                {
                    unlock_and_zero_string(s_pwm_import_pw);
                    s_pwm_import_error.clear();
                    s_pwm_import_path.clear();
                    s_pwm_import_modal = false;
                    ImGui::CloseCurrentPopup();
                }

                ImGui::SameLine(0, 8.0f);

                bool can_submit = s_pwm_import_pw[0] != '\0';

                if (!can_submit) ImGui::BeginDisabled();
                bool do_import = ImGui::Button("Import", ImVec2(btnW, btnH)) || (submit_shortcut && can_submit);
                if (!can_submit) ImGui::EndDisabled();

                if (do_import && can_submit)
                {
                    auto result = pwm_file::import_pwm(std::string(s_pwm_import_pw), s_pwm_import_path);
                    unlock_and_zero_string(s_pwm_import_pw);

                    if (result.ok)
                    {
                        // UUIDs preserved: same-UUID+newer overwrites, same-UUID+older skips,
                        // new UUID inserts — re-importing your own export is a no-op.
                        // import_flow saves pending changes first; if that save fails it
                        // imports nothing and doesn't reload, so unsaved edits stay in memory.
                        const auto fr = cred_ops::import_flow(FlushVaultBeforeDbOp, result.creds, v.master_key, [&] {
                            // re-imported on purpose: no longer a "permanently deleted" entry
                            for (const auto& c : result.creds)
                                if (!c.uuid.empty()) v.purged_uuids.erase(c.uuid);
                            v.set_creds_from_db(cred_ops::load_all(v.master_key));
                            rebuild_groups(g_shell, v.creds); rebuild_tags(g_shell, v.creds);
                            ui::ForgetVaultRowState(GetActiveVaultKey());
                            VaultMarkChanged(v, "IMPORT");
                        });
                        if (fr.ok)
                        {
                            std::string msg = "Imported ";
                            bool any = false;
                            auto append_bucket = [&](int n, const char* label) {
                                if (n <= 0) return;
                                if (any) msg += ", ";
                                msg += std::to_string(n) + " " + label;
                                any = true;
                            };
                            append_bucket(fr.inserted, "new");
                            append_bucket(fr.updated,  "updated");
                            append_bucket(fr.skipped,  "already current");
                            if (!any) msg += "0 credentials";

                            ui::ShowToast(msg.c_str(), ui::ToastType::Success);

                            s_pwm_import_error.clear();
                            s_pwm_import_path.clear();
                            s_pwm_import_modal = false;
                            ImGui::CloseCurrentPopup();
                        }
                        else
                        {
                            s_pwm_import_error = fr.error;
                            if (fr.flush_failed)
                                ui::ShowToast("Import cancelled: couldn't save pending changes", ui::ToastType::Error);
                        }
                    }
                    else
                    {
                        s_pwm_import_error = result.error;
                    }
                }

                ImGui::EndPopup();
            }

            if (!modal_open)
            {
                unlock_and_zero_string(s_pwm_import_pw);
                s_pwm_import_error.clear();
                s_pwm_import_path.clear();
                s_pwm_import_modal = false;
            }

            ImGui::PopStyleVar(2);
            ImGui::PopStyleColor(2);

            // Modal just closed → return to the Settings page it was launched from.
            if (!s_pwm_import_modal)
                g_shell.settings_modal_open = true;
        }
    }

    {
        static bool    s_kdbx_export_modal = false;
        static std::string s_kdbx_export_pw1;
        static std::string s_kdbx_export_pw2;
        static std::string s_kdbx_export_error;

        if (g_shell.export_kdbx_clicked)
        {
            g_shell.export_kdbx_clicked = false;
            if (ConfirmExportIncomplete(v))
            {
                s_kdbx_export_modal = true;
                unlock_and_zero_string(s_kdbx_export_pw1);
                unlock_and_zero_string(s_kdbx_export_pw2);
                s_kdbx_export_error.clear();
                g_shell.settings_modal_open = false;   // close Settings first — this modal is a sibling top-level popup (flashes behind it otherwise)
                ImGui::OpenPopup("Export KDBX###kdbx_export_modal");
            }
        }

        if (s_kdbx_export_modal)
        {
            ImVec2 center = ImGui::GetMainViewport()->GetCenter();
            ImGui::SetNextWindowPos(center, ImGuiCond_Always, ImVec2(0.5f, 0.5f));

            const bool dk = g_shell.dark_theme;
            ImU32 dimBg = colors::DimOverlay;
            ImU32 popBg = dk ? theme::ModalBg.dark : theme::ModalBg.light;
            ImGui::PushStyleColor(ImGuiCol_ModalWindowDimBg, dimBg);
            ImGui::PushStyleColor(ImGuiCol_PopupBg, popBg);
            ImGui::PushStyleVar(ImGuiStyleVar_WindowPadding, ImVec2(20, 16));
            ImGui::PushStyleVar(ImGuiStyleVar_WindowRounding, 10.0f);

            const float modalW = 380.0f;
            ImGui::SetNextWindowSizeConstraints(ImVec2(modalW, 0), ImVec2(modalW, FLT_MAX));

            bool modal_open = true;
            if (ImGui::BeginPopupModal("Export KDBX###kdbx_export_modal", &modal_open,
                ImGuiWindowFlags_AlwaysAutoResize | ImGuiWindowFlags_NoTitleBar | ImGuiWindowFlags_NoMove))
            {
                bool escape_pressed = ImGui::IsKeyPressed(ImGuiKey_Escape);
                bool submit_shortcut = ImGui::IsKeyDown(ImGuiMod_Ctrl) && ImGui::IsKeyPressed(ImGuiKey_Enter);

                ImGui::PushFont(render::FontLarge);
                ImGui::TextUnformatted(ICON_MDI_FILE_EXPORT "  Export KeePass Database");
                ImGui::PopFont();
                ImGui::Dummy(ImVec2(0, 12));

                const float fieldW = ImGui::GetContentRegionAvail().x;

                ImGui::SetNextItemWidth(fieldW);
                ui::InputTextPasswordReveal("File Password##kdbx_export_pw1", &s_kdbx_export_pw1);

                ImGui::Dummy(ImVec2(0, 4));

                ImGui::SetNextItemWidth(fieldW);
                ui::InputTextPasswordReveal("Confirm Password##kdbx_export_pw2", &s_kdbx_export_pw2);

                if (!s_kdbx_export_error.empty()) {
                    ImGui::Dummy(ImVec2(0, 8));
                    ImGui::PushStyleColor(ImGuiCol_Text, colors::StatusWeak);
                    ImGui::TextWrapped("%s", s_kdbx_export_error.c_str());
                    ImGui::PopStyleColor();
                }

                ImGui::Dummy(ImVec2(0, 12));

                const float btnW = 100.0f;
                const float btnH = 32.0f;
                float totalBtnW = btnW * 2 + 8.0f;
                ImGui::SetCursorPosX(ImGui::GetCursorPosX() + fieldW - totalBtnW);

                if (ui::StyledButtonLight("##kdbx_export_cancel", "Cancel", ImVec2(btnW, btnH)) || escape_pressed)
                {
                    unlock_and_zero_string(s_kdbx_export_pw1);
                    unlock_and_zero_string(s_kdbx_export_pw2);
                    s_kdbx_export_error.clear();
                    s_kdbx_export_modal = false;
                    ImGui::CloseCurrentPopup();
                }

                ImGui::SameLine(0, 8.0f);

                bool can_submit = s_kdbx_export_pw1[0] != '\0';
                bool pw_match = (s_kdbx_export_pw1 == s_kdbx_export_pw2);

                if (!can_submit) ImGui::BeginDisabled();
                bool do_export = ui::StyledButtonLight("##kdbx_export_ok", "Export", ImVec2(btnW, btnH)) || (submit_shortcut && can_submit);
                if (!can_submit) ImGui::EndDisabled();

                if (do_export && can_submit)
                {
                    if (!pw_match) {
                        s_kdbx_export_error = "Passwords do not match.";
                    } else {
                        std::string path = PickSaveFilePath_KDBX();
                        if (!path.empty())
                        {
                            auto result = kdbx_export::export_kdbx(v.creds, std::string(s_kdbx_export_pw1), path.c_str());
                            unlock_and_zero_string(s_kdbx_export_pw1);
                            unlock_and_zero_string(s_kdbx_export_pw2);

                            if (result.ok) {
                                char msg[128];
                                snprintf(msg, sizeof(msg), "Exported %d credentials to KDBX", result.count);
                                ui::ShowToast(msg, ui::ToastType::Success);
                                s_kdbx_export_error.clear();
                                s_kdbx_export_modal = false;
                                ImGui::CloseCurrentPopup();
                            } else {
                                s_kdbx_export_error = "Export failed: " + result.error;
                            }
                        }
                    }
                }

                ImGui::EndPopup();
            }

            if (!modal_open)
            {
                unlock_and_zero_string(s_kdbx_export_pw1);
                unlock_and_zero_string(s_kdbx_export_pw2);
                s_kdbx_export_error.clear();
                s_kdbx_export_modal = false;
            }

            ImGui::PopStyleVar(2);
            ImGui::PopStyleColor(2);

            // Modal just closed → return to the Settings page it was launched from.
            if (!s_kdbx_export_modal)
                g_shell.settings_modal_open = true;
        }
    }

    {
        static bool        s_csv_import_modal = false;
        static CsvImportResult s_csv_result;
        static std::string s_csv_import_error;

        if (g_shell.import_csv_clicked)
        {
            g_shell.import_csv_clicked = false;
            std::string path = PickOpenFilePath_CSV();
            if (!path.empty())
            {
                std::string content = helpers::file_to_str(path);
                if (content.empty())
                {
                    s_csv_import_error = "Could not read file";
                    s_csv_result = {};
                }
                else
                {
                    s_csv_result = parse_csv_import(content);
                    sodium_memzero(content.data(), content.size());
                    s_csv_import_error = s_csv_result.error;
                }
                s_csv_import_modal = true;
                g_shell.settings_modal_open = false;   // close Settings first — CSV modal is a sibling top-level popup (flashes behind it otherwise)
                ImGui::OpenPopup("Import CSV###csv_import_modal");
            }
        }

        if (s_csv_import_modal)
        {
            ImVec2 center = ImGui::GetMainViewport()->GetCenter();
            ImGui::SetNextWindowPos(center, ImGuiCond_Always, ImVec2(0.5f, 0.5f));

            const bool dk = g_shell.dark_theme;
            ImU32 dimBg = colors::DimOverlay;
            ImU32 popBg = dk ? theme::ModalBg.dark : theme::ModalBg.light;
            ImGui::PushStyleColor(ImGuiCol_ModalWindowDimBg, dimBg);
            ImGui::PushStyleColor(ImGuiCol_PopupBg, popBg);
            ImGui::PushStyleVar(ImGuiStyleVar_WindowPadding, ImVec2(20, 16));
            ImGui::PushStyleVar(ImGuiStyleVar_WindowRounding, 10.0f);

            const float modalW = 400.0f;
            ImGui::SetNextWindowSizeConstraints(ImVec2(modalW, 0), ImVec2(modalW, FLT_MAX));

            bool modal_open = true;
            if (ImGui::BeginPopupModal("Import CSV###csv_import_modal", &modal_open,
                ImGuiWindowFlags_AlwaysAutoResize | ImGuiWindowFlags_NoTitleBar | ImGuiWindowFlags_NoMove))
            {
                bool escape_pressed = ImGui::IsKeyPressed(ImGuiKey_Escape);
                bool submit_shortcut = ImGui::IsKeyDown(ImGuiMod_Ctrl) && ImGui::IsKeyPressed(ImGuiKey_Enter);

                ImGui::PushFont(render::FontLarge);
                ImGui::TextUnformatted(ICON_MDI_FILE_DELIMITED "  Import CSV");
                ImGui::PopFont();
                ImGui::Dummy(ImVec2(0, 12));

                bool has_error = !s_csv_import_error.empty();
                bool has_creds = !s_csv_result.creds.empty();

                if (has_error)
                {
                    ImGui::PushStyleColor(ImGuiCol_Text, colors::StatusWeak);
                    ImGui::TextWrapped("%s", s_csv_import_error.c_str());
                    ImGui::PopStyleColor();
                }
                else if (has_creds)
                {
                    ImGui::Text("Detected format: %s", CsvFormatName(s_csv_result.format));
                    ImGui::Dummy(ImVec2(0, 4));
                    ImGui::Text("Import %d credential%s?",
                        (int)s_csv_result.creds.size(),
                        s_csv_result.creds.size() == 1 ? "" : "s");
                    if (s_csv_result.skipped > 0)
                    {
                        ImGui::Dummy(ImVec2(0, 4));
                        ImGui::TextDisabled("(%d empty row%s skipped)",
                            s_csv_result.skipped,
                            s_csv_result.skipped == 1 ? "" : "s");
                    }
                    if (s_csv_result.short_rows > 0)
                    {
                        ImGui::Dummy(ImVec2(0, 4));
                        ImGui::PushStyleColor(ImGuiCol_Text, colors::StatusReused);  // amber/gold
                        ImGui::TextWrapped(ICON_MDI_ALERT "  %d row%s had fewer columns than the header — missing fields will import as blank.",
                            s_csv_result.short_rows,
                            s_csv_result.short_rows == 1 ? "" : "s");
                        ImGui::PopStyleColor();
                    }
                }

                ImGui::Dummy(ImVec2(0, 12));

                const float btnW = 100.0f;
                const float btnH = 32.0f;
                float totalBtnW = btnW * 2 + 8.0f;
                float fieldW = ImGui::GetContentRegionAvail().x;
                ImGui::SetCursorPosX(ImGui::GetCursorPosX() + fieldW - totalBtnW);

                if (ImGui::Button("Cancel", ImVec2(btnW, btnH)) || escape_pressed)
                {
                    for (auto& c : s_csv_result.creds)
                        sodium_memzero(c.password.data(), c.password.size());
                    s_csv_result = {};
                    s_csv_import_error.clear();
                    s_csv_import_modal = false;
                    ImGui::CloseCurrentPopup();
                }

                ImGui::SameLine(0, 8.0f);

                if (!has_creds || has_error) ImGui::BeginDisabled();
                bool do_import = ImGui::Button("Import", ImVec2(btnW, btnH)) || (submit_shortcut && has_creds && !has_error);
                if (!has_creds || has_error) ImGui::EndDisabled();

                if (do_import && has_creds && !has_error)
                {
                    for (auto& c : s_csv_result.creds)  // clear UUIDs so fresh ones are generated
                        c.uuid.clear();

                    const auto fr = cred_ops::import_flow(FlushVaultBeforeDbOp, s_csv_result.creds, v.master_key, [&] {
                        v.set_creds_from_db(cred_ops::load_all(v.master_key));
                        rebuild_groups(g_shell, v.creds); rebuild_tags(g_shell, v.creds);
                        ui::ForgetVaultRowState(GetActiveVaultKey());
                        VaultMarkChanged(v, "IMPORT");
                    });
                    if (fr.ok)
                    {
                        char msg[128];
                        snprintf(msg, sizeof(msg), "Imported %d credentials from %s",
                            (int)s_csv_result.creds.size(), CsvFormatName(s_csv_result.format));
                        ui::ShowToast(msg, ui::ToastType::Success);

                        for (auto& c : s_csv_result.creds)
                            sodium_memzero(c.password.data(), c.password.size());

                        s_csv_result = {};
                        s_csv_import_error.clear();
                        s_csv_import_modal = false;
                        ImGui::CloseCurrentPopup();
                    }
                    else
                    {
                        s_csv_import_error = fr.error;
                        if (fr.flush_failed)
                            ui::ShowToast("Import cancelled: couldn't save pending changes", ui::ToastType::Error);
                    }
                }

                ImGui::EndPopup();
            }

            if (!modal_open)
            {
                for (auto& c : s_csv_result.creds)
                    sodium_memzero(c.password.data(), c.password.size());
                s_csv_result = {};
                s_csv_import_error.clear();
                s_csv_import_modal = false;
            }

            ImGui::PopStyleVar(2);
            ImGui::PopStyleColor(2);

            // Modal just closed → return to the Settings page it was launched from.
            if (!s_csv_import_modal)
                g_shell.settings_modal_open = true;
        }
    }

    render_credential_modal(v);
    RenderConflictModal();
    // When Settings is open, the reprompt renders nested inside the Settings popup
    // (see RenderSettingsPage) so it stacks instead of flashing as a sibling modal.
    // Render at root only when Settings is closed (e.g. reprompts from credential views).
    if (!g_shell.settings_modal_open)
        ui::RenderRepromptModal();
    ui::RenderTrashModal(g_shell);
    ui::RenderSecurityCenterModal(g_shell);
    ui::RenderRecoveryKeyModal(g_shell);
    ui::RenderSettingsPage(g_shell);
    ui::RenderOnScreenKeyboard();

    if (g_shell.active_screen == ui::Screen::Locked)
    {
        render_locked_screen();
        if (render_scroll)
            ui::EndShellScroll();
        ui::EndShell();
        return;
    }

    ui::AccordionListResult r{};
    r.delete_id = -1;
    r.edit_commit_id = -1;
    const bool render_list = (g_shell.active_screen == ui::Screen::Unlocked);

    if (render_list)
    {
        if (v.creds.empty())
        {
            ImVec2 avail   = ImGui::GetContentRegionAvail();
            float  startY  = ImGui::GetCursorPosY();

            const char* icon      = ICON_MDI_SHIELD_HALF_FULL;
            const char* primary   = "Your vault is empty";
            const char* secondary = "Click  " ICON_MDI_ACCOUNT_PLUS "  in the top right to add your first credential";

            ImGui::PushFont(render::FontLarge);
            ImVec2 iconSz = ImGui::CalcTextSize(icon);
            ImGui::PopFont();

            ImGui::PushFont(render::FontRegular);
            ImVec2 primarySz = ImGui::CalcTextSize(primary);
            ImGui::PopFont();

            ImGui::PushFont(render::FontSmall);
            ImVec2 secondarySz = ImGui::CalcTextSize(secondary);
            ImGui::PopFont();

            float spacing = 6.0f;
            float totalH  = iconSz.y + spacing + primarySz.y + spacing + secondarySz.y;
            float yOff    = startY + (avail.y - totalH) * 0.4f;  // slightly above center

            ImGui::SetCursorPos(ImVec2((avail.x - iconSz.x) * 0.5f, yOff));
            ImGui::PushFont(render::FontLarge);
            ImGui::TextDisabled("%s", icon);
            ImGui::PopFont();

            yOff += iconSz.y + spacing;
            ImGui::SetCursorPos(ImVec2((avail.x - primarySz.x) * 0.5f, yOff));
            ImGui::PushFont(render::FontRegular);
            ImGui::TextDisabled("%s", primary);
            ImGui::PopFont();

            yOff += primarySz.y + spacing;
            ImGui::SetCursorPos(ImVec2((avail.x - secondarySz.x) * 0.5f, yOff));
            ImGui::PushFont(render::FontSmall);
            ImGui::TextDisabled("%s", secondary);
            ImGui::PopFont();
        }
        else
        {
            const char* search = ui::GetSearchText();
            const int searchFilter = ui::GetSearchFilter();

            std::vector<ui::AccordionItem> items =
                build_accordion_items(
                    v.creds,
                    v.saved_snapshot,
                    search,
                    searchFilter,
                    g_shell.sort_mode,
                    g_shell.pill_tab_0,
                    g_shell.pill_tab_1,
                    g_shell.selected_groups,
                    g_shell.selected_tags,
                    g_shell.order_key,
                    g_shell.order_dir,
                    g_shell.group_mode
                );

            // sidebar badge counts from unfiltered credentials
            {
                int ca = 0, cp = 0, cf = 0, cPw = 0, cCd = 0, cId = 0, cNt = 0;
                std::unordered_map<std::string, int> gc;
                std::unordered_map<std::string, int> tc;
                std::unordered_map<std::string, std::vector<ui::ShellState::SidebarCredItem>> gi;
                for (const auto& c : v.creds)
                {
                    if (c.is_deleted()) continue;
                    ca++;
                    if (c.is_pinned)   cp++;
                    if (c.is_favorite) cf++;
                    switch (c.type) {
                        case CredType::Password:   cPw++; break;
                        case CredType::CreditCard: cCd++; break;
                        case CredType::Identity:   cId++; break;
                        case CredType::SecureNote: cNt++; break;
                    }
                    if (!c.group.empty())
                    {
                        gc[c.group]++;
                        gi[c.group].push_back({c.id, c.title, c.website, c.type, c.uuid});
                    }
                    for (const auto& t : c.tags)
                        if (!t.empty()) tc[t]++;
                }
                g_shell.sb_count_all       = ca;
                g_shell.sb_count_pinned    = cp;
                g_shell.sb_count_favorites = cf;
                g_shell.sb_count_passwords = cPw;
                g_shell.sb_count_cards     = cCd;
                g_shell.sb_count_identity  = cId;
                g_shell.sb_count_notes     = cNt;
                g_shell.sb_group_counts    = std::move(gc);
                g_shell.sb_group_items     = std::move(gi);
                g_shell.sb_tag_counts      = std::move(tc);
            }

            r = ui::RenderAccordionList(
                items,
                activeVaultKey,
                &GetPasswordForRow,
                g_shell.read_only,
                g_shell.view_mode
            );

            if (g_shell.select_all_clicked)
            {
                for (const auto& it : items)
                    if (!it.is_header)
                        ui::SelectRow(activeVaultKey, it.id);
                g_shell.select_all_clicked = false;
            }
        }
    }


    if (g_shell.read_only && render_list)
    {
        if (r.delete_id != -1 || r.edit_commit_id != -1 || r.edit_open_id != -1 ||
            r.toggle_pin_id != -1 || r.toggle_fav_id != -1)
        {
            v.set_status("Blocked: Read-only mode.", true);
            r.delete_id = -1;
            r.edit_commit_id = -1;
            r.edit_open_id = -1;
            r.toggle_pin_id = -1;
            r.toggle_fav_id = -1;
        }
    }

    if (g_shell.sec_center_edit_id != -1)
    {
        r.edit_open_id = g_shell.sec_center_edit_id;
        g_shell.sec_center_edit_id = -1;
    }

    if (render_list && r.edit_open_id != -1)
    {
        for (const auto& c : v.creds)
        {
            if (c.id == r.edit_open_id)
            {
                g_cred_modal.OpenEdit(c, c.password);
                ImGui::OpenPopup("Add/Edit###cred_modal");
                break;
            }
        }
    }


    auto ApplyBulkToSelected = [&](auto&& fn)
        {
            std::vector<uint64_t> keys;
            ui::GetSelectedRowKeys(activeVaultKey, keys);
            if (keys.empty()) return false;

            v.push_undo();

            std::unordered_set<int> ids;
            ids.reserve(keys.size());
            for (uint64_t k : keys)
                ids.insert((int)(k & 0xFFFFFFFFu));

            for (auto& c : v.creds)
                if (ids.count(c.id))
                    fn(c);

            rebuild_groups(g_shell, v.creds); rebuild_tags(g_shell, v.creds);

            VaultMarkChanged(v, "BULKEDIT");
            g_autosave.last_change_time = ImGui::GetTime();
            return true;
        };

    if (g_shell.clear_selection_clicked && render_list)
    {
        ui::ClearSelectionForVault(activeVaultKey);
        g_shell.clear_selection_clicked = false;
    }

    if (g_shell.bulk_delete_clicked && render_list)
    {
        std::vector<uint64_t> keys;
        ui::GetSelectedRowKeys(activeVaultKey, keys);

        if (!keys.empty())
        {
            std::unordered_set<int> ids;
            ids.reserve(keys.size());
            for (uint64_t k : keys)
                ids.insert((int)(k & 0xFFFFFFFFu));

            v.push_undo();
            CreatePreOpBackup(v, "BULKDELETE");

            // Soft-delete each in DB before removing from memory
            for (const auto& c : v.creds) {
                if (ids.count(c.id) > 0 && !c.uuid.empty())
                    cred_ops::remove(c.uuid);
            }

            const size_t before = v.creds.size();
            v.creds.erase(std::remove_if(v.creds.begin(), v.creds.end(),
                [&](const Credential& c) { return ids.count(c.id) > 0; }),
                v.creds.end());

            ui::ClearSelectionForVault(activeVaultKey);
            ui::ForgetVaultRowState(activeVaultKey);

            rebuild_groups(g_shell, v.creds); rebuild_tags(g_shell, v.creds);

            VaultMarkChanged(v, "BULKDELETE");
            g_autosave.last_change_time = ImGui::GetTime();

            const size_t removed = before - v.creds.size();
            v.set_status(("Moved " + std::to_string(removed) + " item(s) to trash.").c_str(), false);
            ui::ShowToast(("Moved " + std::to_string(removed) + " to trash").c_str(), ui::ToastType::Success);
        }

        g_shell.bulk_delete_clicked = false;
    }

    if (g_shell.bulk_pin_clicked && render_list)
    {
        if (ApplyBulkToSelected([](Credential& c) { c.is_pinned = true; }))
            v.set_status("Pinned selected.", false);
        g_shell.bulk_pin_clicked = false;
    }

    if (g_shell.bulk_unpin_clicked && render_list)
    {
        if (ApplyBulkToSelected([](Credential& c) { c.is_pinned = false; }))
            v.set_status("Unpinned selected.", false);
        g_shell.bulk_unpin_clicked = false;
    }

    if (g_shell.bulk_fav_clicked && render_list)
    {
        if (ApplyBulkToSelected([](Credential& c) { c.is_favorite = true; }))
            v.set_status("Favorited selected.", false);
        g_shell.bulk_fav_clicked = false;
    }

    if (g_shell.bulk_unfav_clicked && render_list)
    {
        if (ApplyBulkToSelected([](Credential& c) { c.is_favorite = false; }))
            v.set_status("Unfavorited selected.", false);
        g_shell.bulk_unfav_clicked = false;
    }

    if (g_shell.bulk_set_group_clicked && render_list)
    {
        std::string target = "Filter";
        if (g_shell.bulk_group_index >= 0 && g_shell.bulk_group_index < (int)g_shell.groups.size())
            target = g_shell.groups[g_shell.bulk_group_index];

        // Reject non-group entries (Filter, @-prefixed types, separator)
        if (target == "Filter" || (!target.empty() && target[0] == '@') || target == "---")
        {
            v.set_status("Pick a real group.", true);
        }
        else
        {
            if (ApplyBulkToSelected([&](Credential& c) { c.group = target; }))
                v.set_status("Updated group for selected.", false);
        }

        g_shell.bulk_set_group_clicked = false;
    }

    if (!g_shell.bulk_tag_to_add.empty() && render_list)
    {
        const std::string tag = g_shell.bulk_tag_to_add;
        if (ApplyBulkToSelected([&](Credential& c) {
            bool exists = false;
            for (const auto& t : c.tags)
                if (t == tag) { exists = true; break; }
            if (!exists)
                c.tags.push_back(tag);
        }))
            v.set_status("Added tag to selected.", false);
        g_shell.bulk_tag_to_add.clear();
    }

    if (!g_shell.bulk_tag_to_remove.empty() && render_list)
    {
        const std::string tag = g_shell.bulk_tag_to_remove;
        if (ApplyBulkToSelected([&](Credential& c) {
            c.tags.erase(std::remove(c.tags.begin(), c.tags.end(), tag), c.tags.end());
        }))
            v.set_status("Removed tag from selected.", false);
        g_shell.bulk_tag_to_remove.clear();
    }

    if (g_shell.drag_drop_cred_id >= 0 && !g_shell.drag_drop_target_group.empty())
    {
        v.push_undo();
        for (auto& c : v.creds)
        {
            if (c.id == g_shell.drag_drop_cred_id)
            {
                c.group = g_shell.drag_drop_target_group;
                c.updated_at_ms = helpers::now_unix_ms();
                cred_ops::update(c.uuid, c, v.master_key);
                break;
            }
        }
        rebuild_groups(g_shell, v.creds); rebuild_tags(g_shell, v.creds);
        VaultMarkChanged(v, "DRAG_GROUP");
        g_autosave.last_change_time = ImGui::GetTime();
        g_shell.drag_drop_cred_id = -1;
        g_shell.drag_drop_target_group.clear();
    }

    if (render_list && r.delete_id != -1)
    {
        CreatePreOpBackup(v, "DELETE");
        v.push_undo();

        for (const auto& c : v.creds) {
            if (c.id == r.delete_id && !c.uuid.empty()) {
                cred_ops::remove(c.uuid);
                break;
            }
        }

        v.creds.erase(
            std::remove_if(v.creds.begin(), v.creds.end(),
                [&](const Credential& c) { return c.id == r.delete_id; }),
            v.creds.end());

        VaultMarkChanged(v, "DELETE");

        ui::ForgetRowState(activeVaultKey, r.delete_id);

        g_autosave.last_change_time = ImGui::GetTime();

        rebuild_groups(g_shell, v.creds); rebuild_tags(g_shell, v.creds);
        v.set_status("Moved to trash.", false);
        ui::ShowToast("Moved to trash", ui::ToastType::Success);
    }

    if (render_list && r.toggle_pin_id != -1)
    {
        for (auto& c : v.creds)
        {
            if (c.id == r.toggle_pin_id)
            {
                v.push_undo();
                c.is_pinned = !c.is_pinned;
                c.updated_at_ms = helpers::now_unix_ms();
                VaultMarkChanged(v, "PIN");
                g_autosave.last_change_time = ImGui::GetTime();
                break;
            }
        }
    }

    if (render_list && r.toggle_fav_id != -1)
    {
        for (auto& c : v.creds)
        {
            if (c.id == r.toggle_fav_id)
            {
                v.push_undo();
                c.is_favorite = !c.is_favorite;
                c.updated_at_ms = helpers::now_unix_ms();
                VaultMarkChanged(v, "FAV");
                g_autosave.last_change_time = ImGui::GetTime();
                break;
            }
        }
    }

    if (render_list && r.edit_commit_id != -1)
    {
        v.push_undo();

        for (auto& c : v.creds)
        {
            if (c.id == r.edit_commit_id)
            {
                c.title = r.edited.title;
                c.user = r.edited.user;
                c.email = r.edited.email;
                c.website = r.edited.website;
                c.group = r.edited.group;
                c.notes = r.edited.notes;
                c.tags = r.edited.tags;
                c.is_pinned = r.edited.is_pinned;
                c.is_favorite = r.edited.is_favorite;
                c.expires_at_ms = r.edited.expires_at_ms;
                c.expiry_action = r.edited.expiry_action;
                c.password = r.edited_password;
                c.card_number     = r.edited.card_number;
                c.card_expiry     = r.edited.card_expiry;
                c.card_cvv        = r.edited.card_cvv;
                c.card_brand      = r.edited.card_brand;
                c.cardholder_name = r.edited.cardholder_name;
                c.card_address    = r.edited.card_address;
                c.card_city       = r.edited.card_city;
                c.card_postal_code = r.edited.card_postal_code;
                c.full_name     = r.edited.full_name;
                c.id_type       = r.edited.id_type;
                c.id_number     = r.edited.id_number;
                c.date_of_birth = r.edited.date_of_birth;
                c.expiry_date   = r.edited.expiry_date;
                c.country       = r.edited.country;
                c.address       = r.edited.address;
                c.phone         = r.edited.phone;
                c.updated_at_ms = helpers::now_unix_ms();
                break;
            }
        }

        VaultMarkChanged(v, "EDIT");
        g_autosave.last_change_time = ImGui::GetTime();

        rebuild_groups(g_shell, v.creds); rebuild_tags(g_shell, v.creds);
        v.set_status("Saved changes (in memory). Ctrl+S to write to disk.", false);
    }


    TickConflictCheck();
    TickAutosave();
    TickAutoLock();
    TickCredentialExpiry();

    if (render_scroll)
        ui::EndShellScroll();
    ui::EndShell();

    ui::RenderAppStyleEditor(g_shell);

    if (g_shell.back_clicked)
    {
        g_shell.back_clicked = false;
        PopScreen(g_shell);
    }

    if (g_shell.footer_open_db_clicked) HandleOpenDB();
    if (g_shell.footer_new_db_clicked)  HandleNewDB();

    if (g_shell.open_db_clicked) HandleOpenDB();
    if (g_shell.new_db_clicked)  HandleNewDB();

    if (g_shell.footer_save_clicked && !g_shell.read_only)
    {
        save_vault_to_disk(ActiveVault());
        g_autosave.last_save_time = ImGui::GetTime();
        stamp_saved_status();
    }
    g_shell.footer_save_clicked = false;


    if (g_shell.always_on_top_changed)
    {
        g_shell.always_on_top_changed = false;
        ::SetWindowPos(render::hwnd,
            g_shell.always_on_top ? HWND_TOPMOST : HWND_NOTOPMOST,
            0, 0, 0, 0,
            SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE);
    }

    render::SetMinimizeToTray(g_shell.minimize_to_tray);

    if (render::ConsumeTrayLock())
    {
        safe_autolock_save(ActiveVault());
        g_shell.footer_close_anyway = true;
    }

    if (g_shell.goto_locked_clicked)
    {
        VaultState& vv = ActiveVault();

        if (vv.is_dirty())
        {
            if (!save_vault_to_disk(vv))
            {
                // Abort lock on save failure so user doesn't lose changes!
                g_shell.goto_locked_clicked = false;
                vv.set_status("Lock aborted: failed to save pending changes to disk.", true);
                ui::ShowToast("Lock aborted: save failed", ui::ToastType::Error);
                return;
            }
        }

        g_shell.goto_locked_clicked = false;

        vault_db::close();
        vv.clear_sensitive();
        secure_clear_credentials(vv.creds);
        secure_clear_undo_stack(vv.undo_stack);
        vv.vault_path.clear();

        ui::SetRepromptMasterPassword("");
        ui::ResetRepromptLockout();
        ResetScreen(g_shell, ui::Screen::Locked);
    }

    if (g_shell.footer_close_clicked)
    {
        if (ActiveVault().is_dirty())
            g_shell.footer_close_confirming = true;
        else
            g_shell.footer_close_anyway = true;

        g_shell.footer_close_clicked = false; // consume
    }

    if (g_shell.footer_close_anyway)
    {
        g_shell.footer_close_anyway = false;

        // Close all open modals
        g_shell.settings_modal_open = false;
        g_shell.trash_modal_open = false;
        g_shell.sec_center_open = false;
        g_cred_modal.Close();
        ImGui::ClosePopupsOverWindow(ImGui::GetCurrentWindow(), true);

        VaultState& vv = ActiveVault();
        uint32_t vk = GetActiveVaultKey();

        ui::ForgetVaultRowState(vk);

        // Clear re-prompt security state
        ui::SetRepromptMasterPassword("");
        ui::ResetRepromptLockout();

        g_tabs.erase(g_tabs.begin() + g_active_tab);
        if (g_tabs.empty())
            g_tabs.push_back({ "Vault", VaultState{} });

        g_active_tab = ImClamp(g_active_tab, 0, (int)g_tabs.size() - 1);

        SyncShellTabsFromVaultTabs();
        g_shell.active_db = g_active_tab;
    }

    if (g_shell.footer_restore_clicked)
    {
        g_shell.footer_restore_clicked = false;

        VaultState& vv = ActiveVault();

        if (vv.is_dirty())
        {
            vv.set_status("Restore blocked: you have unsaved changes. Save or Undo first.", true);
            return;
        }

        const std::string& backup_path = g_shell.footer_browse_backup_path;
        if (!backup_path.empty())
        {

            CreatePreOpBackup(vv, "RESTORE");

            if (!helpers::CopyFileAtomic(backup_path, vv.vault_path))
            {
                vv.set_status("Restore failed (copy error).", true);
            }
            else
            {
                if (!load_vault_from_disk(vv.vault_path, vv.session_password, vv))
                {
                    vv.set_status("Restore applied, but reload failed (password mismatch?).", true);
                }
                else
                {
                    // Integrity check on restored vault
                    if (!vault_db::quick_integrity_check())
                        vv.set_status("Warning: restored database may be corrupted.", true);

                    ui::ForgetVaultRowState(GetActiveVaultKey());
                    rebuild_groups(g_shell, vv.creds); rebuild_tags(g_shell, vv.creds);

                    vv.set_status("Restored backup.", false);
                    g_autosave.last_change_time = ImGui::GetTime();
                    g_autosave.last_save_time = ImGui::GetTime();
                }
            }
        }
    }
}

void render::DisplayProgram()
{
    // One-time initialization
    static bool s_first_frame = true;
    if (s_first_frame)
    {
        s_first_frame = false;
        g_shell.dark_theme = cfg::is_dark_theme();

        // Load custom card colors
        {
            auto cd = cfg::get_card_bg_dark();
            g_shell.card_bg_dark = ImVec4(cd.r, cd.g, cd.b, cd.a);
            auto cl = cfg::get_card_bg_light();
            g_shell.card_bg_light = ImVec4(cl.r, cl.g, cl.b, cl.a);
        }

        // Load extended color customization
        {
            auto load_color = [](ImVec4& dst, cfg::ColorRGBA c) {
                dst = ImVec4(c.r, c.g, c.b, c.a);
            };
            load_color(g_shell.card_header_bg_dark,  cfg::get_card_header_bg_dark());
            load_color(g_shell.card_header_bg_light, cfg::get_card_header_bg_light());
            load_color(g_shell.card_body_bg_dark,    cfg::get_card_body_bg_dark());
            load_color(g_shell.card_body_bg_light,   cfg::get_card_body_bg_light());
            load_color(g_shell.soft_container_dark,   cfg::get_soft_container_dark());
            load_color(g_shell.soft_container_light,  cfg::get_soft_container_light());
            load_color(g_shell.controls_bg_dark,      cfg::get_controls_bg_dark());
            load_color(g_shell.controls_bg_light,     cfg::get_controls_bg_light());
            load_color(g_shell.window_bg_dark,        cfg::get_window_bg_dark());
            load_color(g_shell.window_bg_light,       cfg::get_window_bg_light());
        }

        // Load font scale and privacy mode
        g_shell.font_scale = cfg::get_font_scale();
        ImGui::GetIO().FontGlobalScale = g_shell.font_scale;
        g_shell.privacy_mode = cfg::get_privacy_mode();

        // Load password aging threshold
        g_shell.password_max_age_days = cfg::get_password_max_age_days();

        // Native Messaging bridge self-registration and startup
        bridge::RegisterNativeMessagingHosts();
        bridge::BridgeServer::GetInstance().Start();
    }

    ui::OskPreFrame(); // Intercept mouse clicks over OSK before widgets see them
    ui::Initialize();
    ActiveTab(); // ensure tab exists

    // Bridge IPC synchronization with browser extension
    {
        VaultState& curV = ActiveVault();
        static bool s_bridge_was_unlocked = false;
        static uint32_t s_bridge_last_hash = 0;

        if (curV.unlocked)
        {
            bridge::BridgeServer::GetInstance().DrainPendingWrites(
                curV.creds,
                curV.master_key,
                [&]() {
                    VaultMarkChanged(curV, "EXTENSION_SAVE");
                    save_vault_to_disk(curV);
                    rebuild_groups(g_shell, curV.creds);
                    rebuild_tags(g_shell, curV.creds);
                });

            if (!s_bridge_was_unlocked || s_bridge_last_hash != curV.current_hash)
            {
                s_bridge_was_unlocked = true;
                s_bridge_last_hash = curV.current_hash;
                bridge::BridgeServer::GetInstance().OnVaultUnlocked(curV.creds, curV.vault_path);
            }
        }
        else
        {
            if (s_bridge_was_unlocked)
            {
                s_bridge_was_unlocked = false;
                s_bridge_last_hash = 0;
                bridge::BridgeServer::GetInstance().OnVaultLocked();
            }
        }
    }

    // Always draw shell; inside it, draw locked or unlocked for ActiveVault()
    render_unlocked_screen(); // (this function now handles locked internally)
}
