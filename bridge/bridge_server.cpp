#include "bridge/bridge_server.h"
#include "bridge/domain_match.h"
#include "credentials/credential_ops.h"
#include "third_party/json.hpp"

#ifndef SODIUM_STATIC
#define SODIUM_STATIC
#endif
#include <sodium.h>
#include <sddl.h>
#include <algorithm>
#include <unordered_set>
#include <cctype>

namespace bridge {

// Domain-matching helpers (getRegistrableDomain, extractHostname,
// areDomainsEquivalent, ...) now live in bridge/domain_match.h so they can be
// unit-tested in isolation (tests/bridge_domain_test.cpp). Included above.

// ============================================================
// BridgeServer Implementation
// ============================================================

BridgeServer& BridgeServer::GetInstance()
{
    static BridgeServer s_instance;
    return s_instance;
}

BridgeServer::BridgeServer()
{
}

BridgeServer::~BridgeServer()
{
    Stop();
}

void BridgeServer::Start()
{
    if (m_running.exchange(true)) {
        return; // Already running
    }

    m_listener_thread = std::thread(&BridgeServer::ListenerLoop, this);
}

void BridgeServer::Stop()
{
    if (!m_running.exchange(false)) {
        return;
    }

    // Wake up listener by attempting a dummy connection to the pipe
    std::wstring sid = GetCurrentUserSid();
    if (!sid.empty()) {
        std::wstring pipeName = L"\\\\.\\pipe\\PasswordDefense_" + sid;
        HANDLE hDummy = CreateFileW(pipeName.c_str(), GENERIC_READ, 0, NULL, OPEN_EXISTING, 0, NULL);
        if (hDummy != INVALID_HANDLE_VALUE) {
            CloseHandle(hDummy);
        }
    }

    if (m_listener_thread.joinable()) {
        m_listener_thread.join();
    }

    // Close all remaining client pipes
    {
        std::lock_guard<std::mutex> lk(m_clients_mutex);
        for (HANDLE hPipe : m_active_clients) {
            CancelIoEx(hPipe, NULL);
            CloseHandle(hPipe);
        }
        m_active_clients.clear();
    }
}

std::wstring BridgeServer::GetCurrentUserSid()
{
    HANDLE hToken = NULL;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &hToken)) {
        return L"";
    }

    DWORD len = 0;
    GetTokenInformation(hToken, TokenUser, NULL, 0, &len);
    if (GetLastError() != ERROR_INSUFFICIENT_BUFFER || len == 0) {
        CloseHandle(hToken);
        return L"";
    }

    std::vector<BYTE> buf(len);
    if (!GetTokenInformation(hToken, TokenUser, buf.data(), len, &len)) {
        CloseHandle(hToken);
        return L"";
    }
    CloseHandle(hToken);

    TOKEN_USER* pUser = reinterpret_cast<TOKEN_USER*>(buf.data());
    LPWSTR pSidStr = NULL;
    if (!ConvertSidToStringSidW(pUser->User.Sid, &pSidStr)) {
        return L"";
    }

    std::wstring sid(pSidStr);
    LocalFree(pSidStr);
    return sid;
}

bool BridgeServer::VerifyClientProcess(HANDLE hPipe)
{
    ULONG clientPid = 0;
    if (!GetNamedPipeClientProcessId(hPipe, &clientPid)) {
        return false;
    }

    HANDLE hProcess = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, clientPid);
    if (!hProcess) {
        return false;
    }

    WCHAR imagePath[MAX_PATH] = { 0 };
    DWORD size = MAX_PATH;
    BOOL queryOk = QueryFullProcessImageNameW(hProcess, 0, imagePath, &size);
    CloseHandle(hProcess);

    if (!queryOk) {
        return false;
    }

    std::wstring pathStr(imagePath);
    size_t lastSlash = pathStr.find_last_of(L"\\/");
    std::wstring exeName = (lastSlash != std::wstring::npos) ? pathStr.substr(lastSlash + 1) : pathStr;

    for (auto& c : exeName) {
        c = static_cast<WCHAR>(towlower(c));
    }

    return (exeName == L"pw-bridge.exe");
}

void BridgeServer::ListenerLoop()
{
    std::wstring sid = GetCurrentUserSid();
    if (sid.empty()) return;
    std::wstring pipeName = L"\\\\.\\pipe\\PasswordDefense_" + sid;

    // DACL: Full Access (GA) to current user SID ONLY
    std::wstring sddl = L"D:(A;;GA;;;" + sid + L")";
    PSECURITY_DESCRIPTOR pSD = NULL;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.c_str(), SDDL_REVISION_1, &pSD, NULL)) {
        return;
    }

    SECURITY_ATTRIBUTES sa;
    sa.nLength = sizeof(sa);
    sa.lpSecurityDescriptor = pSD;
    sa.bInheritHandle = FALSE;

    while (m_running) {
        HANDLE hPipe = CreateNamedPipeW(
            pipeName.c_str(),
            PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
            PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
            PIPE_UNLIMITED_INSTANCES,
            65536,
            65536,
            0,
            &sa
        );

        if (hPipe == INVALID_HANDLE_VALUE) {
            Sleep(200);
            continue;
        }

        OVERLAPPED ovConnect = {};
        ovConnect.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);

        BOOL connected = ConnectNamedPipe(hPipe, &ovConnect);
        if (!connected) {
            DWORD err = GetLastError();
            if (err == ERROR_IO_PENDING) {
                while (m_running) {
                    DWORD waitRes = WaitForSingleObject(ovConnect.hEvent, 500);
                    if (waitRes == WAIT_OBJECT_0) {
                        connected = TRUE;
                        break;
                    }
                }
            } else if (err == ERROR_PIPE_CONNECTED) {
                connected = TRUE;
            }
        }

        CloseHandle(ovConnect.hEvent);

        if (!m_running) {
            CloseHandle(hPipe);
            break;
        }

        if (connected) {
            if (!VerifyClientProcess(hPipe)) {
                DisconnectNamedPipe(hPipe);
                CloseHandle(hPipe);
                continue;
            }

            std::thread([this, hPipe]() {
                HandleClient(hPipe);
            }).detach();
        } else {
            CloseHandle(hPipe);
        }
    }

    if (pSD) {
        LocalFree(pSD);
    }
}

void BridgeServer::HandleClient(HANDLE hPipe)
{
    {
        std::lock_guard<std::mutex> lk(m_clients_mutex);
        m_active_clients.push_back(hPipe);
    }

    std::vector<char> buffer(65536);
    std::string fullMessage;

    while (m_running) {
        DWORD bytesRead = 0;
        BOOL ok = ReadFile(hPipe, buffer.data(), static_cast<DWORD>(buffer.size()), &bytesRead, NULL);
        if (bytesRead > 0) {
            fullMessage.append(buffer.data(), bytesRead);
        }
        if (!ok) {
            DWORD err = GetLastError();
            if (err == ERROR_MORE_DATA) {
                continue;
            }
            break; // Disconnected or closed
        }

        if (!fullMessage.empty()) {
            std::string response = ProcessMessage(fullMessage);
            DWORD written = 0;
            BOOL writeOk = WriteFile(hPipe, response.data(), static_cast<DWORD>(response.size()), &written, NULL);
            if (!writeOk) break;
            fullMessage.clear();
        }
    }

    {
        std::lock_guard<std::mutex> lk(m_clients_mutex);
        m_active_clients.erase(
            std::remove(m_active_clients.begin(), m_active_clients.end(), hPipe),
            m_active_clients.end());
    }

    FlushFileBuffers(hPipe);
    DisconnectNamedPipe(hPipe);
    CloseHandle(hPipe);
}

void BridgeServer::BroadcastEvent(const std::string& eventType)
{
    nlohmann::json evt;
    evt["event"] = eventType;
    std::string payload = evt.dump();

    std::lock_guard<std::mutex> lk(m_clients_mutex);
    for (HANDLE hPipe : m_active_clients) {
        DWORD written = 0;
        WriteFile(hPipe, payload.data(), static_cast<DWORD>(payload.size()), &written, NULL);
    }
}

void BridgeServer::OnVaultUnlocked(const std::vector<Credential>& creds, const std::string& vaultPath)
{
    {
        std::lock_guard<std::mutex> lk(m_cache_mutex);
        m_is_unlocked = true;
        m_active_vault_path = vaultPath;
        m_cached_creds = creds;
    }

    BroadcastEvent("vault_unlocked");
}

void BridgeServer::OnVaultLocked()
{
    {
        std::lock_guard<std::mutex> lk(m_cache_mutex);
        m_is_unlocked = false;
        m_active_vault_path.clear();

        // Secure zeroization invariant:
        for (auto& c : m_cached_creds) {
            if (!c.password.empty()) sodium_memzero((void*)c.password.data(), c.password.capacity());
            if (!c.user.empty()) sodium_memzero((void*)c.user.data(), c.user.capacity());
            if (!c.email.empty()) sodium_memzero((void*)c.email.data(), c.email.capacity());
            if (!c.website.empty()) sodium_memzero((void*)c.website.data(), c.website.capacity());
            if (!c.notes.empty()) sodium_memzero((void*)c.notes.data(), c.notes.capacity());
            if (!c.totp_secret.empty()) sodium_memzero((void*)c.totp_secret.data(), c.totp_secret.capacity());
        }
        m_cached_creds.clear();
        m_cached_creds.shrink_to_fit();
    }

    BroadcastEvent("vault_locked");
}

void BridgeServer::OnVaultModified(const std::vector<Credential>& creds)
{
    {
        std::lock_guard<std::mutex> lk(m_cache_mutex);
        if (m_is_unlocked) {
            m_cached_creds = creds;
        }
    }

    BroadcastEvent("vault_modified");
}

bool BridgeServer::HasPendingWrites() const
{
    std::lock_guard<std::mutex> lk(const_cast<std::mutex&>(m_queue_mutex));
    return !m_pending_writes.empty();
}

void BridgeServer::DrainPendingWrites(
    std::vector<Credential>& uiCreds,
    const std::vector<uint8_t>& masterKey,
    std::function<void()> onStateChanged)
{
    std::vector<std::shared_ptr<PendingCommand>> commands;
    {
        std::lock_guard<std::mutex> lk(m_queue_mutex);
        if (m_pending_writes.empty()) return;
        commands.swap(m_pending_writes);
    }

    if (masterKey.empty()) {
        for (auto& cmd : commands) {
            SaveResult res;
            res.ok = false;
            res.error = "Vault locked";
            cmd->completion_promise.set_value(res);
        }
        return;
    }

    bool stateChanged = false;

    for (auto& cmd : commands) {
        SaveResult res;
        if (cmd->action == "save_new") {
            Credential c;
            c.title = cmd->title.empty() ? cmd->hostname : cmd->title;
            c.user = cmd->username;
            c.password = cmd->password;
            c.website = cmd->hostname;
            c.notes = cmd->notes;
            c.totp_secret = cmd->totp_secret;
            c.type = CredType::Password;

            int max_id = 0;
            for (const auto& cr : uiCreds)
                if (cr.id > max_id) max_id = cr.id;
            c.id = max_id + 1;

            const int64_t now_ms = static_cast<int64_t>(std::time(nullptr)) * 1000;
            c.created_at_ms = now_ms;
            c.updated_at_ms = now_ms;

            unsigned char b[16];
            randombytes_buf(b, sizeof(b));
            b[6] = (b[6] & 0x0f) | 0x40; // v4
            b[8] = (b[8] & 0x3f) | 0x80;
            char hex[37];
            snprintf(hex, sizeof(hex),
                "%02x%02x%02x%02x-%02x%02x-%02x%02x-%02x%02x-%02x%02x%02x%02x%02x%02x",
                b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
                b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]);
            c.uuid = hex;

            uiCreds.push_back(c);
            res.ok = true;
            res.uuid = c.uuid;
            stateChanged = true;
        }
        else if (cmd->action == "update" && !cmd->existing_id.empty()) {
            bool found = false;
            for (auto& c : uiCreds) {
                if (c.uuid == cmd->existing_id) {
                    if (!cmd->password.empty()) c.password = cmd->password;
                    if (!cmd->title.empty()) c.title = cmd->title;
                    if (!cmd->username.empty()) c.user = cmd->username;
                    if (!cmd->hostname.empty()) c.website = cmd->hostname;
                    c.notes = cmd->notes;
                    c.totp_secret = cmd->totp_secret;
                    c.updated_at_ms = static_cast<int64_t>(std::time(nullptr)) * 1000;
                    res.ok = true;
                    res.uuid = c.uuid;
                    stateChanged = true;
                    found = true;
                    break;
                }
            }
            if (!found) {
                res.ok = false;
                res.error = "Credential not found";
            }
        }
        else if (cmd->action == "delete" && !cmd->existing_id.empty()) {
            auto it = std::find_if(uiCreds.begin(), uiCreds.end(), [&](const Credential& cr) {
                return cr.uuid == cmd->existing_id;
            });
            if (it != uiCreds.end()) {
                uiCreds.erase(it);
                res.ok = true;
                res.uuid = cmd->existing_id;
                stateChanged = true;
            } else {
                res.ok = false;
                res.error = "Credential not found";
            }
        }
        else {
            res.ok = false;
            res.error = "Invalid action";
        }

        cmd->completion_promise.set_value(res);
    }

    if (stateChanged) {
        {
            std::lock_guard<std::mutex> lk(m_cache_mutex);
            m_cached_creds = uiCreds;
        }
        if (onStateChanged) {
            onStateChanged();
        }
        BroadcastEvent("vault_modified");
    }
}

std::string BridgeServer::ProcessMessage(const std::string& jsonRequest)
{
    nlohmann::json j;
    try {
        j = nlohmann::json::parse(jsonRequest);
    } catch (...) {
        return R"({"ok":false,"error":"Invalid JSON"})";
    }

    nlohmann::json resp;
    try {
        std::string action = j.value("action", "");
        if (action == "status") {
            resp = nlohmann::json::parse(HandleStatus());
        } else if (action == "get_cards") {
            resp = nlohmann::json::parse(HandleCards());
        } else if (action == "get_identities") {
            resp = nlohmann::json::parse(HandleIdentities());
        } else if (action == "match") {
            resp = nlohmann::json::parse(HandleMatch(j.value("url", "")));
        } else if (action == "search") {
            resp = nlohmann::json::parse(HandleSearch(j.value("q", "")));
        } else if (action == "check") {
            resp = nlohmann::json::parse(HandleCheck(j.value("hostname", ""), j.value("username", ""), j.value("password", "")));
        } else if (action == "save") {
            resp = nlohmann::json::parse(HandleSave(
                j.value("save_action", j.value("action_type", "save_new")),
                j.value("hostname", j.value("website", "")),
                j.value("title", ""),
                j.value("username", j.value("user", "")),
                j.value("password", ""),
                j.value("existing_id", j.value("id", "")),
                j.value("notes", ""),
                j.value("totp_secret", "")));
        } else if (action == "delete") {
            resp = nlohmann::json::parse(HandleDelete(
                j.value("existing_id", j.value("id", ""))));
        } else {
            resp["ok"] = false;
            resp["error"] = "unknown_action";
        }
    } catch (...) {
        resp["ok"] = false;
        resp["error"] = "handler_error";
    }

    if (j.contains("_req_id")) {
        resp["_req_id"] = j["_req_id"];
    }

    return resp.dump();
}

static nlohmann::json CredentialToJson(const Credential& c) {
    nlohmann::json item = {
        {"uuid",        c.uuid},
        {"title",       c.title},
        {"user",        c.user},
        {"email",       c.email},
        {"password",    c.password},
        {"website",     c.website},
        {"group",       c.group},
        {"notes",       c.notes},
        {"totp_secret", c.totp_secret},
        {"is_favorite", c.is_favorite},
        {"is_pinned",   c.is_pinned},
        {"type",        static_cast<int>(c.type)},
        // Credit Card fields
        {"card_number",      c.card_number},
        {"card_expiry",      c.card_expiry},
        {"card_cvv",         c.card_cvv},
        {"card_brand",       c.card_brand},
        {"cardholder_name",  c.cardholder_name},
        {"card_address",     c.card_address},
        {"card_city",        c.card_city},
        {"card_postal_code", c.card_postal_code},
        // Identity fields
        {"full_name",        c.full_name},
        {"id_type",          c.id_type},
        {"id_number",        c.id_number},
        {"date_of_birth",    c.date_of_birth},
        {"expiry_date",      c.expiry_date},
        {"country",          c.country},
        {"address",          c.address},
        {"phone",            c.phone}
    };
    return item;
}

std::string BridgeServer::HandleStatus()
{
    std::lock_guard<std::mutex> lk(m_cache_mutex);
    nlohmann::json resp;
    resp["ok"] = true;
    resp["unlocked"] = m_is_unlocked;
    resp["credCount"] = m_is_unlocked ? m_cached_creds.size() : 0;
    resp["activeVault"] = m_active_vault_path;
    return resp.dump();
}

std::string BridgeServer::HandleCards()
{
    std::lock_guard<std::mutex> lk(m_cache_mutex);
    nlohmann::json arr = nlohmann::json::array();
    if (!m_is_unlocked) {
        nlohmann::json err;
        err["ok"] = false;
        err["error"] = "Vault locked";
        return err.dump();
    }
    for (const auto& c : m_cached_creds) {
        if (c.is_deleted()) continue;
        if (c.type == CredType::CreditCard) {
            arr.push_back(CredentialToJson(c));
        }
    }
    nlohmann::json resp;
    resp["ok"] = true;
    resp["cards"] = arr;
    return resp.dump();
}

std::string BridgeServer::HandleIdentities()
{
    std::lock_guard<std::mutex> lk(m_cache_mutex);
    nlohmann::json arr = nlohmann::json::array();
    if (!m_is_unlocked) {
        nlohmann::json err;
        err["ok"] = false;
        err["error"] = "Vault locked";
        return err.dump();
    }
    for (const auto& c : m_cached_creds) {
        if (c.is_deleted()) continue;
        if (c.type == CredType::Identity) {
            arr.push_back(CredentialToJson(c));
        }
    }
    nlohmann::json resp;
    resp["ok"] = true;
    resp["identities"] = arr;
    return resp.dump();
}

std::string BridgeServer::HandleMatch(const std::string& url)
{
    std::string tabHost = extractHostname(url);
    nlohmann::json arr = nlohmann::json::array();

    {
        std::lock_guard<std::mutex> lk(m_cache_mutex);
        if (!m_is_unlocked) {
            nlohmann::json err;
            err["ok"] = false;
            err["error"] = "Vault locked";
            return err.dump();
        }

        for (const auto& c : m_cached_creds) {
            if (c.is_deleted()) continue;
            if (c.website.empty()) continue;
            std::string credHost = extractHostname(c.website);
            if (credHost == tabHost || areDomainsEquivalent(credHost, tabHost)) {
                arr.push_back(CredentialToJson(c));
            }
        }
    }

    nlohmann::json resp;
    resp["ok"] = true;
    resp["credentials"] = arr;
    return resp.dump();
}

std::string BridgeServer::HandleSearch(const std::string& query)
{
    std::string q = query;
    std::transform(q.begin(), q.end(), q.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });

    nlohmann::json arr = nlohmann::json::array();

    {
        std::lock_guard<std::mutex> lk(m_cache_mutex);
        if (!m_is_unlocked) {
            nlohmann::json err;
            err["ok"] = false;
            err["error"] = "Vault locked";
            return err.dump();
        }

        auto toLower = [](std::string s) {
            std::transform(s.begin(), s.end(), s.begin(), [](unsigned char ch) { return static_cast<char>(std::tolower(ch)); });
            return s;
        };

        for (const auto& c : m_cached_creds) {
            if (c.is_deleted()) continue;

            if (q.empty() ||
                toLower(c.title).find(q) != std::string::npos ||
                toLower(c.user).find(q) != std::string::npos ||
                toLower(c.email).find(q) != std::string::npos ||
                toLower(c.website).find(q) != std::string::npos ||
                toLower(c.notes).find(q) != std::string::npos)
            {
                arr.push_back(CredentialToJson(c));
                if (arr.size() >= 50) break;
            }
        }
    }

    nlohmann::json resp;
    resp["ok"] = true;
    resp["credentials"] = arr;
    return resp.dump();
}

std::string BridgeServer::HandleCheck(const std::string& hostname, const std::string& username, const std::string& password)
{
    if (hostname.empty() || username.empty() || password.empty()) {
        nlohmann::json err;
        err["ok"] = false;
        err["error"] = "Missing required fields";
        return err.dump();
    }

    std::string submittedDomain = getRegistrableDomain(hostname);
    std::string action = "save_new";
    std::string existing_id;
    std::string existing_title;

    {
        std::lock_guard<std::mutex> lk(m_cache_mutex);
        if (!m_is_unlocked) {
            nlohmann::json err;
            err["ok"] = false;
            err["error"] = "Vault locked";
            return err.dump();
        }

        for (const auto& c : m_cached_creds) {
            if (c.is_deleted()) continue;
            if (c.website.empty()) continue;

            std::string credDomain = extractHostname(c.website);
            if (credDomain != submittedDomain && !areDomainsEquivalent(credDomain, submittedDomain)) continue;

            std::string credUser = c.user.empty() ? c.email : c.user;
            if (credUser != username) continue;

            if (c.password == password) {
                action = "already_exists";
                break;
            } else {
                action = "update";
                existing_id = c.uuid;
                existing_title = c.title;
                break;
            }
        }
    }

    nlohmann::json resp;
    resp["ok"] = true;
    resp["action"] = action;
    resp["existing_id"] = existing_id.empty() ? nlohmann::json(nullptr) : nlohmann::json(existing_id);
    resp["existing_title"] = existing_title.empty() ? nlohmann::json(nullptr) : nlohmann::json(existing_title);
    return resp.dump();
}

std::string BridgeServer::HandleSave(const std::string& action, const std::string& hostname, const std::string& title,
                                     const std::string& username, const std::string& password, const std::string& existing_id,
                                     const std::string& notes, const std::string& totp_secret)
{
    {
        std::lock_guard<std::mutex> lk(m_cache_mutex);
        if (!m_is_unlocked) {
            nlohmann::json err;
            err["ok"] = false;
            err["error"] = "Vault locked";
            return err.dump();
        }
    }

    auto cmd = std::make_shared<PendingCommand>();
    cmd->id = m_next_cmd_id.fetch_add(1);
    cmd->action = action;
    cmd->hostname = hostname;
    cmd->title = title;
    cmd->username = username;
    cmd->password = password;
    cmd->existing_id = existing_id;
    cmd->notes = notes;
    cmd->totp_secret = totp_secret;

    auto fut = cmd->completion_promise.get_future();

    {
        std::lock_guard<std::mutex> lk(m_queue_mutex);
        m_pending_writes.push_back(cmd);
    }

    // Wait up to 5 seconds for UI thread to drain
    if (fut.wait_for(std::chrono::seconds(5)) == std::future_status::timeout) {
        nlohmann::json timeoutErr;
        timeoutErr["ok"] = false;
        timeoutErr["error"] = "Timeout waiting for UI thread";
        return timeoutErr.dump();
    }

    SaveResult res = fut.get();
    nlohmann::json resp;
    resp["ok"] = res.ok;
    if (res.ok) {
        resp["uuid"] = res.uuid;
    } else {
        resp["error"] = res.error;
    }
    return resp.dump();
}

std::string BridgeServer::HandleDelete(const std::string& existing_id)
{
    if (existing_id.empty()) {
        nlohmann::json err;
        err["ok"] = false;
        err["error"] = "Missing credential id";
        return err.dump();
    }

    {
        std::lock_guard<std::mutex> lk(m_cache_mutex);
        if (!m_is_unlocked) {
            nlohmann::json err;
            err["ok"] = false;
            err["error"] = "Vault locked";
            return err.dump();
        }
    }

    auto cmd = std::make_shared<PendingCommand>();
    cmd->id = m_next_cmd_id.fetch_add(1);
    cmd->action = "delete";
    cmd->existing_id = existing_id;

    auto fut = cmd->completion_promise.get_future();

    {
        std::lock_guard<std::mutex> lk(m_queue_mutex);
        m_pending_writes.push_back(cmd);
    }

    // Wait up to 5 seconds for UI thread to drain
    if (fut.wait_for(std::chrono::seconds(5)) == std::future_status::timeout) {
        nlohmann::json timeoutErr;
        timeoutErr["ok"] = false;
        timeoutErr["error"] = "Timeout waiting for UI thread";
        return timeoutErr.dump();
    }

    SaveResult res = fut.get();
    nlohmann::json resp;
    resp["ok"] = res.ok;
    if (res.ok) {
        resp["deleted_id"] = res.uuid;
    } else {
        resp["error"] = res.error;
    }
    return resp.dump();
}

} // namespace bridge
