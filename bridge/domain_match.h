// domain_match.h — pure domain-matching helpers for the extension bridge.
//
// Extracted verbatim from bridge_server.cpp so the logic can be unit-tested in
// isolation (see tests/bridge_domain_test.cpp). No app, pipe, or vault needed:
// these depend only on the standard library. Functions are `inline` so both
// bridge_server.cpp and the test can include this header without ODR conflicts.

#pragma once

#include <string>
#include <vector>
#include <unordered_set>
#include <algorithm>
#include <cctype>

namespace bridge {

// ============================================================
// Domain Matching Helpers (proven from local_server)
// ============================================================

inline const std::unordered_set<std::string>& getPublicSuffixes()
{
    static const std::unordered_set<std::string> s = {
        "co.uk", "org.uk", "me.uk", "ltd.uk", "plc.uk", "net.uk",
        "com.au", "net.au", "org.au", "edu.au", "gov.au",
        "co.nz", "net.nz", "org.nz",
        "co.jp", "ne.jp", "or.jp", "ac.jp", "go.jp",
        "co.kr", "ne.kr", "re.kr",
        "co.za", "org.za", "net.za",
        "com.br", "net.br", "org.br",
        "com.mx", "org.mx", "net.mx",
        "com.sg", "edu.sg", "gov.sg",
        "com.hk", "org.hk", "edu.hk",
        "co.in", "net.in", "org.in", "gen.in",
        "qc.ca", "on.ca", "bc.ca", "ab.ca",
        "github.io", "gitlab.io", "herokuapp.com", "pages.dev",
        "netlify.app", "vercel.app", "azurewebsites.net",
        "cloudfront.net", "s3.amazonaws.com", "appspot.com",
        "firebaseapp.com", "web.app", "myshopify.com",
        "wordpress.com", "blogspot.com", "wixsite.com",
        "weebly.com"
    };
    return s;
}

inline std::vector<std::string> splitLabels(const std::string& host)
{
    std::vector<std::string> labels;
    std::string cur;
    for (char c : host) {
        if (c == '.') {
            if (!cur.empty()) labels.push_back(cur);
            cur.clear();
        } else {
            cur += c;
        }
    }
    if (!cur.empty()) labels.push_back(cur);
    return labels;
}

inline bool isIPAddress(const std::string& host)
{
    if (host.empty()) return false;
    for (char c : host) {
        if (c != '.' && !std::isdigit(static_cast<unsigned char>(c))) return false;
    }
    return true;
}

inline std::string getRegistrableDomain(const std::string& hostname)
{
    if (isIPAddress(hostname)) return hostname;

    auto labels = splitLabels(hostname);
    if (labels.size() <= 2) return hostname;

    const auto& suffixes = getPublicSuffixes();

    if (labels.size() >= 4) {
        std::string ps3 = labels[labels.size()-3] + "." + labels[labels.size()-2] + "." + labels[labels.size()-1];
        if (suffixes.count(ps3))
            return labels[labels.size()-4] + "." + ps3;
    }

    if (labels.size() >= 3) {
        std::string ps2 = labels[labels.size()-2] + "." + labels[labels.size()-1];
        if (suffixes.count(ps2))
            return labels[labels.size()-3] + "." + ps2;
    }

    return labels[labels.size()-2] + "." + labels[labels.size()-1];
}

inline std::string extractHostname(const std::string& urlOrDomain)
{
    auto schemeEnd = urlOrDomain.find("://");
    size_t start = (schemeEnd != std::string::npos) ? schemeEnd + 3 : 0;
    size_t end = urlOrDomain.find_first_of(":/", start);
    std::string host = urlOrDomain.substr(start, end == std::string::npos ? end : end - start);
    std::transform(host.begin(), host.end(), host.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return getRegistrableDomain(host);
}

// ============================================================
// Equivalent Domains Engine
// ============================================================

inline const std::vector<std::vector<std::string>>& getKnownEquivalentClusters()
{
    static const std::vector<std::vector<std::string>> clusters = {
        // Google ecosystem
        { "google.com", "youtube.com", "gmail.com", "blogger.com", "blogspot.com" },
        // Microsoft ecosystem
        { "microsoft.com", "live.com", "office.com", "outlook.com", "xbox.com", "skype.com", "microsoftonline.com", "bing.com", "msn.com", "hotmail.com" },
        // Apple ecosystem
        { "apple.com", "icloud.com" },
        // Amazon ecosystem
        { "amazon.com", "primevideo.com", "audible.com", "twitch.tv" },
        // Meta ecosystem
        { "facebook.com", "instagram.com", "threads.net", "messenger.com" },
        // PayPal / eBay
        { "paypal.com", "ebay.com" },
        // Twitter / X
        { "x.com", "twitter.com" },
        // Sony
        { "playstation.com", "sony.com", "sonyentertainmentnetwork.com" },
        // Yahoo
        { "yahoo.com", "aol.com" },
        // Discord
        { "discord.com", "discordapp.com" },
        // Reddit
        { "reddit.com", "redd.it" },
        // Steam
        { "steampowered.com", "steamcommunity.com" }
    };
    return clusters;
}

inline bool areDomainsEquivalent(const std::string& d1, const std::string& d2)
{
    if (d1.empty() || d2.empty()) return false;
    if (d1 == d2) return true;

    // Check known clusters
    const auto& clusters = getKnownEquivalentClusters();
    for (const auto& cluster : clusters) {
        bool hasD1 = false;
        bool hasD2 = false;
        for (const auto& domain : cluster) {
            if (d1 == domain) hasD1 = true;
            if (d2 == domain) hasD2 = true;
            if (hasD1 && hasD2) return true;
        }
    }

    // Check ccTLD equivalence: e.g. amazon.com vs amazon.co.uk or google.com vs google.de
    auto getBrand = [](const std::string& d) -> std::string {
        size_t dot = d.find('.');
        return (dot != std::string::npos) ? d.substr(0, dot) : d;
    };
    std::string b1 = getBrand(d1);
    std::string b2 = getBrand(d2);
    if (!b1.empty() && b1 == b2) {
        static const std::unordered_set<std::string> multiTldBrands = {
            "amazon", "google", "ebay", "wikipedia", "yahoo", "craigslist"
        };
        if (multiTldBrands.count(b1)) {
            return true;
        }
    }

    return false;
}

} // namespace bridge
