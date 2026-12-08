// bridge_domain_test.cpp — standalone test for the extension bridge's
// domain-matching logic (bridge/domain_match.h). Pure std, no app/pipe/vault.
//
// This is the logic the browser extension relies on to decide which saved
// login to offer for the current tab. Two failure modes matter:
//   - a FALSE MATCH (offering google creds on g00gle.com) = a phishing risk
//   - a MISSED MATCH (not offering amazon.co.uk creds on amazon.com) = annoyance
// Both are covered below.
//
// Build/run: tests/build_bridge_domain_test.ps1

#include "../bridge/domain_match.h"

#include <cstdio>
#include <string>

using namespace bridge;

static int g_pass = 0;
static int g_fail = 0;

static void eq(const std::string& got, const std::string& want, const char* name) {
    if (got == want) { g_pass++; std::printf("  [PASS] %s\n", name); }
    else { g_fail++; std::printf("  [FAIL] %s  (got \"%s\", want \"%s\")\n", name, got.c_str(), want.c_str()); }
}
static void tru(bool cond, const char* name) {
    if (cond) { g_pass++; std::printf("  [PASS] %s\n", name); }
    else { g_fail++; std::printf("  [FAIL] %s\n", name); }
}

// Mirrors what HandleMatch does: compare the registrable domains of the tab URL
// and a stored credential's website, treating equivalent domains as a match.
static bool tabMatchesCred(const std::string& tabUrl, const std::string& credWebsite) {
    std::string tab  = extractHostname(tabUrl);
    std::string cred = extractHostname(credWebsite);
    return tab == cred || areDomainsEquivalent(tab, cred);
}

int main() {
    std::printf("bridge domain-matching test\n");
    std::printf("===========================\n");

    // --- getRegistrableDomain: strip subdomains, respect public suffixes ----
    std::printf("\ngetRegistrableDomain\n");
    eq(getRegistrableDomain("google.com"),           "google.com",   "apex domain unchanged");
    eq(getRegistrableDomain("www.google.com"),       "google.com",   "strip www");
    eq(getRegistrableDomain("accounts.mail.google.com"), "google.com", "strip deep subdomains");
    eq(getRegistrableDomain("foo.co.uk"),            "foo.co.uk",    "co.uk public suffix kept whole");
    eq(getRegistrableDomain("www.bbc.co.uk"),        "bbc.co.uk",    "strip www above co.uk suffix");
    eq(getRegistrableDomain("myapp.github.io"),      "myapp.github.io", "github.io treated as suffix (per-user site)");
    eq(getRegistrableDomain("192.168.1.1"),          "192.168.1.1",  "IPv4 left as-is");
    eq(getRegistrableDomain("localhost"),            "localhost",    "single label left as-is");

    // --- extractHostname: scheme/port/path stripping + lowercasing ----------
    std::printf("\nextractHostname\n");
    eq(extractHostname("https://www.google.com/search?q=1"), "google.com", "scheme + path stripped");
    eq(extractHostname("http://Example.COM"),                "example.com", "lowercased");
    eq(extractHostname("https://sub.amazon.co.uk/gp/cart"),  "amazon.co.uk", "subdomain + path over ccTLD suffix");
    eq(extractHostname("google.com"),                        "google.com",  "bare hostname (no scheme)");
    eq(extractHostname("https://localhost:8080/app"),        "localhost",   "port stripped");

    // --- areDomainsEquivalent: clusters, ccTLD brands, and NON-matches ------
    std::printf("\nareDomainsEquivalent (positives)\n");
    tru(areDomainsEquivalent("google.com", "google.com"),    "identical domains");
    tru(areDomainsEquivalent("google.com", "youtube.com"),   "Google cluster: google<->youtube");
    tru(areDomainsEquivalent("microsoft.com", "outlook.com"),"Microsoft cluster: microsoft<->outlook");
    tru(areDomainsEquivalent("x.com", "twitter.com"),        "X cluster: x.com<->twitter.com");
    tru(areDomainsEquivalent("paypal.com", "ebay.com"),      "PayPal/eBay cluster");
    tru(areDomainsEquivalent("amazon.com", "amazon.co.uk"),  "ccTLD brand: amazon.com<->amazon.co.uk");
    tru(areDomainsEquivalent("google.com", "google.de"),     "ccTLD brand: google.com<->google.de");

    std::printf("\nareDomainsEquivalent (must NOT match)\n");
    tru(!areDomainsEquivalent("google.com", "facebook.com"), "unrelated domains don't match");
    tru(!areDomainsEquivalent("", "google.com"),             "empty domain never matches");
    tru(!areDomainsEquivalent("google.com", ""),             "empty domain never matches (rhs)");
    tru(!areDomainsEquivalent("g00gle.com", "google.com"),   "lookalike (g00gle) does NOT match google");
    tru(!areDomainsEquivalent("sony.com", "sony.de"),        "ccTLD only matches whitelisted brands (sony excluded)");
    tru(!areDomainsEquivalent("github.com", "gitlab.com"),   "github != gitlab");

    // --- end-to-end: tab URL vs stored credential (HandleMatch semantics) ---
    std::printf("\nend-to-end tab-vs-credential match\n");
    tru(tabMatchesCred("https://accounts.google.com/signin", "google.com"), "google subdomain tab matches google.com cred");
    tru(tabMatchesCred("https://mail.google.com", "youtube.com"),           "google tab matches youtube cred (same cluster)");
    tru(tabMatchesCred("https://www.amazon.com/gp", "amazon.co.uk"),        "amazon.com tab matches amazon.co.uk cred");
    tru(!tabMatchesCred("https://github.com", "gitlab.com"),                "github tab does NOT match gitlab cred");
    tru(!tabMatchesCred("https://g00gle.com", "google.com"),               "phishing lookalike tab does NOT match google cred");

    std::printf("\n===========================\n");
    std::printf("%d passed, %d failed\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}
