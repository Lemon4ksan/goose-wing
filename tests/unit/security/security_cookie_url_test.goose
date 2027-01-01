// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Regression suite for cookie and URL security alerts (#435-#436):
//   - Alert #435 (cookie/engine.goose): non-host-only Domain cookies collide across ports,
//     and Secure upgrades / HTTPS Max-Age=0 deletions update or remove ALL colliding NonSecure slots.
//   - Alert #436 (core/url/origin.goose): wildcard PSL rules for all 7 Japanese designated cities
//     (kawasaki, kitakyushu, kobe, nagoya, sapporo, sendai, yokohama) with city.<city>.jp exceptions.
//
// RUN: goose build -o %t.exe %s
// RUN: %t.exe
import std;
import crypto from "SorinS/goose-crypto@v1.0.0";
import wing from "../../..";
import lit from "github.com/Lemon4ksan/goose-lit@v0.1.0";
import goose_core from "Lemon4ksan/goose-core@v0.1.3";
import url from "Lemon4ksan/goose-url@v0.1.0";

namespace cookie = wing_cookie;
namespace core = wing_core;
namespace security = wing_security;

fn build_header_str(jar: cookie::CanonicalCookieJar&, url: const u8[:], now_us: i64) -> u8[..512] {
    var out: u8[..512] = [];
    cookie::build_cookie_header(jar, url, now_us, out);
    return out;
}

fn make_domain_nonsecure_cookie(
    name:   const u8[:],
    val:    const u8[:],
    domain: const u8[:],
    port:   i32,
    t_us:   i64,
    seq:    i64,
) -> cookie::CanonicalCookie {
    var c = cookie::new_canonical_cookie(name, val);
    c.with_domain(domain, false)
     .with_path("/")
     .with_source(cookie::SourceScheme.NonSecure, port);
    c.creation_utc = t_us;
    c.last_access_utc = t_us;
    c.last_update_utc = t_us;
    c.creation_seq = seq;
    return c;
}

fn test_alert_435_domain_cookies_across_ports(t: lit::T&) {
    var clock = lit::new_mock_clock(1700000000000000);
    let t1 = clock.now_us;
    let t2 = lit::advance_sec(clock, 10);
    let t3 = lit::advance_sec(clock, 10);

    var jar = cookie::CanonicalCookieJar { .. };
    t.require_true(
        cookie::set_cookie_header(
            jar, "http://app.example.com:8080/", "sid=from_8080; Domain=example.com; Path=/", t1,
        ),
        "insert Domain cookie from port 8080",
    );
    t.require_true(
        cookie::set_cookie_header(
            jar, "http://app.example.com:80/", "sid=from_80; Domain=example.com; Path=/", t2,
        ),
        "overwrite Domain cookie from port 80",
    );

    t.assert_eq(jar.cookies.len, 1, "Domain cookie across ports must collide to 1 entry");
    t.assert_bytes_eq(jar.cookies[0].value[..], "from_80", "latest port value wins");
    t.assert_eq(jar.cookies[0].creation_utc, t1, "creation_utc preserved across port overwrite");
    t.assert_eq(jar.overwritten_count, 1, "overwritten_count incremented");

    let hdr_http = build_header_str(jar, "http://sub.example.com:9000/", t2);
    t.assert_bytes_eq(hdr_http[..], "sid=from_80", "outgoing HTTP header has single sid");

    t.require_true(
        cookie::set_cookie_header(
            jar,
            "http://sub.example.com:9090/",
            "sid=gone; Domain=example.com; Path=/; Max-Age=0",
            t3,
        ),
        "Max-Age=0 from different port deletes Domain cookie",
    );
    t.assert_eq(jar.cookies.len, 0, "Domain cookie deleted across ports");
    t.assert_eq(jar.expired_overwrite_count, 1, "expired_overwrite_count incremented");
}

fn test_alert_435_secure_domain_and_host_only_obc(t: lit::T&) {
    var clock = lit::new_mock_clock(1700000000000000);
    let t1 = clock.now_us;
    let t2 = lit::advance_sec(clock, 10);

    var jar = cookie::CanonicalCookieJar { .. };
    t.require_true(
        cookie::set_cookie_header(
            jar,
            "https://app.example.com:443/",
            "sec_dom=p443; Domain=example.com; Secure; Path=/",
            t1,
        ),
        "insert Secure Domain cookie on 443",
    );
    t.require_true(
        cookie::set_cookie_header(
            jar,
            "https://app.example.com:8443/",
            "sec_dom=p8443; Domain=example.com; Secure; Path=/",
            t2,
        ),
        "overwrite Secure Domain cookie on 8443",
    );
    t.assert_eq(jar.cookies.len, 1, "Secure Domain cookie across ports collides");
    t.assert_bytes_eq(jar.cookies[0].value[..], "p8443");
    t.assert_eq(jar.cookies[0].creation_utc, t1);

    // Host-only cookies of the same scheme remain OBC port-isolated
    t.require_true(cookie::set_cookie_header(jar, "http://example.com:8080/", "h=p8080; Path=/", t1));
    t.require_true(cookie::set_cookie_header(jar, "http://example.com:80/", "h=p80; Path=/", t2));
    t.assert_eq(jar.cookies.len, 3, "host-only HTTP cookies stay separated by source_port");
    let h8080 = build_header_str(jar, "http://example.com:8080/", t2);
    let h80 = build_header_str(jar, "http://example.com:80/", t2);
    t.assert_bytes_eq(h8080[..], "h=p8080");
    t.assert_bytes_eq(h80[..], "h=p80");

    // Host-only Secure cookies on different HTTPS ports stay isolated as well
    t.require_true(
        cookie::set_cookie_header(jar, "https://example.com:443/", "hs=s443; Secure; Path=/", t1),
    );
    t.require_true(
        cookie::set_cookie_header(jar, "https://example.com:8443/", "hs=s8443; Secure; Path=/", t2),
    );
    t.assert_eq(jar.cookies.len, 5, "host-only Secure cookies stay port-isolated");
    t.assert_bytes_eq(build_header_str(jar, "https://example.com:443/", t2)[..], "sec_dom=p8443; hs=s443");
    t.assert_bytes_eq(build_header_str(jar, "https://example.com:8443/", t2)[..], "sec_dom=p8443; hs=s8443");
}

fn test_alert_435_secure_upgrade_multi_port(t: lit::T&) {
    var clock = lit::new_mock_clock(1700000000000000);
    let t0 = clock.now_us;
    let t1 = lit::advance_sec(clock, 10);
    let t2 = lit::advance_sec(clock, 10);
    let t3 = lit::advance_sec(clock, 10);
    let t4 = lit::advance_sec(clock, 10);

    var jar = cookie::CanonicalCookieJar { .. };
    t.require_true(cookie::set_cookie_header(jar, "https://example.com/", "keep=1; Secure; Path=/", t0));
    t.require_true(cookie::set_cookie_header(jar, "http://example.com:8080/", "sid=insec_8080; Path=/", t1));
    t.require_true(cookie::set_cookie_header(jar, "https://example.com/", "tail=2; Secure; Path=/", t1 + 100));
    t.require_true(cookie::set_cookie_header(jar, "http://example.com:443/", "sid=insec_443; Path=/", t2));
    t.require_true(cookie::set_cookie_header(jar, "http://example.com:3000/", "sid=insec_3000; Path=/", t3));
    // Different path cookie must not be touched by "/" upgrade
    t.require_true(cookie::set_cookie_header(jar, "http://example.com:8080/sub", "sid=sub_path; Path=/sub", t3));
    t.assert_eq(jar.cookies.len, 6, "6 cookies stored before Secure upgrade");

    t.require_true(
        cookie::set_cookie_header(jar, "https://example.com:443/", "sid=sec_443; Secure; Path=/", t4),
        "Secure cookie upgrades all colliding NonSecure slots",
    );

    t.assert_eq(jar.cookies.len, 4, "3 colliding NonSecure slots collapsed to 1 Secure slot");
    t.assert_bytes_eq(jar.cookies[0].name[..], "keep");
    t.assert_bytes_eq(jar.cookies[1].name[..], "sid");
    t.assert_bytes_eq(jar.cookies[1].value[..], "sec_443");
    t.assert_true(jar.cookies[1].secure);
    t.assert_true(jar.cookies[1].source_scheme == cookie::SourceScheme.Secure);
    t.assert_eq(jar.cookies[1].creation_utc, t1, "inherited earliest colliding creation_utc");
    t.assert_bytes_eq(jar.cookies[2].name[..], "tail");
    t.assert_bytes_eq(jar.cookies[3].path[..], "/sub");

    let hdr_https_443 = build_header_str(jar, "https://example.com:443/", t4);
    t.assert_bytes_eq(
        hdr_https_443[..],
        "keep=1; sid=sec_443; tail=2",
        "HTTPS :443 Cookie header must not leak any NonSecure duplicate",
    );
    let hdr_https_8080 = build_header_str(jar, "https://example.com:8080/", t4);
    t.assert_bytes_eq(hdr_https_8080[..], "", "no stale NonSecure :8080 cookie remains");
    let hdr_http_443 = build_header_str(jar, "http://example.com:443/", t4);
    t.assert_bytes_eq(hdr_http_443[..], "", "HTTP :443 sees no cookie after upgrade");
}

fn test_alert_435_https_max_age_zero_multi_port(t: lit::T&) {
    var clock = lit::new_mock_clock(1700000000000000);
    let t0 = clock.now_us;
    let t1 = lit::advance_sec(clock, 10);
    let t2 = lit::advance_sec(clock, 10);
    let t3 = lit::advance_sec(clock, 10);
    let t4 = lit::advance_sec(clock, 10);

    var jar = cookie::CanonicalCookieJar { .. };
    t.require_true(cookie::set_cookie_header(jar, "https://example.com/", "other=ok; Secure; Path=/", t0));
    t.require_true(cookie::set_cookie_header(jar, "http://example.com:8080/", "sid=insec_8080; Path=/", t1));
    t.require_true(cookie::set_cookie_header(jar, "http://example.com:443/", "sid=insec_443; Path=/", t2));
    t.require_true(cookie::set_cookie_header(jar, "http://example.com:80/", "sid=insec_80; Path=/", t3));
    t.assert_eq(jar.cookies.len, 4);

    t.require_true(
        cookie::set_cookie_header(jar, "https://example.com:443/", "sid=deleted; Path=/; Max-Age=0", t4),
        "HTTPS Max-Age=0 removes all matching NonSecure slots",
    );
    t.assert_eq(jar.cookies.len, 1, "only unrelated 'other' cookie survives");
    t.assert_bytes_eq(jar.cookies[0].name[..], "other");
    t.assert_eq(jar.evicted_expired_count, 3, "all 3 expired-overwrite evictions counted");
    t.assert_eq(jar.expired_overwrite_count, 3, "expired_overwrite_count reflects all 3 removals");

    t.assert_bytes_eq(build_header_str(jar, "https://example.com:443/", t4)[..], "other=ok");
    t.assert_bytes_eq(build_header_str(jar, "https://example.com:8080/", t4)[..], "");
    t.assert_bytes_eq(build_header_str(jar, "http://example.com:443/", t4)[..], "");
    t.assert_bytes_eq(build_header_str(jar, "http://example.com:8080/", t4)[..], "");
}

fn test_alert_435_preexisting_domain_duplicates(t: lit::T&) {
    var clock = lit::new_mock_clock(1700000000000000);
    let t1 = clock.now_us;
    let t2 = lit::advance_sec(clock, 10);
    let t3 = lit::advance_sec(clock, 10);

    var jar_upgrade = cookie::CanonicalCookieJar { .. };
    jar_upgrade.cookies.push(make_domain_nonsecure_cookie("sid", "d8080", "example.com", 8080, t1, 1));
    jar_upgrade.cookies.push(make_domain_nonsecure_cookie("sid", "d80", "example.com", 80, t2, 2));
    jar_upgrade.seq_counter = 3;

    t.require_true(
        cookie::set_cookie_header(
            jar_upgrade,
            "https://app.example.com/",
            "sid=dsec; Domain=example.com; Secure; Path=/",
            t3,
        ),
    );
    t.assert_eq(jar_upgrade.cookies.len, 1);
    t.assert_bytes_eq(jar_upgrade.cookies[0].value[..], "dsec");
    t.assert_eq(jar_upgrade.cookies[0].creation_utc, t1);
    t.assert_bytes_eq(build_header_str(jar_upgrade, "https://api.example.com/", t3)[..], "sid=dsec");

    var jar_del = cookie::CanonicalCookieJar { .. };
    jar_del.cookies.push(make_domain_nonsecure_cookie("sid", "d8080", "example.com", 8080, t1, 1));
    jar_del.cookies.push(make_domain_nonsecure_cookie("sid", "d80", "example.com", 80, t2, 2));
    jar_del.seq_counter = 3;

    t.require_true(
        cookie::set_cookie_header(
            jar_del,
            "https://app.example.com/",
            "sid=gone; Domain=example.com; Secure; Path=/; Max-Age=0",
            t3,
        ),
    );
    t.assert_eq(jar_del.cookies.len, 0, "all pre-existing Domain NonSecure duplicates deleted");
    t.assert_eq(jar_del.evicted_expired_count, 2);
    t.assert_bytes_eq(build_header_str(jar_del, "https://api.example.com/", t3)[..], "");
}

fn test_alert_435_negative_security_checks(t: lit::T&) {
    var clock = lit::new_mock_clock(1700000000000000);
    let t1 = clock.now_us;
    let t2 = lit::advance_sec(clock, 10);

    var jar = cookie::CanonicalCookieJar { .. };
    t.require_true(cookie::set_cookie_header(jar, "https://example.com/", "sid=sec; Secure; Path=/", t1));

    t.assert_false(
        cookie::set_cookie_header(jar, "http://example.com:80/", "sid=evil; Path=/", t2),
        "HTTP cannot overwrite Secure cookie",
    );
    let _ = cookie::set_cookie_header(jar, "http://example.com:80/", "sid=gone; Path=/; Max-Age=0", t2);
    t.assert_eq(jar.cookies.len, 1, "HTTP Max-Age=0 must not delete Secure cookie");
    t.assert_bytes_eq(jar.cookies[0].value[..], "sec");
    t.assert_eq(jar.expired_overwrite_count, 0, "Secure cookie was not expired-overwritten");
    t.assert_bytes_eq(build_header_str(jar, "https://example.com:443/", t2)[..], "sid=sec");

    // Multi-slot atomicity: if a later colliding slot is Secure (Unset scheme), insecure write must abort
    var atomic_jar = cookie::CanonicalCookieJar { .. };
    var slot0 = cookie::new_canonical_cookie("tok", "nonsec");
    slot0.with_domain("example.com", true).with_path("/").with_source(cookie::SourceScheme.Unset, 80);
    var slot1 = cookie::new_canonical_cookie("tok", "sec_val");
    slot1.with_domain("example.com", true).with_path("/").with_secure(true);
    slot1.source_scheme = cookie::SourceScheme.Unset;
    atomic_jar.cookies.push(slot0);
    atomic_jar.cookies.push(slot1);

    var bad_del = cookie::new_canonical_cookie("tok", "gone");
    bad_del.with_domain("example.com", true).with_path("/").with_max_age_seconds(0, t2);
    let ok = cookie::set_canonical_cookie(
        atomic_jar, bad_del, cookie::SourceOptions { is_http_api: true, url_is_secure: false }, t2,
    );
    t.assert_false(ok, "insecure delete colliding with protected Secure slot must reject");
    t.assert_eq(atomic_jar.cookies.len, 2, "atomic rejection leaves slot0 and slot1 untouched");
    t.assert_gt(atomic_jar.rejected_security_count, 0);
}

fn check_japanese_city_psl(t: lit::T&, city: const u8[:]) {
    var host_a:       u8[..128] = [];
    var host_sub_a:   u8[..128] = [];
    var host_b_other: u8[..128] = [];
    var host_b_ward:  u8[..128] = [];
    var host_ward:    u8[..128] = [];
    var host_city:    u8[..128] = [];
    var host_www:     u8[..128] = [];

    format(host_a, "a.ward.", city);
    format(host_sub_a, "cdn.a.ward.", city);
    format(host_b_other, "b.other.", city);
    format(host_b_ward, "b.ward.", city);
    format(host_ward, "ward.", city);
    format(host_city, "city.", city);
    format(host_www, "www.city.", city);

    var suf:  u8[..128] = [];
    var etld: u8[..128] = [];

    // Bare designated city and <ward>.<city> are public suffixes -> eTLD+1 must be empty
    t.assert_true(url::compute_public_suffix(city, suf), city);
    t.assert_bytes_eq(suf[..], city, city);
    url::extract_etld_plus_one(city, etld);
    t.assert_bytes_eq(etld[..], "", city);

    t.assert_true(url::compute_public_suffix(host_ward[..], suf), host_ward[..]);
    t.assert_bytes_eq(suf[..], host_ward[..], host_ward[..]);
    url::extract_etld_plus_one(host_ward[..], etld);
    t.assert_bytes_eq(etld[..], "", host_ward[..]);

    // 3rd-level subdomains under *.<city> are isolated eTLD+1 sites
    t.assert_true(url::compute_public_suffix(host_a[..], suf), host_a[..]);
    t.assert_bytes_eq(suf[..], host_ward[..], host_a[..]);
    url::extract_etld_plus_one(host_a[..], etld);
    t.assert_bytes_eq(etld[..], host_a[..], host_a[..]);
    url::extract_etld_plus_one(host_sub_a[..], etld);
    t.assert_bytes_eq(etld[..], host_a[..], host_sub_a[..]);

    // !city.<city> exception rule yields suffix = <city> and eTLD+1 = city.<city>
    t.assert_true(url::compute_public_suffix(host_city[..], suf), host_city[..]);
    t.assert_bytes_eq(suf[..], city, host_city[..]);
    url::extract_etld_plus_one(host_city[..], etld);
    t.assert_bytes_eq(etld[..], host_city[..], host_city[..]);
    url::extract_etld_plus_one(host_www[..], etld);
    t.assert_bytes_eq(etld[..], host_city[..], host_www[..]);

    // Cross-Origin-Resource-Policy: same-site enforcement under require-corp
    var orig_a: u8[..128] = [];
    format(orig_a, "https://", host_a[..]);
    var ctx_a = security::CrossOriginIsolationContext { .. };
    t.require_true(security::update_isolation_context(ctx_a, "same-origin", "require-corp", orig_a[..]));

    var orig_sub_a:   u8[..128] = [];
    var orig_b_other: u8[..128] = [];
    var orig_b_ward:  u8[..128] = [];
    var orig_city:    u8[..128] = [];
    var orig_www:     u8[..128] = [];
    format(orig_sub_a, "https://", host_sub_a[..]);
    format(orig_b_other, "https://", host_b_other[..]);
    format(orig_b_ward, "https://", host_b_ward[..]);
    format(orig_city, "https://", host_city[..]);
    format(orig_www, "https://", host_www[..]);

    t.assert_true(
        security::is_subresource_allowed(ctx_a, orig_sub_a[..], "same-site"),
        "same tenant subdomain under wildcard city must allow CORP same-site",
    );
    t.assert_false(
        security::is_subresource_allowed(ctx_a, orig_b_other[..], "same-site"),
        "distinct ward under wildcard city must block CORP same-site",
    );
    t.assert_false(
        security::is_subresource_allowed(ctx_a, orig_b_ward[..], "same-site"),
        "sibling domain in same ward under wildcard city must block CORP same-site",
    );
    t.assert_false(
        security::is_subresource_allowed(ctx_a, orig_city[..], "same-site"),
        "city.<city> exception origin must not match ward tenant under CORP same-site",
    );

    var ctx_city = security::CrossOriginIsolationContext { .. };
    t.require_true(security::update_isolation_context(ctx_city, "same-origin", "require-corp", orig_city[..]));
    t.assert_true(
        security::is_subresource_allowed(ctx_city, orig_www[..], "same-site"),
        "subdomain of !city.<city> exception must allow CORP same-site",
    );
    t.assert_false(
        security::is_subresource_allowed(ctx_city, orig_a[..], "same-site"),
        "!city.<city> exception must not trust wildcard ward tenant under CORP same-site",
    );
}

fn test_alert_436_japanese_designated_cities_psl(t: lit::T&) {
    let cities: const u8[:][7] = [
        "kawasaki.jp",
        "kitakyushu.jp",
        "kobe.jp",
        "nagoya.jp",
        "sapporo.jp",
        "sendai.jp",
        "yokohama.jp",
    ];

    for city in cities {
        check_japanese_city_psl(t, city);
    }

    // Mixed-case & trailing FQDN dot normalization
    var etld_up: u8[..128] = [];
    url::extract_etld_plus_one("A.WARD.YOKOHAMA.JP.", etld_up);
    t.assert_bytes_eq(etld_up[..], "a.ward.yokohama.jp");

    var etld_exc: u8[..128] = [];
    url::extract_etld_plus_one("PORTAL.CITY.SENDAI.JP.", etld_exc);
    t.assert_bytes_eq(etld_exc[..], "city.sendai.jp");
}

fn main() {
    var runner = lit::new_runner("Cookie & Core URL Security Scan Alerts (#435-#436) Suite", lit::Verbosity.Verbose);

    lit::run_case(runner, "#435 Domain cookies across HTTP/HTTPS ports", test_alert_435_domain_cookies_across_ports);
    lit::run_case(runner, "#435 Secure Domain & host-only OBC isolation", test_alert_435_secure_domain_and_host_only_obc);
    lit::run_case(runner, "#435 Secure upgrade across all NonSecure port variants", test_alert_435_secure_upgrade_multi_port);
    lit::run_case(runner, "#435 HTTPS Max-Age=0 deletion across NonSecure port variants", test_alert_435_https_max_age_zero_multi_port);
    lit::run_case(runner, "#435 Pre-existing Domain duplicates collapse", test_alert_435_preexisting_domain_duplicates);
    lit::run_case(runner, "#435 Negative security & multi-slot atomicity", test_alert_435_negative_security_checks);
    lit::run_case(
        runner,
        "#436 Japanese designated cities PSL wildcard + exception & CORP same-site",
        test_alert_436_japanese_designated_cities_psl,
    );

    let ok = lit::finish(runner);
    assert(ok);
}
