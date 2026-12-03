//! Countries: the static table, the always-allowed set, the local IP -> country index built from the ipdeny zone
//! files in `STATE/zones` (IPv4) and `STATE/zones6` (IPv6), and the online fallback (ipinfo.io, cached).
//! Downloading the zone files is the shield module's job (`geo_refresh`); it calls [`GeoDb::reload`] after.

use crate::config::Config;
use crate::net::{ip_addr_or_none, is_public, net_or_none};
use ipnet::IpNet;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, LazyLock, Mutex, RwLock};

/// ISO 3166-1 alpha-2 codes by continent (Python `COUNTRY_TABLE`, same grouping as the app's world map).
pub const COUNTRY_TABLE: &[(&str, &str)] = &[
    (
        "Africa",
        "DZ Algeria|AO Angola|BJ Benin|BW Botswana|BF Burkina Faso|BI Burundi|CV Cabo Verde|CM Cameroon|CF Central African Republic|TD Chad|KM Comoros|CG Congo|CD DR Congo|CI Côte d'Ivoire|DJ Djibouti|EG Egypt|GQ Equatorial Guinea|ER Eritrea|SZ Eswatini|ET Ethiopia|GA Gabon|GM Gambia|GH Ghana|GN Guinea|GW Guinea-Bissau|KE Kenya|LS Lesotho|LR Liberia|LY Libya|MG Madagascar|MW Malawi|ML Mali|MR Mauritania|MU Mauritius|YT Mayotte|MA Morocco|MZ Mozambique|NA Namibia|NE Niger|NG Nigeria|RE Réunion|RW Rwanda|SH Saint Helena|ST São Tomé and Príncipe|SN Senegal|SC Seychelles|SL Sierra Leone|SO Somalia|ZA South Africa|SS South Sudan|SD Sudan|TZ Tanzania|TG Togo|TN Tunisia|UG Uganda|EH Western Sahara|ZM Zambia|ZW Zimbabwe|TF French Southern Territories",
    ),
    (
        "Asia",
        "AF Afghanistan|AM Armenia|AZ Azerbaijan|BH Bahrain|BD Bangladesh|BT Bhutan|IO British Indian Ocean Territory|BN Brunei|KH Cambodia|CN China|CX Christmas Island|CC Cocos Islands|CY Cyprus|GE Georgia|HK Hong Kong|IN India|ID Indonesia|IR Iran|IQ Iraq|IL Israel|JP Japan|JO Jordan|KZ Kazakhstan|KW Kuwait|KG Kyrgyzstan|LA Laos|LB Lebanon|MO Macao|MY Malaysia|MV Maldives|MN Mongolia|MM Myanmar|NP Nepal|KP North Korea|OM Oman|PK Pakistan|PS Palestine|PH Philippines|QA Qatar|SA Saudi Arabia|SG Singapore|KR South Korea|LK Sri Lanka|SY Syria|TW Taiwan|TJ Tajikistan|TH Thailand|TL Timor-Leste|TR Turkey|TM Turkmenistan|AE United Arab Emirates|UZ Uzbekistan|VN Vietnam|YE Yemen",
    ),
    (
        "Europe",
        "AX Åland Islands|AL Albania|AD Andorra|AT Austria|BY Belarus|BE Belgium|BA Bosnia and Herzegovina|BG Bulgaria|HR Croatia|CZ Czechia|DK Denmark|EE Estonia|FO Faroe Islands|FI Finland|FR France|DE Germany|GI Gibraltar|GR Greece|GG Guernsey|HU Hungary|IS Iceland|IE Ireland|IM Isle of Man|IT Italy|JE Jersey|XK Kosovo|LV Latvia|LI Liechtenstein|LT Lithuania|LU Luxembourg|MT Malta|MD Moldova|MC Monaco|ME Montenegro|NL Netherlands|MK North Macedonia|NO Norway|PL Poland|PT Portugal|RO Romania|RU Russia|SM San Marino|RS Serbia|SK Slovakia|SI Slovenia|ES Spain|SJ Svalbard and Jan Mayen|SE Sweden|CH Switzerland|UA Ukraine|GB United Kingdom|VA Vatican City",
    ),
    (
        "North America",
        "AI Anguilla|AG Antigua and Barbuda|AW Aruba|BS Bahamas|BB Barbados|BZ Belize|BM Bermuda|BQ Caribbean Netherlands|VG British Virgin Islands|CA Canada|KY Cayman Islands|CR Costa Rica|CU Cuba|CW Curaçao|DM Dominica|DO Dominican Republic|SV El Salvador|GL Greenland|GD Grenada|GP Guadeloupe|GT Guatemala|HT Haiti|HN Honduras|JM Jamaica|MQ Martinique|MX Mexico|MS Montserrat|NI Nicaragua|PA Panama|PR Puerto Rico|BL Saint Barthélemy|KN Saint Kitts and Nevis|LC Saint Lucia|MF Saint Martin|PM Saint Pierre and Miquelon|VC Saint Vincent and the Grenadines|SX Sint Maarten|TT Trinidad and Tobago|TC Turks and Caicos Islands|US United States|VI U.S. Virgin Islands",
    ),
    (
        "South America",
        "AR Argentina|BO Bolivia|BR Brazil|CL Chile|CO Colombia|EC Ecuador|FK Falkland Islands|GF French Guiana|GY Guyana|PY Paraguay|PE Peru|GS South Georgia|SR Suriname|UY Uruguay|VE Venezuela",
    ),
    (
        "Oceania",
        "AS American Samoa|AU Australia|CK Cook Islands|FJ Fiji|PF French Polynesia|GU Guam|KI Kiribati|MH Marshall Islands|FM Micronesia|NR Nauru|NC New Caledonia|NZ New Zealand|NU Niue|NF Norfolk Island|MP Northern Mariana Islands|PW Palau|PG Papua New Guinea|PN Pitcairn Islands|WS Samoa|SB Solomon Islands|TK Tokelau|TO Tonga|TV Tuvalu|UM U.S. Outlying Islands|VU Vanuatu|WF Wallis and Futuna",
    ),
    ("Antarctica", "AQ Antarctica|BV Bouvet Island|HM Heard and McDonald Islands"),
];

/// Continents a phone can block (Antarctica is never blocked by continent).
pub const CONTINENTS: &[&str] = &["Africa", "Asia", "Europe", "North America", "South America", "Oceania"];

/// Python `COUNTRY_CACHE_MAX`.
pub const COUNTRY_CACHE_MAX: usize = 5000;

/// One country of the table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Country {
    pub code: &'static str,
    pub name: &'static str,
    pub continent: &'static str,
}

/// Python `COUNTRIES`: code -> country, in table order.
pub static COUNTRIES: LazyLock<Vec<Country>> = LazyLock::new(|| {
    let mut out = Vec::new();
    for (continent, row) in COUNTRY_TABLE {
        for item in row.split('|') {
            if let Some((code, name)) = item.split_once(' ') {
                out.push(Country { code, name, continent });
            }
        }
    }
    out
});

static BY_CODE: LazyLock<HashMap<&'static str, usize>> = LazyLock::new(|| COUNTRIES.iter().enumerate().map(|(i, c)| (c.code, i)).collect());

/// The country with this upper-case code.
pub fn country_meta(code: &str) -> Option<&'static Country> {
    BY_CODE.get(code).and_then(|i| COUNTRIES.get(*i))
}

/// True for a known upper-case code.
pub fn is_country(code: &str) -> bool {
    BY_CODE.contains_key(code)
}

/// Python `NEVER_BLOCK`: `HELM_SSH_ALLOW_COUNTRIES` upper-cased, unknown codes dropped.
pub fn never_block(config: &Config) -> BTreeSet<String> {
    config.ssh_allow_countries.iter().map(|c| c.to_uppercase()).filter(|c| is_country(c)).collect()
}

/// Python `zone_path(cc, family)`: `STATE/zones/<cc>.zone` or `STATE/zones6/<cc>.zone`.
pub fn zone_path(state: &Path, cc: &str, family: u8) -> PathBuf {
    state.join(if family == 4 { "zones" } else { "zones6" }).join(format!("{}.zone", cc.to_lowercase()))
}

/// Python `zone_size(cc)`: non-empty lines of the IPv4 zone file, 0 when missing.
pub fn zone_size(state: &Path, cc: &str) -> usize {
    std::fs::read_to_string(zone_path(state, cc, 4)).map(|t| t.lines().filter(|l| !l.trim().is_empty()).count()).unwrap_or(0)
}

/// Python `zone_ranges(codes, family)`: every non-empty line of the zone files of `codes`.
pub fn zone_ranges(state: &Path, codes: &[String], family: u8) -> Vec<String> {
    let mut out = Vec::new();
    for cc in codes {
        if let Ok(text) = std::fs::read_to_string(zone_path(state, cc, family)) {
            out.extend(text.lines().map(str::trim).filter(|l| !l.is_empty()).map(str::to_owned));
        }
    }
    out
}

#[derive(Debug, Default)]
struct Tables {
    v4: Vec<(u128, u128, String)>,
    v6: Vec<(u128, u128, String)>,
}

/// The IP -> country index plus the online lookup cache.
#[derive(Debug, Default)]
pub struct GeoDb {
    tables: RwLock<Arc<Tables>>,
    online: Mutex<HashMap<String, (String, f64)>>,
}

fn span(net: &IpNet) -> (u128, u128) {
    match net {
        IpNet::V4(n) => (u128::from(u32::from(n.network())), u128::from(u32::from(n.broadcast()))),
        IpNet::V6(n) => (u128::from(n.network()), u128::from(n.broadcast())),
    }
}

impl GeoDb {
    /// Python `load_geo()`: rebuilds the index from the zone folders.
    pub fn reload(&self, state: &Path) {
        let mut t = Tables::default();
        for family in [4u8, 6] {
            let folder = state.join(if family == 4 { "zones" } else { "zones6" });
            let Ok(entries) = std::fs::read_dir(&folder) else { continue };
            let mut ranges = Vec::new();
            for entry in entries.flatten() {
                let name = entry.file_name().to_string_lossy().into_owned();
                if !name.ends_with(".zone") {
                    continue;
                }
                let cc: String = name.chars().take(2).collect::<String>().to_uppercase();
                let Ok(text) = std::fs::read_to_string(entry.path()) else { continue };
                for line in text.lines() {
                    if let Some(net) = net_or_none(line)
                        && (net.addr().is_ipv4() == (family == 4))
                    {
                        let (a, b) = span(&net);
                        ranges.push((a, b, cc.clone()));
                    }
                }
            }
            ranges.sort();
            if family == 4 {
                t.v4 = ranges;
            } else {
                t.v6 = ranges;
            }
        }
        if let Ok(mut w) = self.tables.write() {
            *w = Arc::new(t);
        }
    }

    fn snapshot(&self) -> Arc<Tables> {
        self.tables.read().map(|t| Arc::clone(&t)).unwrap_or_default()
    }

    /// Python `zones_loaded()`: some IPv4 ranges are indexed.
    pub fn zones_loaded(&self) -> bool {
        !self.snapshot().v4.is_empty()
    }

    /// Python `local_country(ip)`: the country of the zone range holding `ip`, or "".
    pub fn local_country(&self, ip: &str) -> String {
        let Some(addr) = ip_addr_or_none(ip) else { return String::new() };
        let t = self.snapshot();
        let (ranges, n) = match addr {
            IpAddr::V4(a) => (&t.v4, u128::from(u32::from(a))),
            IpAddr::V6(a) => (&t.v6, u128::from(a)),
        };
        let i = ranges.partition_point(|r| r.0 <= n);
        match i.checked_sub(1).and_then(|i| ranges.get(i)) {
            Some((_, end, cc)) if *end >= n => cc.clone(),
            _ => String::new(),
        }
    }

    /// Python `country(ip)`: local index first; then, for a public address and unless lookups are off, ipinfo.io
    /// (4 s timeout). A found code is kept for good, a miss is retried after an hour. At most 5000 cached addresses.
    pub async fn country(&self, config: &Config, http: &reqwest::Client, now: f64, ip: &str) -> String {
        let found = self.local_country(ip);
        if !found.is_empty() || config.no_lookups || !is_public(ip) {
            return found;
        }
        if let Ok(cache) = self.online.lock()
            && let Some((code, at)) = cache.get(ip)
            && (!code.is_empty() || now - at < 3600.0)
        {
            return code.clone();
        }
        let url = format!("{}{ip}/country", config.ipinfo_url);
        let code = match http.get(&url).timeout(std::time::Duration::from_secs(4)).send().await {
            Ok(r) if r.status().is_success() => r.text().await.unwrap_or_default(),
            _ => String::new(),
        };
        let code: String = code.trim().chars().take(2).collect::<String>().to_uppercase();
        let code = if is_country(&code) { code } else { String::new() };
        if let Ok(mut cache) = self.online.lock() {
            if cache.len() >= COUNTRY_CACHE_MAX {
                let mut by_age: Vec<(String, f64)> = cache.iter().map(|(k, (_, at))| (k.clone(), *at)).collect();
                by_age.sort_by(|a, b| a.1.total_cmp(&b.1));
                for (k, _) in by_age.into_iter().take(COUNTRY_CACHE_MAX / 10) {
                    cache.remove(&k);
                }
            }
            cache.insert(ip.to_owned(), (code.clone(), now));
        }
        code
    }

    /// Seeds the online cache (tests).
    pub fn remember(&self, ip: &str, code: &str, at: f64) {
        if let Ok(mut cache) = self.online.lock() {
            cache.insert(ip.to_owned(), (code.to_owned(), at));
        }
    }
}

/// Countries per continent count (for `/geo` continents).
pub fn countries_per_continent() -> BTreeMap<&'static str, usize> {
    let mut m = BTreeMap::new();
    for c in COUNTRIES.iter() {
        *m.entry(c.continent).or_insert(0) += 1;
    }
    m
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn table() {
        assert_eq!(country_meta("SN").map(|c| (c.name, c.continent)), Some(("Senegal", "Africa")));
        assert_eq!(country_meta("CI").map(|c| c.name), Some("Côte d'Ivoire"));
        assert!(is_country("AQ"));
        assert!(!is_country("XX"));
        assert_eq!(countries_per_continent()["South America"], 15);
        assert!(COUNTRIES.len() > 240);
    }

    #[test]
    fn never_block_filters_unknown_codes() {
        let mut v = std::collections::HashMap::new();
        v.insert("HELM_SSH_ALLOW_COUNTRIES".to_owned(), "sn,xx fr".to_owned());
        let c = Config::from_vars(&v);
        assert_eq!(never_block(&c).into_iter().collect::<Vec<_>>(), ["FR", "SN"]);
    }

    #[tokio::test]
    async fn local_index_and_lookups() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("zones")).unwrap();
        std::fs::create_dir_all(dir.path().join("zones6")).unwrap();
        std::fs::write(dir.path().join("zones/sn.zone"), "41.82.0.0/15\nbad\n\n2001:db8::/32\n").unwrap();
        std::fs::write(dir.path().join("zones/fr.zone"), "45.0.0.0/8\n").unwrap();
        std::fs::write(dir.path().join("zones6/fr.zone"), "2a01::/16\n").unwrap();
        std::fs::write(dir.path().join("zones/readme.txt"), "1.0.0.0/8\n").unwrap();
        let g = GeoDb::default();
        assert!(!g.zones_loaded());
        g.reload(dir.path());
        assert!(g.zones_loaded());
        assert_eq!(g.local_country("41.83.1.1"), "SN");
        assert_eq!(g.local_country("45.1.1.1"), "FR");
        assert_eq!(g.local_country("::ffff:45.1.1.1"), "FR");
        assert_eq!(g.local_country("2a01:4f8::1"), "FR");
        assert_eq!(g.local_country("1.1.1.1"), "");
        assert_eq!(g.local_country("nope"), "");
        assert_eq!(zone_size(dir.path(), "SN"), 3);
        assert_eq!(zone_size(dir.path(), "DE"), 0);
        assert_eq!(zone_ranges(dir.path(), &["FR".into(), "DE".into()], 6), ["2a01::/16"]);
        let mut v = std::collections::HashMap::new();
        v.insert("HELM_NO_EXTERNAL_LOOKUPS".to_owned(), "1".to_owned());
        let cfg = Config::from_vars(&v);
        let http = reqwest::Client::new();
        assert_eq!(g.country(&cfg, &http, 0.0, "8.8.8.8").await, "", "no lookups");
        assert_eq!(g.country(&cfg, &http, 0.0, "45.2.2.2").await, "FR");
        let cfg = Config::from_vars(&std::collections::HashMap::new());
        g.remember("8.8.8.8", "US", 0.0);
        assert_eq!(g.country(&cfg, &http, 1e9, "8.8.8.8").await, "US", "a found code is kept");
        assert_eq!(g.country(&cfg, &http, 0.0, "10.0.0.1").await, "", "private: never looked up");
    }
}
