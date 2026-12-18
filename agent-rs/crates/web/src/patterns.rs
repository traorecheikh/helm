//! The Python regular expressions of the web module (`SCANNER`, `SUSPECT_PATH`, `DOMAIN`, `DOCKER_PORT`,
//! `PROBE_CATEGORIES`), compiled once.
//!
//! Python's `$` (without `re.M`) also matches before a final newline; the patterns below spell it `\n?\z`, which
//! finds the same lines with `regex::Regex::is_match`. Python's `(?=...)` look-ahead in `DOMAIN` is a length check.

use regex::Regex;
use std::sync::LazyLock;

fn compile(re: &str) -> Option<Regex> {
    match Regex::new(re) {
        Ok(r) => Some(r),
        Err(e) => {
            tracing::error!("bad built-in pattern {re}: {e}");
            None
        }
    }
}

/// Python `SCANNER`: paths only scanners ask for.
pub static SCANNER: LazyLock<Option<Regex>> = LazyLock::new(|| {
    compile(r"(?i)/\.env|/\.git|wp-|xmlrpc|\.php|cgi-bin|actuator|server-status|phpmyadmin|boaform|HNAP1|/owa/|\.aws|\.ssh")
});

/// Python `SUSPECT_PATH`: admin and debug paths an attacker probes.
pub static SUSPECT_PATH: LazyLock<Option<Regex>> =
    LazyLock::new(|| compile(r"(?i)/(admin|identities|ops|kratos)(/|\n?\z)|/debug/pprof|/\.env|/\.git|/wp-|phpmyadmin|actuator"));

/// Unambiguous attack probes: no visitor, integrator or crawler asks for these (life-ban evidence).
/// The part of ATTACK_PATH no real site serves: only these can lead to a life ban (`.php` or `/wp-admin` may be a
/// genuine WordPress or PHP site).
pub static STRONG_ATTACK_PATH: LazyLock<Option<Regex>> = LazyLock::new(|| {
    compile(concat!(
        r"(?i)/\.(env|git|aws|ssh|svn|htpasswd)\b|/vendor/phpunit|boaform|hnap1|/(backup|dump)\.(zip|sql|tar)|",
        r"\.\./|%2e%2e|/etc/passwd"
    ))
});

pub static ATTACK_PATH: LazyLock<Option<Regex>> = LazyLock::new(|| {
    compile(concat!(
        r"(?i)/\.(env|git|aws|ssh|svn|htpasswd|ds_store)\b|wp-login|/wp-(admin|content|includes)|xmlrpc\.php|\.php\b|phpmyadmin|/pma/|",
        r"cgi-bin|/vendor/phpunit|/actuator|boaform|hnap1|/owa/|/solr/|/(backup|dump)\.(zip|sql|tar)|\.\./|%2e%2e|/etc/passwd|/debug/pprof"
    ))
});

/// Static assets a browser loads with a page.
pub static ASSET: LazyLock<Option<Regex>> = LazyLock::new(|| compile(r"(?i)\.(js|css|woff2?|png|svg|webp|ico)\n?\z"));

/// Scanners and bare HTTP clients; a browser cannot send these User-Agents.
pub static SCANNER_UA: LazyLock<Option<Regex>> = LazyLock::new(|| {
    compile(r"(?i)zgrab|masscan|nmap|nuclei|sqlmap|nikto|gobuster|dirbuster|ffuf|wpscan|l9explore|python-requests|go-http-client|^curl/|^$")
});

/// Dedicated attack tools only: the life-ban evidence. Generic clients (curl, python-requests, Go) are what
/// integrators use too, so they never prove intent on their own.
pub static ATTACK_TOOL_UA: LazyLock<Option<Regex>> =
    LazyLock::new(|| compile(r"(?i)zgrab|masscan|nmap|nuclei|sqlmap|nikto|gobuster|dirbuster|ffuf|wpscan|l9explore"));

/// AI assistants fetching a page for a person.
pub static HUMAN_FETCHER: LazyLock<Option<Regex>> =
    LazyLock::new(|| compile(r"(?i)GitHubCopilot|ChatGPT-User|Claude-User|Perplexity-User|MistralAI-User"));

static DOMAIN_RE: LazyLock<Option<Regex>> = LazyLock::new(|| compile(r"\A(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}\z"));

/// Python `DOCKER_PORT`: `[bind:]first[-last]->x[-y]/proto` in `docker ps` / `docker service ls` `Ports`.
pub static DOCKER_PORT: LazyLock<Option<Regex>> = LazyLock::new(|| compile(r"(?:(\S+?):)?(\d+)(?:-(\d+))?->\d+(?:-\d+)?/(tcp|udp)"));

/// `DOMAIN.fullmatch(host)`: 1 to 253 characters, dot-separated labels, a 2 to 63 letter top-level label.
pub fn is_domain(host: &str) -> bool {
    let n = host.chars().count();
    (1..=253).contains(&n) && DOMAIN_RE.as_ref().is_some_and(|re| re.is_match(host))
}

/// True when `re` is compiled and matches.
pub fn matches(re: &LazyLock<Option<Regex>>, text: &str) -> bool {
    re.as_ref().is_some_and(|r| r.is_match(text))
}

/// One scanner probe category of `GET /probes` (Python `PROBE_CATEGORIES`).
#[derive(Debug, Clone, Copy)]
pub struct ProbeCategory {
    /// Id stored in `probe_hits.category`.
    pub id: &'static str,
    /// English name.
    pub en: &'static str,
    /// French name.
    pub fr: &'static str,
    /// Pattern on the lower-cased path without query, `None` for the catch-all `other`.
    pub rx: Option<&'static str>,
}

/// Python `PROBE_CATEGORIES`, in order (the first matching category wins; reports list them in this order).
pub const PROBE_CATEGORIES: &[ProbeCategory] = &[
    ProbeCategory { id: "env", en: "Environment files", fr: "Fichiers d\u{2019}environnement", rx: Some(r"/\.env") },
    ProbeCategory {
        id: "infra_secrets",
        en: "Infrastructure secrets",
        fr: "Secrets d\u{2019}infrastructure",
        rx: Some(
            r"/\.aws/|/\.docker/|/\.ssh/|/\.kube/|/id_rsa|/\.npmrc|/\.git-credentials|/config\.json\n?\z|/credentials\.json\n?\z|/\.vscode/",
        ),
    },
    ProbeCategory {
        id: "git",
        en: "Git and version control",
        fr: "Git et gestion de versions",
        rx: Some(r"/\.git(/|\n?\z)|/\.svn|/\.hg(/|\n?\z)|/\.ds_store"),
    },
    ProbeCategory {
        id: "laravel",
        en: "Laravel and Symfony",
        fr: "Laravel et Symfony",
        rx: Some(r"/storage/logs/|/vendor/phpunit|eval-stdin\.php|/_ignition|/telescope|/_profiler|/app_dev\.php"),
    },
    ProbeCategory {
        id: "dbadmin",
        en: "Database admin panels",
        fr: "Interfaces d\u{2019}administration de base de donn\u{e9}es",
        rx: Some(r"/phpmyadmin|/pma(/|\n?\z)|/adminer|/mysql(/|\n?\z)|/dbadmin|/sqlite"),
    },
    ProbeCategory { id: "wordpress", en: "WordPress", fr: "WordPress", rx: Some(r"/wp-|/xmlrpc\.php") },
    ProbeCategory {
        id: "backups",
        en: "Backups and dumps",
        fr: "Sauvegardes et dumps",
        rx: Some(r"\.(bak|old|swp)\n?\z|/(backup|site)\.(zip|tar\.gz)\n?\z|/(database|dump|db)\.sql\n?\z"),
    },
    ProbeCategory {
        id: "debug",
        en: "Debug and info pages",
        fr: "Pages de debug et d\u{2019}info",
        rx: Some(r"/phpinfo|/info\.php|/debug|/server-(status|info)|/_debug|/console"),
    },
    ProbeCategory {
        id: "api_docs",
        en: "API docs",
        fr: "Documentation d\u{2019}API",
        rx: Some(r"/swagger|/openapi\.json|/api-docs|/v2/api-docs|/graphql"),
    },
    ProbeCategory { id: "java", en: "Java and Spring", fr: "Java et Spring", rx: Some(r"/actuator|/jolokia|/manager/html") },
    ProbeCategory {
        id: "devops",
        en: "DevOps panels",
        fr: "Panneaux DevOps",
        rx: Some(r"/jenkins|/script\n?\z|/grafana|/kibana|/solr/|/_cat/|/druid|/nacos|/portainer"),
    },
    ProbeCategory {
        id: "routers",
        en: "Routers and IoT",
        fr: "Routeurs et objets connect\u{e9}s",
        rx: Some(r"/boaform|/hnap1|/goform|/cgi-bin/|/gponform|/setup\.cgi|/shell\n?\z|/tmunblock\.cgi"),
    },
    ProbeCategory {
        id: "vpn",
        en: "VPN and mail edge exploits",
        fr: "Failles VPN et messagerie",
        rx: Some(r"/remote/fgt_lang|/dana-na/|/vpn/|/owa/|/ecp/|/autodiscover|/\+cscoe\+"),
    },
    ProbeCategory {
        id: "docker_api",
        en: "Docker and Kubernetes API",
        fr: "API Docker et Kubernetes",
        rx: Some(r"/v1\.\d+/containers|/containers/json|/api/v1/pods|/version\n?\z"),
    },
    ProbeCategory { id: "php_shells", en: "PHP shells", fr: "Shells PHP", rx: Some(r"\.php\n?\z|/alfa") },
    ProbeCategory { id: "other", en: "Other scanning", fr: "Autres balayages", rx: None },
];

/// Python `PROBE_RX`: the compiled categories that have a pattern, in order.
pub static PROBE_RX: LazyLock<Vec<(&'static str, Regex)>> =
    LazyLock::new(|| PROBE_CATEGORIES.iter().filter_map(|c| Some((c.id, compile(c.rx?)?))).collect());

/// The first category whose pattern matches `path` (already lower-cased, without query).
pub fn probe_category(path: &str) -> Option<&'static str> {
    PROBE_RX.iter().find(|(_, rx)| rx.is_match(path)).map(|(id, _)| *id)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_pattern_compiles() {
        assert!(SCANNER.is_some() && SUSPECT_PATH.is_some() && DOMAIN_RE.is_some() && DOCKER_PORT.is_some());
        assert!(ATTACK_PATH.is_some() && ASSET.is_some() && SCANNER_UA.is_some() && HUMAN_FETCHER.is_some());
        assert_eq!(PROBE_RX.len(), PROBE_CATEGORIES.len() - 1);
    }

    #[test]
    fn domains_like_python() {
        for good in ["a.com", "shop.example.com", "x-y.example.co", "1.example.io"] {
            assert!(is_domain(good), "{good}");
        }
        let long_label = format!("{}.com", "x".repeat(64));
        let longest = format!("{}com", "abcdefghi.".repeat(25));
        assert_eq!(longest.len(), 253);
        assert!(is_domain(&longest));
        let too_long = format!("a{longest}");
        for bad in ["", "nope", "a..com", "a.com/x", "-a.com", "a-.com", "a.c", "a.com.", "A.com", "a.com\n", &long_label, &too_long] {
            assert!(!is_domain(bad), "{bad:?}");
        }
        assert!(!is_domain(&format!("{}.com", "x".repeat(300))));
    }

    #[test]
    fn categories_first_match_wins() {
        assert_eq!(probe_category("/.env"), Some("env"));
        assert_eq!(probe_category("/.env.production"), Some("env"));
        assert_eq!(probe_category("/.git/config"), Some("git"));
        assert_eq!(probe_category("/.git"), Some("git"));
        assert_eq!(probe_category("/.github/x"), None);
        assert_eq!(probe_category("/wp-login.php"), Some("wordpress"));
        assert_eq!(probe_category("/phpmyadmin/"), Some("dbadmin"));
        assert_eq!(probe_category("/actuator/health"), Some("java"));
        assert_eq!(probe_category("/cgi-bin/luci"), Some("routers"));
        assert_eq!(probe_category("/backup.zip"), Some("backups"));
        assert_eq!(probe_category("/phpinfo.php"), Some("debug"));
        assert_eq!(probe_category("/.aws/credentials"), Some("infra_secrets"));
        assert_eq!(probe_category("/api/config.json"), Some("infra_secrets"));
        assert_eq!(probe_category("/version"), Some("docker_api"));
        assert_eq!(probe_category("/version\n"), Some("docker_api"), "Python $ matches before a final newline");
        assert_eq!(probe_category("/versions"), None);
        assert_eq!(probe_category("/shell.php"), Some("php_shells"));
        assert_eq!(probe_category("/random-thing"), None);
    }

    #[test]
    fn scanner_and_suspect_paths() {
        assert!(matches(&SCANNER, "/.ENV"));
        assert!(matches(&SCANNER, "/x/hnap1"));
        assert!(!matches(&SCANNER, "/shop"));
        assert!(matches(&SUSPECT_PATH, "/admin"));
        assert!(matches(&SUSPECT_PATH, "/Admin/users"));
        assert!(!matches(&SUSPECT_PATH, "/administrator"));
        assert!(matches(&SUSPECT_PATH, "/debug/pprof/heap"));
    }

    #[test]
    fn docker_ports() {
        let re = DOCKER_PORT.as_ref().unwrap();
        let found: Vec<(String, String, String, String)> = re
            .captures_iter(
                "0.0.0.0:80->80/tcp, :::80->80/tcp, [::1]:6379->6379/tcp, 6380/tcp, 0.0.0.0:9000-9001->9000-9001/tcp, *:3000->3000/udp",
            )
            .map(|c| {
                let g = |i| c.get(i).map_or("", |m| m.as_str()).to_owned();
                (g(1), g(2), g(3), g(4))
            })
            .collect();
        assert_eq!(
            found,
            [
                ("0.0.0.0".into(), "80".into(), "".into(), "tcp".into()),
                ("::".into(), "80".into(), "".into(), "tcp".into()),
                ("[::1]".into(), "6379".into(), "".into(), "tcp".into()),
                ("0.0.0.0".into(), "9000".into(), "9001".into(), "tcp".into()),
                ("*".into(), "3000".into(), "".into(), "udp".into()),
            ]
        );
    }
}
