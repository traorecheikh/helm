//! The shield routes through the real router (Python `test_shield.py` ShieldRoutesTest, the shield cases of
//! `test_routes.py` AuthedGetTest / AuthedPostTest / ErrorReplyTest and `test_web_threats.py` Api).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use common::*;
use helm_core::testing::TestApp;
use http::Method;
use serde_json::{Value, json};

fn status(r: &helm_core::testing::TestResponse) -> u16 {
    r.status.as_u16()
}

fn audit(t: &TestApp, action: &str) -> Vec<(String, String, String)> {
    t.audit_rows().into_iter().filter(|r| r.1 == action).map(|r| (r.0, r.2, r.3)).collect()
}

fn dns(t: &TestApp, rows: &[(&str, &str)]) {
    let rows: Vec<helm_watch::dto::DnsRow> = rows
        .iter()
        .map(|(host, st)| helm_watch::dto::DnsRow {
            host: (*host).into(),
            a: vec![],
            aaaa: vec![],
            status: (*st).into(),
            server_ip: String::new(),
        })
        .collect();
    t.state.cache.set("dns", rows);
}

// ------------------------------------------------------------------------------------------------------- /geo

#[tokio::test]
async fn geo_block_round_trip() {
    let t = app();
    let nft = fake_nft(&t);
    t.runner.on(&["journalctl"], "");
    let r = t.post(&t.owner, "/geo/block", &json!({"countries": ["fr"], "continents": []})).await;
    assert_eq!(status(&r), 200, "{}", r.text());
    let body = r.json();
    assert_eq!(body["ok"], true);
    assert_eq!(body["blockedCountries"], json!(["FR"]));
    assert_eq!(body["ranges"], 2);
    assert_eq!(body["applied"]["active"], true);
    assert!(nft.lock().unwrap().has("helm-geo", "blocked6", "2a01:cb00::1"));
    assert_eq!(load_state(&t, "geo.json"), json!({"countries": ["FR"], "continents": []}));
    assert_eq!(audit(&t, "geo_block"), [("owner".into(), "countries=FR continents=".into(), "127.0.0.1".into())]);
    let events = published(&t);
    let (topic, data) = events.last().unwrap();
    assert_eq!(topic, "system");
    assert_eq!(data["kind"], "geo_changed");
    assert_eq!(data["message"], "1 countries blocked, 2 IP ranges, by owner");
    assert_eq!(data["messageFr"], "1 pays bloqués, 2 plages d’IP, par owner");
    let r = t.get(&t.member, "/geo").await;
    assert_eq!(status(&r), 200);
    let body = r.json();
    assert_eq!(body["blockedCountries"], json!(["FR"]));
    assert_eq!(body["yourCountry"], "SN", "a phone on a private address is shown the home country");
    assert_eq!(body["applied"]["active"], true);
    assert_eq!(body["alwaysAllowed"], json!(["SN"]));
    assert_eq!(body["zonesLoaded"], true);
    let r = t.post(&t.owner, "/geo/block", &json!({"countries": [], "continents": []})).await;
    assert_eq!(status(&r), 200);
    assert!(!nft.lock().unwrap().has_table("helm-geo"));
    assert_eq!(r.json()["ranges"], 0);
}

#[tokio::test]
async fn geo_shows_the_country_of_a_public_phone() {
    let t = app();
    fake_nft(&t);
    t.runner.on(&["journalctl"], "");
    let r = t.request(Method::GET, "/geo").signed(&t.member).header("X-Real-Ip", "2.0.1.1").send().await;
    assert_eq!(status(&r), 200);
    assert_eq!(r.json()["yourCountry"], "FR");
    let t = app_with(|c| c.ssh_allow_countries = Vec::new());
    t.runner.on(&["journalctl"], "");
    assert_eq!(t.get(&t.member, "/geo").await.json()["yourCountry"], Value::Null, "nothing always allowed");
}

#[tokio::test]
async fn geo_block_refusals() {
    let t = app();
    let nft = fake_nft(&t);
    let cases = [
        (json!({"countries": ["SN"]}), "Always allowed, cannot be blocked: SN"),
        (json!({"countries": ["XX"]}), "Unknown country or continent"),
        (json!({"continents": ["Atlantis"]}), "Unknown country or continent"),
        (json!({"countries": ["DE"]}), "The country IP lists are not downloaded yet, nothing was blocked. Try again in a few minutes."),
        (json!({"countries": 5}), "Unknown country or continent"),
        (json!({"continents": null}), "Unknown country or continent"),
    ];
    for (data, error) in cases {
        let r = t.post(&t.owner, "/geo/block", &data).await;
        assert_eq!((status(&r), r.error()), (400, error.to_owned()), "{data}");
    }
    assert!(!nft.lock().unwrap().has_table("helm-geo"));
    assert_eq!(load_state(&t, "geo.json"), json!({}), "a refused change is not saved");
    assert_eq!(
        audit(&t, "geo_block_failed"),
        [(
            "owner".into(),
            "The country IP lists are not downloaded yet, nothing was blocked. Try again in a few minutes.".into(),
            "127.0.0.1".into()
        )]
    );
}

#[tokio::test]
async fn geo_block_refused_by_nft_is_audited() {
    let t = app();
    let nft = fake_nft(&t);
    nft.lock().unwrap().refuse = Some((String::new(), "Error: nope".into()));
    let r = t.post(&t.owner, "/geo/block", &json!({"countries": ["FR"]})).await;
    assert_eq!((status(&r), r.error()), (400, "Firewall refused the region rules: Error: nope".into()));
    assert_eq!(audit(&t, "geo_block_failed")[0].1, "Firewall refused the region rules: Error: nope");
    assert_eq!(load_state(&t, "geo.json"), json!({}));
}

#[tokio::test]
async fn geo_block_never_cuts_off_a_phone() {
    let t = app();
    fake_nft(&t);
    sql(&t, "INSERT INTO device_ips VALUES('member','2.0.7.7',?)", vec![t.state.unix().into()]);
    let r = t.post(&t.owner, "/geo/block", &json!({"countries": ["FR"]})).await;
    assert_eq!((status(&r), r.error()), (400, "Your phones are in FR: blocking it would cut them off".into()));
    let r = t.post(&t.owner, "/geo/block", &json!({"continents": ["Europe"]})).await;
    assert_eq!(status(&r), 400, "a continent containing the phone counts too");
    let r = t
        .request(Method::POST, "/geo/block")
        .signed(&t.owner)
        .header("X-Real-Ip", "3.0.0.1")
        .json(&json!({"countries": ["US"]}))
        .send()
        .await;
    assert_eq!((status(&r), r.error()), (400, "Your phones are in US: blocking it would cut them off".into()), "the caller counts too");
}

#[tokio::test]
async fn geo_block_keeps_the_caller_open() {
    let t = app();
    let nft = fake_nft(&t);
    let r = t
        .request(Method::POST, "/geo/block")
        .signed(&t.owner)
        .header("X-Real-Ip", "45.33.7.1")
        .json(&json!({"countries": ["FR"]}))
        .send()
        .await;
    assert_eq!(status(&r), 200, "{}", r.text());
    assert!(nft.lock().unwrap().has("helm-geo", "allow4", "45.33.7.1"));
    assert_eq!(audit(&t, "geo_block")[0].2, "45.33.7.1");
}

#[tokio::test]
async fn geo_block_nothing_left() {
    let oceania: Vec<String> = helm_core::geo::COUNTRIES.iter().filter(|c| c.continent == "Oceania").map(|c| c.code.to_owned()).collect();
    let t = app_with(|c| c.ssh_allow_countries = oceania);
    fake_nft(&t);
    let r = t.post(&t.owner, "/geo/block", &json!({"continents": ["Oceania"]})).await;
    assert_eq!((status(&r), r.error()), (400, "Nothing to block: every country chosen is always allowed".into()));
}

#[tokio::test]
async fn member_cannot_change_the_shield() {
    let t = app();
    let nft = fake_nft(&t);
    for (path, data) in [
        ("/geo/block", json!({"countries": ["FR"]})),
        ("/shield/ban", json!({"ip": STRANGER})),
        ("/shield/panic", json!({"minutes": 5})),
        ("/shield/allow", json!({"ip": STRANGER})),
        ("/shield/unban", json!({"ip": STRANGER})),
        ("/shield/originlock", json!({"enabled": true})),
        ("/geo/lowtrust", json!({"enabled": true})),
    ] {
        let r = t.post(&t.member, path, &data).await;
        assert_eq!((status(&r), r.error()), (403, OWNER_ONLY.into()), "{path}");
    }
    assert!(nft.lock().unwrap().tables.is_empty());
    assert!(t.audit_rows().is_empty());
}

#[tokio::test]
async fn body_must_be_an_object() {
    let t = app();
    fake_nft(&t);
    for body in [json!([STRANGER]), json!("x"), json!(5), Value::Null] {
        let r = t.post(&t.owner, "/shield/ban", &body).await;
        assert_eq!((status(&r), r.error()), (400, "Send a JSON object".into()), "{body}");
    }
    let r = t.request(Method::POST, "/shield/ban").signed(&t.owner).body("{nope").send().await;
    assert_eq!(status(&r), 400);
}

#[tokio::test]
async fn unsigned_requests_are_refused() {
    let t = app();
    for (method, path) in [(Method::GET, "/shield"), (Method::GET, "/geo"), (Method::POST, "/shield/ban"), (Method::GET, "/shield/panic")] {
        assert_eq!(status(&t.request(method, path).send().await), 401, "{path}");
    }
}

// ----------------------------------------------------------------------------------------------- ban / unban

#[tokio::test]
async fn ban_route() {
    let t = app();
    let nft = fake_nft(&t);
    t.runner.on(&["journalctl"], "");
    let r = t.post(&t.owner, "/shield/ban", &json!({"ip": STRANGER})).await;
    assert_eq!(status(&r), 200, "{}", r.text());
    assert_eq!(r.json(), json!({"ip": STRANGER, "jails": [], "firewall": true, "crowdsec": null}));
    let events = published(&t);
    let (topic, data) = events.iter().find(|e| e.0 == "ban").unwrap();
    assert_eq!(topic, "ban");
    assert_eq!((data["ip"].as_str(), data["source"].as_str()), (Some(STRANGER), Some("manual")));
    assert_eq!((data["reason"].as_str(), data["reasonFr"].as_str()), (Some("Banned by owner"), Some("Banni par owner")));
    let r = t.get(&t.owner, &format!("/shield/ip/{STRANGER}")).await;
    assert_eq!(status(&r), 200);
    assert_eq!(r.json()["banned"], true);
    assert_eq!(r.json()["source"], "manual");
    let r = t.post(&t.owner, "/shield/unban", &json!({"ip": STRANGER})).await;
    assert_eq!(status(&r), 200, "{}", r.text());
    assert_eq!(r.json()["firewall"], false);
    assert!(!nft.lock().unwrap().has("helm-ban", "ban4", STRANGER));
    let actions: Vec<String> = t.audit_rows().into_iter().map(|r| r.1).collect();
    assert_eq!(actions, ["unban", "manual_ban"]);
    assert_eq!(audit(&t, "manual_ban")[0].1, STRANGER);
}

#[tokio::test]
async fn ban_route_refusals() {
    let t = app();
    let nft = fake_nft(&t);
    sql(&t, "INSERT INTO device_ips VALUES('member',?,?)", vec![PHONE.to_owned().into(), t.state.unix().into()]);
    for (ip, error) in [
        ("nope", "Not an IP address"),
        ("10.0.0.1", "This IP is protected (a private or reserved address) and cannot be banned"),
        (PHONE, "This IP is protected (one of your phones) and cannot be banned"),
        ("41.82.9.9", "This IP is protected (in an always-allowed country) and cannot be banned"),
        ("173.245.48.3", "This IP is protected (Cloudflare, which carries your sites) and cannot be banned"),
    ] {
        let r = t.post(&t.owner, "/shield/ban", &json!({"ip": ip})).await;
        assert_eq!((status(&r), r.error()), (400, error.to_owned()), "{ip}");
    }
    let r = t.post(&t.owner, "/shield/ban", &json!({"ip": STRANGER, "duration": "permanent"})).await;
    assert_eq!((status(&r), r.error()), (400, "A permanent ban needs a confirmation on the IP screen".into()));
    let r = t.post(&t.owner, "/shield/ban", &json!({"ip": STRANGER, "duration": "permanent", "confirmPermanent": "yes"})).await;
    assert_eq!(status(&r), 400);
    let r = t.post(&t.owner, "/shield/ban", &json!({"ip": STRANGER, "duration": "1y"})).await;
    assert_eq!((status(&r), r.error()), (400, "Choose 24h or permanent".into()));
    let r = t.post(&t.owner, "/shield/ban", &json!({"ip": STRANGER, "duration": 5})).await;
    assert_eq!((status(&r), r.error()), (400, "Choose 24h or permanent".into()));
    assert!(!nft.lock().unwrap().has_table("helm-ban"));
    let r = t
        .post(&t.owner, "/shield/ban", &json!({"ip": format!("::ffff:{STRANGER}"), "duration": "permanent", "confirmPermanent": true}))
        .await;
    assert_eq!(status(&r), 200, "{}", r.text());
    assert_eq!(manual(&t).await, [(STRANGER.to_owned(), None)]);
    assert!(!nft.lock().unwrap().has_table("helm-geo"));
}

#[tokio::test]
async fn ban_of_the_caller_is_refused() {
    let t = app();
    fake_nft(&t);
    let r =
        t.request(Method::POST, "/shield/ban").signed(&t.owner).header("X-Real-Ip", STRANGER).json(&json!({"ip": STRANGER})).send().await;
    assert_eq!((status(&r), r.error()), (400, "This IP is protected (one of your phones) and cannot be banned".into()));
}

#[tokio::test]
async fn ban_next_to_an_owner_needs_confirmation() {
    let t = app();
    fake_nft(&t);
    // The owner's office address (a single address of the ignore list): its /24 is "probably you". The front layer
    // rewrites devices.last_ip on every signed request, so the ignore list stands in for the phone's address.
    write(&t.state.config.paths.jail_local, "[DEFAULT]\nignoreip = 45.33.2.200\n");
    let r = t.request(Method::POST, "/shield/ban").signed(&t.owner).json(&json!({"ip": STRANGER})).french().send().await;
    assert_eq!(status(&r), 400);
    assert!(r.error().starts_with("Cette IP est sur le même réseau"), "{}", r.error());
    let r = t.post(&t.owner, "/shield/ban", &json!({"ip": STRANGER})).await;
    assert_eq!(r.error(), "This IP is on the same network as one of your devices. Confirm on the IP screen to ban it anyway.");
    assert_eq!(status(&t.post(&t.owner, "/shield/ban", &json!({"ip": STRANGER, "confirmOwnNetwork": "yes"})).await), 400);
    assert!(manual(&t).await.is_empty());
    let r = t.post(&t.owner, "/shield/ban", &json!({"ip": STRANGER, "confirmOwnNetwork": true})).await;
    assert_eq!(status(&r), 200, "{}", r.text());
    assert_eq!(r.json()["firewall"], true);
    let bans = manual(&t).await;
    assert_eq!(bans[0].0, STRANGER);
    assert!(bans[0].1.is_some(), "24h by default");
}

#[tokio::test]
async fn unban_and_allow_need_an_ip() {
    let t = app();
    fake_nft(&t);
    for path in ["/shield/unban", "/shield/allow"] {
        for body in
            [json!({}), json!({"ip": "nope"}), json!({"ip": "10.0.0.0/8"}), json!({"ip": ["1.2.3.4"]}), json!({"ip": "fe80::1%eth0"})]
        {
            let r = t.post(&t.owner, path, &body).await;
            assert_eq!((status(&r), r.error()), (400, "Not an IP address".into()), "{path} {body}");
        }
    }
    assert!(t.audit_rows().is_empty());
    assert!(!t.runner.called(&["nft"]));
}

#[tokio::test]
async fn unban_that_does_not_stick_is_a_bad_request() {
    let t = app();
    fake_nft(&t);
    let f2b = fake_f2b(&t, &[(STRANGER, &["sshd"])]);
    f2b.lock().unwrap().sticky = true;
    let r = t.post(&t.owner, "/shield/unban", &json!({"ip": STRANGER})).await;
    assert_eq!((status(&r), r.error()), (400, "Still banned after unban: 45.33.2.3 (sshd)".into()));
    assert!(audit(&t, "unban").is_empty());
}

#[tokio::test]
async fn allow_route() {
    let t = app();
    fake_nft(&t);
    let r = t.post(&t.owner, "/shield/allow", &json!({"ip": "10.1.1.1"})).await;
    assert_eq!((status(&r), r.error()), (400, "Only a public IP address can be allowed".into()));
    let r = t.post(&t.owner, "/shield/allow", &json!({"ip": STRANGER})).await;
    assert_eq!(status(&r), 200, "{}", r.text());
    assert_eq!(r.json(), json!({"ip": STRANGER, "jails": [], "firewall": false, "crowdsec": null}));
    assert_eq!(helm_core::hostinfo::allowed_ips(&t.state).await.unwrap(), [STRANGER]);
    assert_eq!(audit(&t, "allow"), [("owner".into(), STRANGER.into(), "127.0.0.1".into())]);
    let r = t.post(&t.owner, "/shield/ban", &json!({"ip": STRANGER})).await;
    assert_eq!((status(&r), r.error()), (400, "This IP is protected (on the allowed list) and cannot be banned".into()));
}

// ------------------------------------------------------------------------------------------------------ panic

#[tokio::test]
async fn panic_route() {
    let t = app();
    let nft = fake_nft(&t);
    for minutes in [json!("30"), json!(true), json!(721), json!(-1), json!(1.5), Value::Null] {
        let r = t.post(&t.owner, "/shield/panic", &json!({"minutes": minutes})).await;
        assert_eq!((status(&r), r.error()), (400, "Choose between 0 and 720 minutes".into()), "{minutes}");
    }
    assert!(!nft.lock().unwrap().has_table("helm-panic"));
    let r = t.post(&t.owner, "/shield/panic", &json!({"minutes": 30})).await;
    assert_eq!(status(&r), 200, "{}", r.text());
    let body = r.json();
    assert!(body["active"] == true && body["enforced"] == true);
    assert_eq!(body["until"], t.state.unix() + 1800);
    assert_eq!(audit(&t, "panic_on"), [("owner".into(), "30 min".into(), "127.0.0.1".into())]);
    let events = published(&t);
    let (topic, data) = events.last().unwrap();
    assert_eq!((topic.as_str(), data["kind"].as_str()), ("system", Some("panic_on")));
    assert_eq!(data["message"], "Only allowed IPs for 30 min, by owner");
    assert_eq!(data["messageFr"], "Seules les IP autorisées pendant 30 min, par owner");
    assert_eq!(load_state(&t, "panic.json")["extra"], Value::Null, "a private caller is not added");
    let r = t.get(&t.member, "/shield/panic").await;
    assert_eq!(r.json()["active"], true);
    let r = t.post(&t.owner, "/shield/panic", &json!({"minutes": 0})).await;
    assert_eq!(r.json(), json!({"active": false, "enforced": false, "until": null}));
    assert!(!nft.lock().unwrap().has_table("helm-panic"));
    assert_eq!(audit(&t, "panic_off")[0].1, "0 min");
    assert_eq!(published(&t).len(), events.len(), "turning it off publishes nothing");
}

#[tokio::test]
async fn panic_route_defaults_to_an_hour_and_keeps_the_caller() {
    let t = app();
    let nft = fake_nft(&t);
    let r = t.request(Method::POST, "/shield/panic").signed(&t.owner).header("X-Real-Ip", "45.33.9.1").json(&json!({})).send().await;
    assert_eq!(status(&r), 200, "{}", r.text());
    assert_eq!(r.json()["until"], t.state.unix() + 3600);
    assert!(nft.lock().unwrap().has("helm-panic", "allow4", "45.33.9.1"));
    assert_eq!(load_state(&t, "panic.json")["extra"], "45.33.9.1");
}

#[tokio::test]
async fn panic_route_refused_by_nft() {
    let t = app();
    let nft = fake_nft(&t);
    nft.lock().unwrap().refuse = Some((String::new(), "Error: nope".into()));
    let r = t.post(&t.owner, "/shield/panic", &json!({"minutes": 5})).await;
    assert_eq!((status(&r), r.error()), (400, "Firewall refused the lockdown rules: Error: nope".into()));
    assert!(audit(&t, "panic_on").is_empty());
}

// -------------------------------------------------------------------------------------------- perimeter routes

#[tokio::test]
async fn lowtrust_route() {
    let t = app();
    fake_nft(&t);
    let r = t.post(&t.owner, "/geo/lowtrust", &json!({"enabled": true})).await;
    assert_eq!(status(&r), 400);
    assert!(r.error().starts_with("Missing on the server: "));
    assert_eq!(audit(&t, "lowtrust_failed")[0].1, r.error());
    write(
        &t.state.config.paths.perimeter_file("web-limit.nft"),
        "table inet web-limit { chain low_trust { type filter hook input priority 0; policy accept; }; }\n",
    );
    let r = t.post(&t.owner, "/geo/lowtrust", &json!({"enabled": true})).await;
    assert_eq!((status(&r), r.json()), (200, json!({"wanted": true, "active": true})));
    assert_eq!(audit(&t, "lowtrust"), [("owner".into(), "on".into(), "127.0.0.1".into())]);
    let r = t.post(&t.owner, "/geo/lowtrust", &json!({"enabled": "yes"})).await;
    assert_eq!((status(&r), r.error()), (400, "Send enabled as true or false".into()));
    let r = t.request(Method::POST, "/geo/lowtrust").signed(&t.owner).json(&json!({})).french().send().await;
    assert_eq!((status(&r), r.error()), (400, "Envoyez enabled à true ou false".into()));
    let r = t.post(&t.member, "/geo/lowtrust", &json!({"enabled": false})).await;
    assert_eq!((status(&r), r.error()), (403, OWNER_ONLY.into()));
    let r = t.post(&t.owner, "/geo/lowtrust", &json!({"enabled": false})).await;
    assert_eq!((status(&r), r.json()), (200, json!({"wanted": false, "active": false})));
    assert_eq!(audit(&t, "lowtrust")[0].1, "off");
}

#[tokio::test]
async fn lowtrust_route_nft_missing_is_a_bad_request() {
    let t = app();
    t.runner.on_missing(&["nft"]);
    write(&t.state.config.paths.perimeter_file("web-limit.nft"), "table inet web-limit { }\n");
    let r = t.post(&t.owner, "/geo/lowtrust", &json!({"enabled": true})).await;
    assert_eq!(status(&r), 400, "must() turns a missing nft into a ValueError");
    assert!(r.error().starts_with("Could not run: nft"), "{}", r.error());
}

#[tokio::test]
async fn origin_lock_refused_when_the_phone_bypasses_cloudflare() {
    let t = app();
    let nft = fake_nft(&t);
    write(
        &t.state.config.paths.perimeter_file("origin-lock.nft"),
        "table inet origin-lock\ndelete table inet origin-lock\n\
         table inet origin-lock { chain gate { type filter hook input priority 0; policy accept; }; }\n",
    );
    dns(&t, &[("helm.example.com", "proxied"), ("direct.example.com", "dns_only")]);
    let post = |host: &'static str, body: Value| {
        let t = &t;
        async move { t.request(Method::POST, "/shield/originlock").signed(&t.owner).header("Host", host).json(&body).send().await }
    };
    let r = post("direct.example.com:443", json!({"enabled": true})).await;
    assert_eq!(status(&r), 400);
    assert_eq!(
        r.error(),
        "This phone reaches the server through direct.example.com without Cloudflare: origin lock would cut it off. \
         Turn on the Cloudflare proxy for it first."
    );
    assert!(!nft.lock().unwrap().has_table("origin-lock"));
    assert_eq!(audit(&t, "originlock_failed").len(), 1);
    let r = post("helm.example.com", json!({"enabled": true})).await;
    assert_eq!(status(&r), 200, "{}", r.text());
    assert_eq!(r.json()["active"], true);
    let r = post("direct.example.com", json!({"enabled": false})).await;
    assert_eq!(status(&r), 200, "turning it off is always allowed");
    assert!(!nft.lock().unwrap().has_table("origin-lock"));
    let r = post("helm.example.com", json!({"enabled": "yes"})).await;
    assert_eq!(status(&r), 400);
    let actions: Vec<String> = audit(&t, "originlock").into_iter().map(|a| a.1).collect();
    assert_eq!(actions, ["off", "on"]);
}

// ------------------------------------------------------------------------------------------------- read routes

#[tokio::test]
async fn shield_ip_route() {
    let t = app();
    t.runner.on(&["journalctl"], "");
    let r = t.get(&t.member, "/shield/ip/45.33.2.3").await;
    assert_eq!((status(&r), r.json()["ip"].clone()), (200, json!("45.33.2.3")));
    let r = t.get(&t.owner, "/shield/ip/2001:DB8:0::1").await;
    assert_eq!((status(&r), r.json()["ip"].clone()), (200, json!("2001:db8::1")));
    for bad in ["not-an-ip", "", "1.2.3.4%2f8", "1.2.3.256", "..%2f..%2fetc", "999999999999"] {
        let r = t.get(&t.owner, &format!("/shield/ip/{bad}")).await;
        assert_eq!(status(&r), 400, "{bad}");
    }
    let r = t.get(&t.owner, "/shield/ip/not-an-ip").await;
    assert_eq!(r.error(), "'not-an-ip' does not appear to be an IPv4 or IPv6 address");
    let r = t.request(Method::GET, "/shield/ip/nope").signed(&t.owner).french().send().await;
    assert_eq!((status(&r), r.error()), (400, "Ce n’est pas une adresse IP valide".into()));
    assert_eq!(t.runner.calls_to(&["journalctl"]).len(), 2, "only valid addresses are looked up");
}

#[tokio::test]
async fn shield_and_ip_detail_for_a_member() {
    let t = plain_app();
    t.runner.on(&["journalctl"], "");
    let r = t.get(&t.member, "/shield").await;
    assert_eq!((status(&r), r.json()["total"].clone()), (200, json!(0)));
    assert_eq!(r.json()["bySource"], json!({"ssh": 0, "web": 0, "mail": 0, "manual": 0}));
    let r = t.get(&t.owner, "/shield/ip/81.2.69.16").await;
    assert_eq!((status(&r), r.json()["ip"].clone(), r.json()["banned"].clone()), (200, json!("81.2.69.16"), json!(false)));
    assert_eq!(status(&t.get(&t.owner, "/shield/ip/not-an-ip").await), 400);
}

#[tokio::test]
async fn shield_is_cached_ten_seconds() {
    let t = plain_app();
    assert_eq!(t.get(&t.member, "/shield").await.json()["total"], 0);
    sql(&t, "INSERT INTO manual_bans VALUES('45.33.2.3', 0, 'owner', 1)", vec![]);
    assert_eq!(t.get(&t.owner, "/shield").await.json()["total"], 0, "served from the cache");
    t.state.cache.pop("shield");
    assert_eq!(t.get(&t.owner, "/shield").await.json()["total"], 1);
}

#[tokio::test]
async fn panic_get_route() {
    let t = app();
    fake_nft(&t);
    let r = t.get(&t.member, "/shield/panic").await;
    assert_eq!((status(&r), r.json()), (200, json!({"active": false, "enforced": false, "until": null})));
    save_state(&t, "panic.json", &json!({"until": t.state.unix() + 60}));
    let r = t.get(&t.member, "/shield/panic").await;
    assert_eq!(r.json(), json!({"active": true, "enforced": false, "until": t.state.unix() + 60}), "wanted but the table is gone");
}

#[tokio::test]
async fn openapi_lists_every_shield_route() {
    let t = app();
    let paths: Vec<&String> = t.openapi.paths.paths.keys().collect();
    for p in [
        "/shield",
        "/shield/ip/{ip}",
        "/shield/panic",
        "/geo",
        "/shield/unban",
        "/shield/allow",
        "/shield/ban",
        "/geo/lowtrust",
        "/shield/originlock",
        "/geo/block",
    ] {
        assert!(paths.iter().any(|x| *x == p), "{p}");
    }
}

#[test]
fn jobs_are_registered() {
    let names: Vec<&str> = helm_shield::jobs().iter().map(|j| j.name).collect();
    assert_eq!(names, ["agent_firewall_pass", "ban_reconcile", "ban_watcher", "panic_watcher", "geo_watcher", "warm_shield"]);
}

#[tokio::test]
async fn warm_fills_the_shield_and_geo_caches() {
    let t = app();
    fake_nft(&t);
    t.runner.on(&["journalctl"], "");
    helm_shield::warm(t.state.clone()).await.unwrap();
    assert!(t.state.cache.contains("shield"));
    assert!(t.state.cache.contains("geo"));
    let t = app();
    t.runner.on(&["journalctl"], "");
    write(&t.state.config.paths.f2b_db, "not sqlite");
    helm_shield::warm(t.state.clone()).await.unwrap();
    assert!(!t.state.cache.contains("shield"), "a failure is logged, never fatal");
}
