//! Unit tests for the inbound authentication module (issue #109, extended
//! by #111: SPF a/mx mechanisms, redirect ordering, DKIM key resolution).

#[cfg(test)]
mod tests_inner {
    use std::collections::HashMap;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use std::sync::{Arc, Mutex};

    use crate::auth::dmarc::{self, DmarcResult, DmarcVerdict};
    use crate::auth::dns::AuthDnsSource;
    use crate::auth::spf::{self, SpfResult, SpfVerdict};
    use crate::auth::{AuthVerdicts, DkimSummary};
    use crate::dns::LookupFuture;

    /// Fake DNS source: maps names to record sets.
    struct FakeDns {
        txt: HashMap<String, Vec<String>>,
        a: HashMap<String, Vec<Ipv4Addr>>,
        aaaa: HashMap<String, Vec<Ipv6Addr>>,
        mx: HashMap<String, Vec<String>>,
        ptr: HashMap<String, Vec<String>>,
    }

    impl FakeDns {
        fn new() -> Self {
            Self {
                txt: HashMap::new(),
                a: HashMap::new(),
                aaaa: HashMap::new(),
                mx: HashMap::new(),
                ptr: HashMap::new(),
            }
        }

        fn with_txt(mut self, name: &str, records: &[&str]) -> Self {
            self.txt.insert(
                name.to_string(),
                records.iter().map(|s| s.to_string()).collect(),
            );
            self
        }

        fn with_mx(mut self, name: &str, hosts: &[&str]) -> Self {
            self.mx.insert(
                name.to_string(),
                hosts.iter().map(|s| s.to_string()).collect(),
            );
            self
        }

        fn with_a(mut self, name: &str, addrs: &[&str]) -> Self {
            self.a.insert(
                name.to_string(),
                addrs.iter().map(|s| s.parse().expect("ipv4")).collect(),
            );
            self
        }

        /// Reverse (PTR) names for one client IP, with the trailing dot a real
        /// resolver returns.
        fn with_ptr(mut self, ip: &str, names: &[&str]) -> Self {
            self.ptr.insert(
                ip.to_string(),
                names.iter().map(|s| s.to_string()).collect(),
            );
            self
        }
    }

    impl AuthDnsSource for FakeDns {
        fn txt<'a>(&'a self, name: &'a str) -> LookupFuture<'a, crate::error::Result<Vec<String>>> {
            let key = name.trim_end_matches('.').to_string();
            let records = self.txt.get(&key).cloned().unwrap_or_default();
            Box::pin(async move { Ok(Ok(records)) })
        }

        fn a<'a>(&'a self, name: &'a str) -> LookupFuture<'a, crate::error::Result<Vec<Ipv4Addr>>> {
            let key = name.trim_end_matches('.').to_string();
            let records = self.a.get(&key).cloned().unwrap_or_default();
            Box::pin(async move { Ok(Ok(records)) })
        }

        fn aaaa<'a>(
            &'a self,
            name: &'a str,
        ) -> LookupFuture<'a, crate::error::Result<Vec<Ipv6Addr>>> {
            let key = name.trim_end_matches('.').to_string();
            let records = self.aaaa.get(&key).cloned().unwrap_or_default();
            Box::pin(async move { Ok(Ok(records)) })
        }

        fn mx<'a>(&'a self, name: &'a str) -> LookupFuture<'a, crate::error::Result<Vec<String>>> {
            let key = name.trim_end_matches('.').to_string();
            let records = self.mx.get(&key).cloned().unwrap_or_default();
            Box::pin(async move { Ok(Ok(records)) })
        }

        fn ptr<'a>(&'a self, ip: IpAddr) -> LookupFuture<'a, crate::error::Result<Vec<String>>> {
            let records = self.ptr.get(&ip.to_string()).cloned().unwrap_or_default();
            Box::pin(async move { Ok(Ok(records)) })
        }
    }

    fn block<F: std::future::Future>(future: F) -> F::Output {
        tokio::runtime::Builder::new_current_thread()
            .build()
            .expect("runtime")
            .block_on(future)
    }

    // --- SPF tests ---

    #[test]
    fn spf_pass_when_ip4_matches() {
        let dns = FakeDns::new().with_txt("example.com", &["v=spf1 ip4:192.0.2.1 -all"]);
        let result = block(spf::check_async(
            &dns,
            "192.0.2.1".parse().unwrap(),
            "example.com",
        ));
        assert_eq!(result.verdict, SpfVerdict::Pass);
    }

    #[test]
    fn spf_fail_when_ip4_does_not_match() {
        let dns = FakeDns::new().with_txt("example.com", &["v=spf1 ip4:192.0.2.1 -all"]);
        let result = block(spf::check_async(
            &dns,
            "10.0.0.1".parse().unwrap(),
            "example.com",
        ));
        assert_eq!(result.verdict, SpfVerdict::Fail);
    }

    #[test]
    fn spf_none_when_no_record() {
        let dns = FakeDns::new();
        let result = block(spf::check_async(
            &dns,
            "192.0.2.1".parse().unwrap(),
            "example.com",
        ));
        assert_eq!(result.verdict, SpfVerdict::None);
    }

    #[test]
    fn spf_cidr_prefix_match() {
        let dns = FakeDns::new().with_txt("example.com", &["v=spf1 ip4:192.0.2.0/24 -all"]);
        let result = block(spf::check_async(
            &dns,
            "192.0.2.99".parse().unwrap(),
            "example.com",
        ));
        assert_eq!(result.verdict, SpfVerdict::Pass);
    }

    #[test]
    fn spf_softfail_qualifier() {
        let dns = FakeDns::new().with_txt("example.com", &["v=spf1 ip4:192.0.2.1 ~all"]);
        let result = block(spf::check_async(
            &dns,
            "10.0.0.1".parse().unwrap(),
            "example.com",
        ));
        assert_eq!(result.verdict, SpfVerdict::SoftFail);
    }

    #[test]
    fn spf_include_pass() {
        let dns = FakeDns::new()
            .with_txt("example.com", &["v=spf1 include:spf.example.net -all"])
            .with_txt("spf.example.net", &["v=spf1 ip4:192.0.2.1 -all"]);
        let result = block(spf::check_async(
            &dns,
            "192.0.2.1".parse().unwrap(),
            "example.com",
        ));
        assert_eq!(result.verdict, SpfVerdict::Pass);
    }

    /// Issue #111 F2: the `a` mechanism resolves the domain's A records.
    #[test]
    fn spf_a_mechanism_matches_domain_ip() {
        let dns = FakeDns::new()
            .with_txt("example.com", &["v=spf1 a -all"])
            .with_a("example.com", &["192.0.2.7"]);
        let result = block(spf::check_async(
            &dns,
            "192.0.2.7".parse().unwrap(),
            "example.com",
        ));
        assert_eq!(result.verdict, SpfVerdict::Pass);
    }

    #[test]
    fn spf_a_mechanism_fails_other_ip() {
        let dns = FakeDns::new()
            .with_txt("example.com", &["v=spf1 a -all"])
            .with_a("example.com", &["192.0.2.7"]);
        let result = block(spf::check_async(
            &dns,
            "10.0.0.1".parse().unwrap(),
            "example.com",
        ));
        assert_eq!(result.verdict, SpfVerdict::Fail);
    }

    /// Issue #116 F4: the `mx` mechanism resolves the domain's MX hosts and
    /// then the A/AAAA of each host — no more fallback to the domain's own
    /// A record.
    #[test]
    fn spf_mx_mechanism_matches_the_mx_host_ip() {
        let dns = FakeDns::new()
            .with_txt("example.com", &["v=spf1 mx -all"])
            .with_mx("example.com", &["mx.example.net."])
            .with_a("mx.example.net", &["198.51.100.7"])
            .with_a("example.com", &["203.0.113.99"]);
        let result = block(spf::check_async(
            &dns,
            "198.51.100.7".parse().unwrap(),
            "example.com",
        ));
        assert_eq!(result.verdict, SpfVerdict::Pass);
    }

    #[test]
    fn spf_mx_mechanism_does_not_match_the_domain_a_when_mx_differs() {
        let dns = FakeDns::new()
            .with_txt("example.com", &["v=spf1 mx -all"])
            .with_mx("example.com", &["mx.example.net."])
            .with_a("mx.example.net", &["198.51.100.7"])
            .with_a("example.com", &["203.0.113.99"]);
        let result = block(spf::check_async(
            &dns,
            "203.0.113.99".parse().unwrap(),
            "example.com",
        ));
        assert_eq!(result.verdict, SpfVerdict::Fail);
    }

    /// Issue #111 F5: redirect= is evaluated only when no mechanism matched.
    #[test]
    fn spf_redirect_after_mechanism_mismatch_wins() {
        // redirect= before a matching ip4 term: the ip4 term must win.
        let dns = FakeDns::new()
            .with_txt(
                "example.com",
                &["v=spf1 redirect=other.example.net ip4:192.0.2.9 -all"],
            )
            .with_txt("other.example.net", &["v=spf1 ip4:10.0.0.1 -all"]);
        let result = block(spf::check_async(
            &dns,
            "192.0.2.9".parse().unwrap(),
            "example.com",
        ));
        assert_eq!(result.verdict, SpfVerdict::Pass);
    }

    #[test]
    fn spf_redirect_evaluated_when_no_mechanism_matched() {
        let dns = FakeDns::new()
            .with_txt(
                "example.com",
                &["v=spf1 ip4:203.0.113.1 redirect=other.example.net"],
            )
            .with_txt("other.example.net", &["v=spf1 ip4:10.0.0.1 -all"]);
        let result = block(spf::check_async(
            &dns,
            "10.0.0.1".parse().unwrap(),
            "example.com",
        ));
        assert_eq!(result.verdict, SpfVerdict::Pass);
    }

    // --- DMARC tests ---

    #[test]
    fn dmarc_pass_when_spf_aligned() {
        let dns = FakeDns::new().with_txt("_dmarc.example.com", &["v=DMARC1; p=none"]);
        let spf = SpfResult {
            verdict: SpfVerdict::Pass,
            domain: "example.com".to_string(),
        };
        let dkim = DkimSummary::None;
        let result = block(dmarc::evaluate_async(&dns, &spf, &dkim, "example.com"));
        assert_eq!(result.verdict, DmarcVerdict::Pass);
    }

    #[test]
    fn dmarc_fail_when_spf_fail_and_no_dkim() {
        let dns = FakeDns::new().with_txt("_dmarc.example.com", &["v=DMARC1; p=none"]);
        let spf = SpfResult {
            verdict: SpfVerdict::Fail,
            domain: "other.com".to_string(),
        };
        let dkim = DkimSummary::None;
        let result = block(dmarc::evaluate_async(&dns, &spf, &dkim, "example.com"));
        assert_eq!(result.verdict, DmarcVerdict::Fail);
    }

    #[test]
    fn dmarc_none_when_no_record() {
        let dns = FakeDns::new();
        let spf = SpfResult {
            verdict: SpfVerdict::Pass,
            domain: "example.com".to_string(),
        };
        let dkim = DkimSummary::None;
        let result = block(dmarc::evaluate_async(&dns, &spf, &dkim, "example.com"));
        assert_eq!(result.verdict, DmarcVerdict::None);
    }

    #[test]
    fn dmarc_pass_when_dkim_aligned() {
        let dns = FakeDns::new().with_txt("_dmarc.example.com", &["v=DMARC1; p=quarantine"]);
        let spf = SpfResult {
            verdict: SpfVerdict::Fail,
            domain: "other.com".to_string(),
        };
        let dkim = DkimSummary::Pass(vec!["example.com".to_string()]);
        let result = block(dmarc::evaluate_async(&dns, &spf, &dkim, "example.com"));
        assert_eq!(result.verdict, DmarcVerdict::Pass);
    }

    #[test]
    fn dmarc_relaxed_alignment_subdomain() {
        // mail.example.com aligns with example.com (relaxed mode).
        let dns = FakeDns::new().with_txt("_dmarc.example.com", &["v=DMARC1; p=none"]);
        let spf = SpfResult {
            verdict: SpfVerdict::Pass,
            domain: "example.com".to_string(),
        };
        let dkim = DkimSummary::None;
        let result = block(dmarc::evaluate_async(&dns, &spf, &dkim, "mail.example.com"));
        assert_eq!(result.verdict, DmarcVerdict::Pass);
    }

    /// Issue #111: organizational domain fallback — a From: domain
    /// `sub.example.org` with a DMARC record only at `_dmarc.example.org`.
    #[test]
    fn dmarc_falls_back_to_organizational_domain() {
        let dns = FakeDns::new().with_txt("_dmarc.example.org", &["v=DMARC1; p=reject"]);
        let spf = SpfResult {
            verdict: SpfVerdict::Pass,
            domain: "example.org".to_string(),
        };
        let dkim = DkimSummary::None;
        let result = block(dmarc::evaluate_async(&dns, &spf, &dkim, "sub.example.org"));
        assert_eq!(result.verdict, DmarcVerdict::Pass);
        assert_eq!(result.policy, "reject");
    }

    // --- DKIM key resolution ---

    /// Issue #111 F1: with a key published in the fake DNS, a signature
    /// verifies (Pass) instead of being skipped (None).
    #[test]
    fn dkim_signature_verifies_when_key_is_published() {
        use crate::auth::verify_dkim;
        use pigeon_dkim::DkimKeyPair;

        let pair = DkimKeyPair::generate("pigeon", "example.com").expect("keypair");
        let message = "From: alice@example.com\r\nSubject: test\r\n\r\nHello.\r\n";

        // sign() takes raw "Name: value" header lines (h= names without
        // the value are parsed from them), plus the body without the final
        // header/body separation.
        let signature = pair
            .sign(&["From: alice@example.com", "Subject: test"], "Hello.\r\n")
            .expect("signature");

        // The public key in DNS TXT form.
        let key_record = pair.public_key_dns_record();
        let dns = FakeDns::new().with_txt("pigeon._domainkey.example.com", &[&key_record]);

        let parsed = crate::server::ParsedMessage {
            headers: vec![
                ("From".to_string(), "alice@example.com".to_string()),
                ("Subject".to_string(), "test".to_string()),
                ("DKIM-Signature".to_string(), signature),
            ],
            body: message
                .rsplit_once("\r\n\r\n")
                .map(|(_, b)| b.as_bytes().to_vec())
                .unwrap_or_default(),
        };
        let summary = verify_dkim(&dns, &parsed);
        // Debug the key lookup path if it skipped everything.
        let sig_debug: Vec<String> = parsed
            .headers
            .iter()
            .filter(|(n, _)| n.eq_ignore_ascii_case("DKIM-Signature"))
            .map(|(_, v)| v.chars().take(120).collect())
            .collect();
        assert!(
            matches!(summary, DkimSummary::Pass(_)),
            "expected pass with published key, got {summary:?} (sig={sig_debug:?})"
        );
    }

    // --- AuthVerdicts formatting ---

    #[test]
    fn authentication_results_header_format() {
        let verdicts = AuthVerdicts {
            spf: SpfResult {
                verdict: SpfVerdict::Pass,
                domain: "example.com".to_string(),
            },
            dkim: DkimSummary::Pass(vec!["example.com".to_string()]),
            dmarc: DmarcResult {
                verdict: DmarcVerdict::Pass,
                from_domain: "example.com".to_string(),
                policy: "none".to_string(),
            },
        };
        let header = verdicts.authentication_results("mail.example.org");
        assert!(header.contains("spf=pass"), "{header}");
        assert!(header.contains("dkim=pass"), "{header}");
        assert!(header.contains("dmarc=pass"), "{header}");
        assert!(header.contains("mail.example.org"), "{header}");
    }

    #[test]
    fn event_detail_format() {
        let verdicts = AuthVerdicts {
            spf: SpfResult {
                verdict: SpfVerdict::Fail,
                domain: "example.com".to_string(),
            },
            dkim: DkimSummary::None,
            dmarc: DmarcResult {
                verdict: DmarcVerdict::Fail,
                from_domain: "example.com".to_string(),
                policy: "none".to_string(),
            },
        };
        let detail = verdicts.event_detail();
        assert_eq!(detail, "auth=spf:fail,dkim:none,dmarc:fail");
    }

    // Silence unused warnings for the Arc/Mutex imports in some builds.
    #[allow(dead_code)]
    fn _unused(_: Arc<Mutex<FakeDns>>) {}

    // --- Issue #116 hardening tests ---

    /// F5: a DKIM-Signature with `t=s` (the timestamp tag) before `s=` must
    /// still resolve the correct selector — the old substring split
    /// matched `s=` inside `t=s` and produced an empty selector.
    #[test]
    fn dkim_tag_parsing_survives_the_timestamp_tag() {
        use crate::auth::parse_dkim_tags;
        // A realistic header with t= before s= (tag order is arbitrary).
        let value = "v=1; a=rsa-sha256; c=relaxed/relaxed; d=example.com; t=1700000000; s=pigeon; h=from:subject; bh=abc; b=def";
        let tags = parse_dkim_tags(value);
        assert_eq!(tags.get("s").map(String::as_str), Some("pigeon"));
        assert_eq!(tags.get("d").map(String::as_str), Some("example.com"));
        assert_eq!(tags.get("t").map(String::as_str), Some("1700000000"));
        // The base64 in b= must not confuse the s= lookup either.
        let tricky = "v=1; a=rsa-sha256; b=abcs=def; s=real-selector; d=example.com";
        let tags = parse_dkim_tags(tricky);
        assert_eq!(tags.get("s").map(String::as_str), Some("real-selector"));
    }

    /// F6: a name publishing two `v=spf1` TXT records is permerror
    /// (RFC 7208 §3.2), not a merged record.
    #[test]
    fn spf_multiple_records_are_permerror() {
        let dns = FakeDns::new().with_txt(
            "example.com",
            &["v=spf1 ip4:192.0.2.1 -all", "v=spf1 ip4:198.51.100.1 -all"],
        );
        let result = block(spf::check_async(
            &dns,
            "192.0.2.1".parse().unwrap(),
            "example.com",
        ));
        assert_eq!(result.verdict, SpfVerdict::PermError);
    }

    /// F6 (positive): unrelated TXT records (verification tokens) do not
    /// break the SPF lookup — only the `v=spf1` record counts.
    #[test]
    fn spf_ignores_unrelated_txt_records() {
        let dns = FakeDns::new().with_txt(
            "example.com",
            &[
                "_k2n1y4vw3qtb4skdx9e7dxt97qrmmq9",
                "v=spf1 ip4:192.0.2.1 -all",
            ],
        );
        let result = block(spf::check_async(
            &dns,
            "192.0.2.1".parse().unwrap(),
            "example.com",
        ));
        assert_eq!(result.verdict, SpfVerdict::Pass);
    }

    // --- Issue #121 hardening tests ---

    /// A DNS source that always fails — proves the TempError paths.
    struct FailingDns;

    impl AuthDnsSource for FailingDns {
        fn txt<'a>(
            &'a self,
            _name: &'a str,
        ) -> LookupFuture<'a, crate::error::Result<Vec<String>>> {
            Box::pin(async move {
                Ok(Err(crate::error::SmtpError::Dns(
                    "simulated DNS outage".to_string(),
                )))
            })
        }
        fn a<'a>(
            &'a self,
            _name: &'a str,
        ) -> LookupFuture<'a, crate::error::Result<Vec<Ipv4Addr>>> {
            Box::pin(async move {
                Ok(Err(crate::error::SmtpError::Dns(
                    "simulated DNS outage".to_string(),
                )))
            })
        }
        fn aaaa<'a>(
            &'a self,
            _name: &'a str,
        ) -> LookupFuture<'a, crate::error::Result<Vec<Ipv6Addr>>> {
            Box::pin(async move {
                Ok(Err(crate::error::SmtpError::Dns(
                    "simulated DNS outage".to_string(),
                )))
            })
        }
        fn mx<'a>(&'a self, _name: &'a str) -> LookupFuture<'a, crate::error::Result<Vec<String>>> {
            Box::pin(async move {
                Ok(Err(crate::error::SmtpError::Dns(
                    "simulated DNS outage".to_string(),
                )))
            })
        }
        fn ptr<'a>(&'a self, _ip: IpAddr) -> LookupFuture<'a, crate::error::Result<Vec<String>>> {
            Box::pin(async move {
                Ok(Err(crate::error::SmtpError::Dns(
                    "simulated DNS outage".to_string(),
                )))
            })
        }
    }

    /// F4: a DNS failure during the initial TXT lookup produces
    /// spf=temperror, not none.
    #[test]
    fn spf_temperror_on_dns_failure() {
        let result = block(spf::check_async(
            &FailingDns,
            "192.0.2.1".parse().unwrap(),
            "example.com",
        ));
        assert_eq!(result.verdict, SpfVerdict::TempError);
    }

    /// F4: a DNS failure during the DMARC record lookup produces
    /// dmarc=temperror, not none.
    #[test]
    fn dmarc_temperror_on_dns_failure() {
        let spf = SpfResult {
            verdict: SpfVerdict::Fail,
            domain: "other.com".to_string(),
        };
        let dkim = DkimSummary::None;
        let result = block(dmarc::evaluate_async(
            &FailingDns,
            &spf,
            &dkim,
            "example.com",
        ));
        assert_eq!(result.verdict, DmarcVerdict::TempError);
    }

    /// F1: a DNS failure during the `a` mechanism produces temperror,
    /// not a silent no-match that combined with -all would produce fail.
    #[test]
    fn spf_a_mechanism_dns_failure_is_temperror() {
        // A DNS source that succeeds for TXT but fails for A lookups.
        struct TxtOkAFail;
        impl AuthDnsSource for TxtOkAFail {
            fn txt<'a>(
                &'a self,
                name: &'a str,
            ) -> LookupFuture<'a, crate::error::Result<Vec<String>>> {
                let records = if name.contains("example.com") {
                    vec!["v=spf1 a -all".to_string()]
                } else {
                    vec![]
                };
                Box::pin(async move { Ok(Ok(records)) })
            }
            fn a<'a>(
                &'a self,
                _name: &'a str,
            ) -> LookupFuture<'a, crate::error::Result<Vec<Ipv4Addr>>> {
                Box::pin(async move {
                    Ok(Err(crate::error::SmtpError::Dns(
                        "A lookup failed".to_string(),
                    )))
                })
            }
            fn aaaa<'a>(
                &'a self,
                _name: &'a str,
            ) -> LookupFuture<'a, crate::error::Result<Vec<Ipv6Addr>>> {
                Box::pin(async move {
                    Ok(Err(crate::error::SmtpError::Dns(
                        "AAAA lookup failed".to_string(),
                    )))
                })
            }
            fn mx<'a>(
                &'a self,
                _name: &'a str,
            ) -> LookupFuture<'a, crate::error::Result<Vec<String>>> {
                Box::pin(async move { Ok(Ok(vec![])) })
            }
            fn ptr<'a>(
                &'a self,
                _ip: IpAddr,
            ) -> LookupFuture<'a, crate::error::Result<Vec<String>>> {
                Box::pin(async move { Ok(Ok(vec![])) })
            }
        }
        let result = block(spf::check_async(
            &TxtOkAFail,
            "192.0.2.1".parse().unwrap(),
            "example.com",
        ));
        assert_eq!(result.verdict, SpfVerdict::TempError);
    }

    /// F6: an include: pointing at a domain with multiple v=spf1 records
    /// produces permerror (the old catch-all treated it as no-match).
    #[test]
    fn spf_include_multiple_records_is_permerror() {
        let dns = FakeDns::new()
            .with_txt("example.com", &["v=spf1 include:broken.example.net -all"])
            .with_txt(
                "broken.example.net",
                &["v=spf1 ip4:192.0.2.1 -all", "v=spf1 ip4:198.51.100.1 -all"],
            );
        let result = block(spf::check_async(
            &dns,
            "192.0.2.1".parse().unwrap(),
            "example.com",
        ));
        assert_eq!(result.verdict, SpfVerdict::PermError);
    }

    /// F7: block_on_any does not panic when called from a blocking task
    /// on a current-thread runtime (the real-world path: the auth module
    /// always runs from spawn_blocking, never from the runtime thread).
    #[test]
    fn block_on_any_works_from_spawn_blocking_on_current_thread() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .build()
            .expect("runtime");
        rt.block_on(async {
            // spawn_blocking puts us on a separate thread; block_on_any
            // must not panic there (the old block_in_place did).
            let value =
                tokio::task::spawn_blocking(|| crate::auth::runtime::block_on_any(async { 42 }))
                    .await
                    .expect("spawn_blocking join");
            assert_eq!(value, 42);
        });
    }

    // --- Issue #124 hardening tests ---

    /// F4: the DNS lookup limit produces PermError (not TempError).
    /// A record with more than 10 DNS-querying mechanisms exhausts the budget.
    #[test]
    fn spf_dns_lookup_limit_produces_permerror() {
        // 11 `a:` mechanisms (each does one DNS lookup) — the 11th exceeds
        // the limit of 10 and should produce PermError.
        let mechanisms: Vec<String> = (0..11).map(|i| format!("a:host{i}.example.com")).collect();
        let record = format!("v=spf1 {} -all", mechanisms.join(" "));
        let dns = FakeDns::new()
            .with_txt("example.com", &[&record])
            .with_a("host0.example.com", &["203.0.113.99"]);
        let result = block(spf::check_async(
            &dns,
            "192.0.2.1".parse().unwrap(),
            "example.com",
        ));
        // The 11th a: mechanism exceeds the budget → PermError.
        assert_eq!(result.verdict, SpfVerdict::PermError);
    }

    /// F4: the MX host limit truncates at 10 hosts (the 11th is not tried).
    #[test]
    fn spf_mx_host_limit_truncates() {
        // 15 MX hosts, but only the first 10 are evaluated. The connecting
        // IP matches the 11th host's A record — it should NOT match because
        // the 11th is beyond the limit.
        let mx_hosts: Vec<String> = (0..15).map(|i| format!("mx{i}.example.net.")).collect();
        let mut dns = FakeDns::new()
            .with_txt("example.com", &["v=spf1 mx -all"])
            .with_mx(
                "example.com",
                &mx_hosts.iter().map(|s| s.as_str()).collect::<Vec<_>>(),
            );
        // Add A records: hosts 0-9 resolve to a non-matching IP,
        // host 10 (the 11th, beyond the limit) resolves to the connecting IP.
        for i in 0..10 {
            let host = format!("mx{i}.example.net");
            dns.a.insert(host, vec!["203.0.113.1".parse().unwrap()]);
        }
        dns.a.insert(
            "mx10.example.net".to_string(),
            vec!["192.0.2.99".parse().unwrap()],
        );
        let result = block(spf::check_async(
            &dns,
            "192.0.2.99".parse().unwrap(),
            "example.com",
        ));
        // The 11th MX host has the matching IP but is beyond the limit → Fail.
        assert_eq!(result.verdict, SpfVerdict::Fail);
    }

    /// F4: mx DNS failure produces TempError (the `a` mechanism path was
    /// tested in #121 but the `mx` path was not).
    #[test]
    fn spf_mx_mechanism_dns_failure_is_temperror() {
        // A DNS source that succeeds for TXT but fails for MX lookups.
        struct TxtOkMxFail;
        impl AuthDnsSource for TxtOkMxFail {
            fn txt<'a>(
                &'a self,
                name: &'a str,
            ) -> LookupFuture<'a, crate::error::Result<Vec<String>>> {
                let records = if name.contains("example.com") {
                    vec!["v=spf1 mx -all".to_string()]
                } else {
                    vec![]
                };
                Box::pin(async move { Ok(Ok(records)) })
            }
            fn a<'a>(
                &'a self,
                _name: &'a str,
            ) -> LookupFuture<'a, crate::error::Result<Vec<Ipv4Addr>>> {
                Box::pin(async move { Ok(Ok(vec![])) })
            }
            fn aaaa<'a>(
                &'a self,
                _name: &'a str,
            ) -> LookupFuture<'a, crate::error::Result<Vec<Ipv6Addr>>> {
                Box::pin(async move { Ok(Ok(vec![])) })
            }
            fn mx<'a>(
                &'a self,
                _name: &'a str,
            ) -> LookupFuture<'a, crate::error::Result<Vec<String>>> {
                Box::pin(async move {
                    Ok(Err(crate::error::SmtpError::Dns(
                        "MX lookup failed".to_string(),
                    )))
                })
            }
            fn ptr<'a>(
                &'a self,
                _ip: IpAddr,
            ) -> LookupFuture<'a, crate::error::Result<Vec<String>>> {
                Box::pin(async move { Ok(Ok(vec![])) })
            }
        }
        let result = block(spf::check_async(
            &TxtOkMxFail,
            "192.0.2.1".parse().unwrap(),
            "example.com",
        ));
        assert_eq!(result.verdict, SpfVerdict::TempError);
    }

    /// F1: include: lookups now count against the parent budget (the old
    /// Clone let each include run its own full 10-lookup budget).
    #[test]
    fn spf_include_budget_propagates_to_parent() {
        // A record with 6 include: mechanisms, each pointing at a record
        // with 2 `a:` mechanisms. Total DNS lookups: 6 (includes) + 12 (a:)
        // = 18, which exceeds the limit of 10. The old Clone-based budget
        // would have allowed this (each include got its own 10); the shared
        // budget catches it.
        let include_record = "v=spf1 a:host1.example.net a:host2.example.net -all";
        let mechanisms: Vec<String> = (0..6)
            .map(|i| format!("include:inc{}.example.net", i))
            .collect();
        let record = format!("v=spf1 {} -all", mechanisms.join(" "));
        let mut dns = FakeDns::new()
            .with_txt("example.com", &[&record])
            .with_txt("inc0.example.net", &[include_record]);
        for i in 1..6 {
            let name = format!("inc{}.example.net", i);
            dns = dns.with_txt(&name, &[include_record]);
        }
        // The with_* builders consume self, so use direct insertion for the MX test.
        let result = block(spf::check_async(
            &dns,
            "192.0.2.1".parse().unwrap(),
            "example.com",
        ));
        // With the shared budget, the total exceeds 10 → PermError.
        // (With the old Clone budget, this would have been Fail or SoftFail.)
        assert_eq!(result.verdict, SpfVerdict::PermError);
    }

    /// TXT answers one SPF record, every A lookup fails: proves the `exists:`
    /// mechanism maps a DNS failure to temperror (RFC 7208 §5.4) instead of a
    /// silent no-match that `-all` would turn into fail.
    struct ExistsAFails;

    impl AuthDnsSource for ExistsAFails {
        fn txt<'a>(&'a self, name: &'a str) -> LookupFuture<'a, crate::error::Result<Vec<String>>> {
            let records = if name.contains("example.com") {
                vec!["v=spf1 exists:probe.example.net -all".to_string()]
            } else {
                vec![]
            };
            Box::pin(async move { Ok(Ok(records)) })
        }
        fn a<'a>(
            &'a self,
            _name: &'a str,
        ) -> LookupFuture<'a, crate::error::Result<Vec<Ipv4Addr>>> {
            Box::pin(async move {
                Ok(Err(crate::error::SmtpError::Dns(
                    "A lookup failed".to_string(),
                )))
            })
        }
        fn aaaa<'a>(
            &'a self,
            _name: &'a str,
        ) -> LookupFuture<'a, crate::error::Result<Vec<Ipv6Addr>>> {
            Box::pin(async move { Ok(Ok(vec![])) })
        }
        fn mx<'a>(&'a self, _name: &'a str) -> LookupFuture<'a, crate::error::Result<Vec<String>>> {
            Box::pin(async move { Ok(Ok(vec![])) })
        }
        fn ptr<'a>(&'a self, _ip: IpAddr) -> LookupFuture<'a, crate::error::Result<Vec<String>>> {
            Box::pin(async move { Ok(Ok(vec![])) })
        }
    }

    // --- Issue #113: From: multiplicity (RFC 7489 §6.6.1) ---

    /// Build a parsed inbound message carrying one `From:` header per value.
    fn parsed_with_from(values: &[&str]) -> crate::server::ParsedMessage {
        crate::server::ParsedMessage {
            headers: values
                .iter()
                .map(|value| ("From".to_string(), value.to_string()))
                .collect(),
            body: Vec::new(),
        }
    }

    /// Issue #113 (audit F3): DMARC is defined for exactly one From domain
    /// (RFC 7489 §6.6.1). The old code took `addresses("From").first()`, so
    /// `From: attacker` (whose own SPF record passes) followed by a second
    /// `From: victim` was judged against the attacker's domain and recorded
    /// `dmarc=pass` for a spoofed message. Such a message must never be a
    /// pass, and it must not reach the enforcement comparison with a policy.
    #[test]
    fn dmarc_two_from_headers_never_evaluate_to_pass() {
        let dns = FakeDns::new()
            .with_txt("attacker.example", &["v=spf1 ip4:192.0.2.1 -all"])
            .with_txt("_dmarc.attacker.example", &["v=DMARC1; p=none"]);
        let parsed = parsed_with_from(&["noreply@attacker.example", "victim@bigbank.example"]);
        let verdicts = crate::auth::evaluate(
            &dns,
            "192.0.2.1".parse().unwrap(),
            "attacker.example",
            &parsed,
        )
        .expect("auth evaluation");
        // The attacker's own SPF record passes — that is exactly the bypass.
        assert_eq!(verdicts.spf.verdict, SpfVerdict::Pass);
        assert_eq!(verdicts.dmarc.verdict, DmarcVerdict::PermError);
        // No policy: a permerror must never be enforced as reject/quarantine.
        assert_eq!(verdicts.dmarc.policy, "none");
    }

    /// Issue #113: one `From:` header carrying two addresses is the same
    /// ambiguity — a comma list must not be judged against its first entry.
    #[test]
    fn dmarc_one_from_header_with_two_addresses_is_not_a_pass() {
        let dns = FakeDns::new()
            .with_txt("attacker.example", &["v=spf1 ip4:192.0.2.1 -all"])
            .with_txt("_dmarc.attacker.example", &["v=DMARC1; p=none"]);
        let parsed = parsed_with_from(&["noreply@attacker.example, victim@bigbank.example"]);
        let verdicts = crate::auth::evaluate(
            &dns,
            "192.0.2.1".parse().unwrap(),
            "attacker.example",
            &parsed,
        )
        .expect("auth evaluation");
        assert_eq!(verdicts.dmarc.verdict, DmarcVerdict::PermError);
    }

    /// Issue #113 (no over-trigger, production has enforcement on): a display
    /// name containing a comma is ONE address, so a legitimate message is
    /// still evaluated normally against its domain's policy.
    #[test]
    fn dmarc_display_name_comma_is_a_single_from_address() {
        let dns = FakeDns::new()
            .with_txt("example.com", &["v=spf1 ip4:192.0.2.1 -all"])
            .with_txt("_dmarc.example.com", &["v=DMARC1; p=reject"]);
        let parsed = parsed_with_from(&["\"Doe, John\" <john@example.com>"]);
        let verdicts =
            crate::auth::evaluate(&dns, "192.0.2.1".parse().unwrap(), "example.com", &parsed)
                .expect("auth evaluation");
        assert_eq!(verdicts.dmarc.verdict, DmarcVerdict::Pass);
        assert_eq!(verdicts.dmarc.from_domain, "example.com");
        assert_eq!(verdicts.dmarc.policy, "reject");
    }

    // --- Issue #114: DMARC record parsing (RFC 7489 §6.3) ---

    /// Issue #114 (audit F4a): tag names are case-insensitive, so `P=REJECT`
    /// is a valid `p=reject` record. The old case-sensitive prefix strip
    /// downgraded it to `none` — a domain that asked for reject was not
    /// enforced. The stored policy must also be normalized to the lowercase
    /// value the enforcement comparison expects.
    #[test]
    fn dmarc_policy_tag_name_is_case_insensitive() {
        let dns = FakeDns::new().with_txt("_dmarc.example.com", &["v=DMARC1; P=REJECT"]);
        let spf = SpfResult {
            verdict: SpfVerdict::Fail,
            domain: "other.com".to_string(),
        };
        let dkim = DkimSummary::None;
        let result = block(dmarc::evaluate_async(&dns, &spf, &dkim, "example.com"));
        assert_eq!(result.verdict, DmarcVerdict::Fail);
        assert_eq!(result.policy, "reject");
    }

    /// Issue #114 (audit F4b): `sp` is the subdomain policy (RFC 7489 §6.3).
    /// The old parser ignored it, so `p=reject; sp=none` on the
    /// organizational record over-applied reject to `mail.example.com`.
    #[test]
    fn dmarc_subdomain_policy_comes_from_sp_on_the_org_record() {
        let dns = FakeDns::new().with_txt("_dmarc.example.com", &["v=DMARC1; p=reject; sp=none"]);
        let spf = SpfResult {
            verdict: SpfVerdict::Fail,
            domain: "other.com".to_string(),
        };
        let dkim = DkimSummary::None;
        let result = block(dmarc::evaluate_async(&dns, &spf, &dkim, "mail.example.com"));
        assert_eq!(result.verdict, DmarcVerdict::Fail);
        assert_eq!(result.policy, "none", "sp=none must not inherit p=reject");
    }

    /// Issue #114 (triangulation): `sp` covers *subdomains of the domain the
    /// record was published on* — a record at `_dmarc.mail.example.com`
    /// governs `mail.example.com` through its `p` tag, not through `sp`.
    #[test]
    fn dmarc_record_on_the_subdomain_itself_uses_p_not_sp() {
        let dns = FakeDns::new().with_txt(
            "_dmarc.mail.example.com",
            &["v=DMARC1; p=quarantine; sp=none"],
        );
        let spf = SpfResult {
            verdict: SpfVerdict::Fail,
            domain: "other.com".to_string(),
        };
        let dkim = DkimSummary::None;
        let result = block(dmarc::evaluate_async(&dns, &spf, &dkim, "mail.example.com"));
        assert_eq!(result.policy, "quarantine");
    }

    /// Issue #114 (audit F4c): a record whose `p` value is outside
    /// {none, quarantine, reject} is invalid (RFC 7489 §6.3), so no policy
    /// applies. The old parser stored `"garbage"` as the policy, which leaked
    /// into the event detail and the enforcement comparison.
    #[test]
    fn dmarc_invalid_policy_value_is_permerror_with_no_policy() {
        let dns = FakeDns::new().with_txt("_dmarc.example.com", &["v=DMARC1; p=garbage"]);
        let spf = SpfResult {
            verdict: SpfVerdict::Fail,
            domain: "other.com".to_string(),
        };
        let dkim = DkimSummary::None;
        let result = block(dmarc::evaluate_async(&dns, &spf, &dkim, "example.com"));
        assert_eq!(result.verdict, DmarcVerdict::PermError);
        assert_eq!(result.policy, "none");
    }

    // --- Issue #117: exists: and ptr: (RFC 7208 §5.7, §5.5) ---

    /// Issue #117: `exists:` is a standard mechanism. The old dispatch fell
    /// through to "unknown mechanism" and returned permerror — which is not an
    /// SPF pass, so a legitimate sender that publishes it fails DMARC under
    /// enforcement.
    #[test]
    fn spf_exists_mechanism_matches_a_published_a_record() {
        let dns = FakeDns::new()
            .with_txt("example.com", &["v=spf1 exists:probe.example.net -all"])
            .with_a("probe.example.net", &["198.51.100.1"]);
        let result = block(spf::check_async(
            &dns,
            "192.0.2.1".parse().unwrap(),
            "example.com",
        ));
        assert_eq!(result.verdict, SpfVerdict::Pass);
    }

    /// Issue #117: a name with no A record is a no-match (the `-all`
    /// qualifier then decides), not permerror (RFC 7208 §5.7).
    #[test]
    fn spf_exists_mechanism_without_a_record_does_not_match() {
        let dns = FakeDns::new().with_txt("example.com", &["v=spf1 exists:probe.example.net -all"]);
        let result = block(spf::check_async(
            &dns,
            "192.0.2.1".parse().unwrap(),
            "example.com",
        ));
        assert_eq!(result.verdict, SpfVerdict::Fail);
    }

    /// Issue #117: a DNS failure during the `exists:` lookup is temperror
    /// (RFC 7208 §5.4), not a silent no-match that `-all` turns into fail.
    #[test]
    fn spf_exists_mechanism_dns_failure_is_temperror() {
        let result = block(spf::check_async(
            &ExistsAFails,
            "192.0.2.1".parse().unwrap(),
            "example.com",
        ));
        assert_eq!(result.verdict, SpfVerdict::TempError);
    }

    /// Issue #117: `ptr:` is published by large senders. A reverse name that
    /// forward-confirms to the client IP and lies inside the mechanism's
    /// domain matches (RFC 7208 §5.5).
    #[test]
    fn spf_ptr_mechanism_matches_a_forward_confirmed_name() {
        let dns = FakeDns::new()
            .with_txt("example.com", &["v=spf1 ptr:example.net -all"])
            .with_ptr("192.0.2.5", &["mail.example.net."])
            .with_a("mail.example.net", &["192.0.2.5"]);
        let result = block(spf::check_async(
            &dns,
            "192.0.2.5".parse().unwrap(),
            "example.com",
        ));
        assert_eq!(result.verdict, SpfVerdict::Pass);
    }

    /// Issue #117: `ptr` without a domain-spec uses the domain being checked
    /// (RFC 7208 §5.5).
    #[test]
    fn spf_ptr_mechanism_without_a_domain_spec_uses_the_current_domain() {
        let dns = FakeDns::new()
            .with_txt("example.com", &["v=spf1 ptr -all"])
            .with_ptr("192.0.2.5", &["mail.example.com."])
            .with_a("mail.example.com", &["192.0.2.5"]);
        let result = block(spf::check_async(
            &dns,
            "192.0.2.5".parse().unwrap(),
            "example.com",
        ));
        assert_eq!(result.verdict, SpfVerdict::Pass);
    }

    /// Issue #117: a validated name outside the mechanism's domain never
    /// matches — otherwise any attacker with reverse DNS control could
    /// authorize itself for `ptr:example.net`.
    #[test]
    fn spf_ptr_mechanism_rejects_a_name_outside_the_target_domain() {
        let dns = FakeDns::new()
            .with_txt("example.com", &["v=spf1 ptr:example.net -all"])
            .with_ptr("192.0.2.5", &["mail.attacker.example."])
            .with_a("mail.attacker.example", &["192.0.2.5"]);
        let result = block(spf::check_async(
            &dns,
            "192.0.2.5".parse().unwrap(),
            "example.com",
        ));
        assert_eq!(result.verdict, SpfVerdict::Fail);
    }

    /// Issue #117: reverse DNS is attacker-controlled, so a name that does not
    /// forward-confirm to the client IP is discarded (RFC 7208 §5.5).
    #[test]
    fn spf_ptr_mechanism_discards_a_name_that_does_not_forward_confirm() {
        let dns = FakeDns::new()
            .with_txt("example.com", &["v=spf1 ptr:example.net -all"])
            .with_ptr("192.0.2.5", &["mail.example.net."])
            .with_a("mail.example.net", &["203.0.113.9"]);
        let result = block(spf::check_async(
            &dns,
            "192.0.2.5".parse().unwrap(),
            "example.com",
        ));
        assert_eq!(result.verdict, SpfVerdict::Fail);
    }

    /// Issue #117: at most 10 PTR names are evaluated (RFC 7208 §5.5); the
    /// 11th is never tried, even though it would match.
    #[test]
    fn spf_ptr_mechanism_is_bounded_to_ten_names() {
        let names: Vec<String> = (0..11).map(|i| format!("host{i}.example.net.")).collect();
        let mut dns = FakeDns::new()
            .with_txt("example.com", &["v=spf1 ptr:example.net -all"])
            .with_ptr(
                "192.0.2.5",
                &names.iter().map(String::as_str).collect::<Vec<_>>(),
            );
        for i in 0..10 {
            dns.a.insert(
                format!("host{i}.example.net"),
                vec!["203.0.113.1".parse().unwrap()],
            );
        }
        dns.a.insert(
            "host10.example.net".to_string(),
            vec!["192.0.2.5".parse().unwrap()],
        );
        let result = block(spf::check_async(
            &dns,
            "192.0.2.5".parse().unwrap(),
            "example.com",
        ));
        assert_eq!(result.verdict, SpfVerdict::Fail);
    }

    /// Issue #117: `exp=` is a *modifier* (RFC 7208 §6.2), not a mechanism —
    /// unknown modifiers are ignored, so a record publishing one is not
    /// permerror. Only a truly unknown mechanism is. (`exp=` comes first so the
    /// old catch-all is reached before the matching `ip4:` term.)
    #[test]
    fn spf_exp_modifier_is_ignored_not_permerror() {
        let dns = FakeDns::new().with_txt(
            "example.com",
            &["v=spf1 exp=explain.example.net ip4:192.0.2.1 -all"],
        );
        let result = block(spf::check_async(
            &dns,
            "192.0.2.1".parse().unwrap(),
            "example.com",
        ));
        assert_eq!(result.verdict, SpfVerdict::Pass);
    }

    /// Issue #117: the fix must not turn every unknown term into a pass — an
    /// unknown mechanism still returns permerror (RFC 7208 §6.2).
    #[test]
    fn spf_unknown_mechanism_is_still_permerror() {
        let dns = FakeDns::new().with_txt("example.com", &["v=spf1 frobnicate:example.net -all"]);
        let result = block(spf::check_async(
            &dns,
            "192.0.2.1".parse().unwrap(),
            "example.com",
        ));
        assert_eq!(result.verdict, SpfVerdict::PermError);
    }

    // --- Gitea #162: SPF exists:/ptr: hardening ---

    /// Fake DNS that records the A/AAAA lookups it receives, so a test can
    /// prove a mechanism issues *no* query of a given kind (issue #162).
    #[derive(Default)]
    struct RecordingDns {
        txt: Vec<String>,
        a: HashMap<String, Vec<Ipv4Addr>>,
        aaaa: HashMap<String, Vec<Ipv6Addr>>,
        ptr: HashMap<String, Vec<String>>,
        a_calls: Mutex<Vec<String>>,
        aaaa_calls: Mutex<Vec<String>>,
    }

    impl RecordingDns {
        fn new(txt: &str) -> Self {
            Self {
                txt: vec![txt.to_string()],
                ..Self::default()
            }
        }

        fn with_a(mut self, name: &str, ip: &str) -> Self {
            self.a
                .insert(name.to_string(), vec![ip.parse().expect("ipv4")]);
            self
        }

        fn with_aaaa(mut self, name: &str, ip: &str) -> Self {
            self.aaaa
                .insert(name.to_string(), vec![ip.parse().expect("ipv6")]);
            self
        }

        fn with_ptr(mut self, ip: &str, names: &[&str]) -> Self {
            self.ptr.insert(
                ip.to_string(),
                names.iter().map(|name| name.to_string()).collect(),
            );
            self
        }

        fn a_calls(&self) -> Vec<String> {
            self.a_calls.lock().expect("lock").clone()
        }

        fn aaaa_calls(&self) -> Vec<String> {
            self.aaaa_calls.lock().expect("lock").clone()
        }
    }

    impl AuthDnsSource for RecordingDns {
        fn txt<'a>(&'a self, name: &'a str) -> LookupFuture<'a, crate::error::Result<Vec<String>>> {
            let records = if name.contains("example.com") {
                self.txt.clone()
            } else {
                Vec::new()
            };
            Box::pin(async move { Ok(Ok(records)) })
        }

        fn a<'a>(&'a self, name: &'a str) -> LookupFuture<'a, crate::error::Result<Vec<Ipv4Addr>>> {
            let key = name.trim_end_matches('.').to_string();
            self.a_calls.lock().expect("lock").push(key.clone());
            let records = self.a.get(&key).cloned().unwrap_or_default();
            Box::pin(async move { Ok(Ok(records)) })
        }

        fn aaaa<'a>(
            &'a self,
            name: &'a str,
        ) -> LookupFuture<'a, crate::error::Result<Vec<Ipv6Addr>>> {
            let key = name.trim_end_matches('.').to_string();
            self.aaaa_calls.lock().expect("lock").push(key.clone());
            let records = self.aaaa.get(&key).cloned().unwrap_or_default();
            Box::pin(async move { Ok(Ok(records)) })
        }

        fn mx<'a>(&'a self, _name: &'a str) -> LookupFuture<'a, crate::error::Result<Vec<String>>> {
            Box::pin(async move { Ok(Ok(Vec::new())) })
        }

        fn ptr<'a>(&'a self, ip: IpAddr) -> LookupFuture<'a, crate::error::Result<Vec<String>>> {
            let records = self.ptr.get(&ip.to_string()).cloned().unwrap_or_default();
            Box::pin(async move { Ok(Ok(records)) })
        }
    }

    /// A source that answers the typed `exists:` question with "no such
    /// record" — what the hickory adapter reports for a NODATA/NXDOMAIN answer
    /// once it has classified the error *kind* (issue #163).
    struct AReportsNoRecord;

    impl AuthDnsSource for AReportsNoRecord {
        fn txt<'a>(&'a self, name: &'a str) -> LookupFuture<'a, crate::error::Result<Vec<String>>> {
            let records = if name.contains("example.com") {
                vec!["v=spf1 exists:probe.example.net -all".to_string()]
            } else {
                vec![]
            };
            Box::pin(async move { Ok(Ok(records)) })
        }
        fn a<'a>(&'a self, name: &'a str) -> LookupFuture<'a, crate::error::Result<Vec<Ipv4Addr>>> {
            let message = format!("A lookup of {name} failed: no record found for A query");
            Box::pin(async move { Ok(Err(crate::error::SmtpError::Dns(message))) })
        }
        fn a_exists<'a>(&'a self, _name: &'a str) -> LookupFuture<'a, crate::error::Result<bool>> {
            Box::pin(async move { Ok(Ok(false)) })
        }
        fn aaaa<'a>(
            &'a self,
            _name: &'a str,
        ) -> LookupFuture<'a, crate::error::Result<Vec<Ipv6Addr>>> {
            Box::pin(async move { Ok(Ok(vec![])) })
        }
        fn mx<'a>(&'a self, _name: &'a str) -> LookupFuture<'a, crate::error::Result<Vec<String>>> {
            Box::pin(async move { Ok(Ok(vec![])) })
        }
        fn ptr<'a>(&'a self, _ip: IpAddr) -> LookupFuture<'a, crate::error::Result<Vec<String>>> {
            Box::pin(async move { Ok(Ok(vec![])) })
        }
    }

    /// Issue #162 S1: RFC 7208 §5.7 defines `exists:` as an **A** query only.
    /// A name that publishes just AAAA must not match: the old A-fallback-to-
    /// AAAA turned this into an SPF pass (a false pass under DMARC
    /// enforcement).
    #[test]
    fn spf_exists_mechanism_ignores_an_aaaa_only_name() {
        let dns = FakeDns::new().with_txt("example.com", &["v=spf1 exists:probe.example.net -all"]);
        let mut dns = dns;
        dns.aaaa.insert(
            "probe.example.net".to_string(),
            vec!["2001:db8::1".parse().unwrap()],
        );
        let result = block(spf::check_async(
            &dns,
            "192.0.2.1".parse().unwrap(),
            "example.com",
        ));
        assert_eq!(result.verdict, SpfVerdict::Fail);
    }

    /// Issue #162 S1: no AAAA fallback is *issued* either — the exists lookup
    /// must cost exactly one A query.
    #[test]
    fn spf_exists_mechanism_queries_a_only() {
        let dns = RecordingDns::new("v=spf1 exists:probe.example.net -all")
            .with_aaaa("probe.example.net", "2001:db8::1");
        let result = block(spf::check_async(
            &dns,
            "192.0.2.1".parse().unwrap(),
            "example.com",
        ));
        assert_eq!(result.verdict, SpfVerdict::Fail);
        assert_eq!(dns.a_calls(), vec!["probe.example.net".to_string()]);
        assert!(
            dns.aaaa_calls().is_empty(),
            "exists: must not issue an AAAA query, got {:?}",
            dns.aaaa_calls()
        );
    }

    /// Issue #162 S1: NODATA/NXDOMAIN is a no-match (RFC 7208 §5.7), not a
    /// transient resolver failure — the old code mapped it to temperror.
    #[test]
    fn spf_exists_mechanism_treats_a_missing_record_as_no_match() {
        let result = block(spf::check_async(
            &AReportsNoRecord,
            "192.0.2.1".parse().unwrap(),
            "example.com",
        ));
        assert_eq!(result.verdict, SpfVerdict::Fail);
    }

    // --- Gitea #163: no-record classification must be typed, not textual ---

    /// A resolver failure whose message mentions the queried name, and that
    /// name contains "NXDOMAIN". Text sniffing classified this as a no-match
    /// (silently turning a DNS outage into an SPF fail, i.e. a DMARC fail under
    /// enforcement); the error kind is a plain failure, so it must stay
    /// `TempError`.
    struct TransientErrorMentionsNxdomain;

    impl AuthDnsSource for TransientErrorMentionsNxdomain {
        fn txt<'a>(&'a self, name: &'a str) -> LookupFuture<'a, crate::error::Result<Vec<String>>> {
            let records = if name.contains("example.com") {
                vec!["v=spf1 exists:NXDOMAIN.example.com -all".to_string()]
            } else {
                vec![]
            };
            Box::pin(async move { Ok(Ok(records)) })
        }
        fn a<'a>(&'a self, name: &'a str) -> LookupFuture<'a, crate::error::Result<Vec<Ipv4Addr>>> {
            let message = format!("A lookup of {name} failed: timed out");
            Box::pin(async move { Ok(Err(crate::error::SmtpError::Dns(message))) })
        }
        fn aaaa<'a>(
            &'a self,
            _name: &'a str,
        ) -> LookupFuture<'a, crate::error::Result<Vec<Ipv6Addr>>> {
            Box::pin(async move { Ok(Ok(vec![])) })
        }
        fn mx<'a>(&'a self, _name: &'a str) -> LookupFuture<'a, crate::error::Result<Vec<String>>> {
            Box::pin(async move { Ok(Ok(vec![])) })
        }
        fn ptr<'a>(&'a self, _ip: IpAddr) -> LookupFuture<'a, crate::error::Result<Vec<String>>> {
            Box::pin(async move { Ok(Ok(vec![])) })
        }
    }

    /// Issue #163: a transient failure whose text quotes a name containing
    /// "NXDOMAIN" is a `TempError` — never a no-match derived from the message.
    #[test]
    fn spf_exists_transient_error_mentioning_nxdomain_stays_temperror() {
        let result = block(spf::check_async(
            &TransientErrorMentionsNxdomain,
            "192.0.2.1".parse().unwrap(),
            "example.com",
        ));
        assert_eq!(result.verdict, SpfVerdict::TempError);
    }

    /// Issue #162 S2: `ptr:` with a present-but-empty <domain-spec> is a
    /// malformed mechanism (permerror). The old code substituted the current
    /// domain, so the term silently behaved like a bare `ptr`.
    #[test]
    fn spf_ptr_empty_domain_spec_is_permerror() {
        let dns = FakeDns::new()
            .with_txt("example.com", &["v=spf1 ptr: -all"])
            .with_ptr("192.0.2.5", &["mail.example.com."])
            .with_a("mail.example.com", &["192.0.2.5"]);
        let result = block(spf::check_async(
            &dns,
            "192.0.2.5".parse().unwrap(),
            "example.com",
        ));
        assert_eq!(result.verdict, SpfVerdict::PermError);
    }

    /// Issue #162 S3: a reverse name outside the mechanism's domain can never
    /// match, so it must not trigger a forward-confirmation lookup — the old
    /// order spent all ten lookups on names that were then discarded.
    #[test]
    fn spf_ptr_outside_target_names_trigger_no_forward_lookups() {
        let dns = RecordingDns::new("v=spf1 ptr:example.net -all")
            .with_ptr("192.0.2.5", &["mail.attacker.example.", "other.example."])
            .with_a("mail.attacker.example", "192.0.2.5")
            .with_a("other.example", "192.0.2.5");
        let result = block(spf::check_async(
            &dns,
            "192.0.2.5".parse().unwrap(),
            "example.com",
        ));
        assert_eq!(result.verdict, SpfVerdict::Fail);
        assert!(
            dns.a_calls().is_empty(),
            "names outside the target must not be forward-confirmed, got {:?}",
            dns.a_calls()
        );
    }
}
