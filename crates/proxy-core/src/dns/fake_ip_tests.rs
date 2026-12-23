use super::*;
use crate::dns::wire::{
    QCLASS_IN, QTYPE_MX, QTYPE_TXT, decode_domain_name, dns_response_rcode, encode_domain_name,
};

#[tokio::test]
async fn fake_ip_allocates_deterministic_ip_and_restores_domain() {
    let engine = FakeIpDnsEngine::new(&DnsConfig::default()).unwrap();

    let q1 = build_dns_query(0x42, "api.github.com", QTYPE_A);
    let r1 = engine.handle_dns_packet(&q1).await.unwrap();
    let ips = extract_ip_answers(&r1).unwrap();
    assert_eq!(ips.len(), 1);
    let DnsAnswerData::A(fake_ip) = ips[0] else {
        panic!("expected IPv4 answer");
    };
    assert!(engine.is_fake_ip(IpAddr::V4(fake_ip)));
    assert_eq!(fake_ip, Ipv4Addr::new(198, 18, 0, 2));

    // AAAA query returns empty NOERROR so Happy-Eyeballs picks IPv4 Fake-IP immediately
    let q_aaaa = build_dns_query(0x43, "api.github.com", QTYPE_AAAA);
    let r_aaaa = engine.handle_dns_packet(&q_aaaa).await.unwrap();
    assert!(extract_ip_answers(&r_aaaa).unwrap().is_empty());

    // Reverse restore_target converts 198.18.0.2:443 -> api.github.com:443
    let raw_target = TargetAddr::new_ip(IpAddr::V4(fake_ip), 443);
    let (restored, orig_v4) = engine.restore_target(&raw_target);
    assert_eq!(orig_v4, Some(fake_ip));
    assert_eq!(restored.to_string(), "api.github.com:443");

    // Unmapped Fake-IP detection
    let unmapped = TargetAddr::new_ip(IpAddr::V4(Ipv4Addr::new(198, 18, 9, 9)), 443);
    assert!(engine.is_unmapped_fake_ip(&unmapped));
    assert!(!engine.is_unmapped_fake_ip(&raw_target));

    // Bypass filter check (*.lan, localhost)
    assert!(engine.should_bypass_fake_ip("router.lan"));
    assert!(engine.should_bypass_fake_ip("www.msftconnecttest.com"));
    assert!(!engine.should_bypass_fake_ip("openai.com"));
}

#[tokio::test]
async fn fake_ip_handles_ptr_and_forwards_txt_mx_upstream() {
    let upstream_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = upstream_sock.local_addr().unwrap();

    let upstream_task = tokio::spawn(async move {
        let mut buf = [0u8; 512];
        for _ in 0..2 {
            let (n, peer) = upstream_sock.recv_from(&mut buf).await.unwrap();
            let req = &buf[..n];
            let parsed = DnsQueryPacket::parse(req).unwrap();
            let resp = match parsed.question.qtype {
                QTYPE_TXT => parsed.build_response(
                    req,
                    0,
                    120,
                    &[DnsAnswerData::Txt("v=spf1 -all".to_string())],
                ),
                QTYPE_MX => {
                    let mut mx_rdata = BytesMut::new();
                    mx_rdata.put_u16(10);
                    encode_domain_name("mx1.example.com", &mut mx_rdata);

                    let mut out = BytesMut::new();
                    out.put_u16(parsed.id);
                    out.put_u16(0x8180);
                    out.put_u16(1);
                    out.put_u16(1);
                    out.put_u16(0);
                    out.put_u16(0);
                    out.put_slice(&req[12..parsed.question.end_offset]);
                    out.put_u16(0xC00C);
                    out.put_u16(QTYPE_MX);
                    out.put_u16(QCLASS_IN);
                    out.put_u32(120);
                    out.put_u16(mx_rdata.len() as u16);
                    out.put_slice(&mx_rdata);
                    out.to_vec()
                }
                other => panic!("unexpected upstream qtype {other}"),
            };
            upstream_sock.send_to(&resp, peer).await.unwrap();
        }
    });

    let cfg = DnsConfig {
        nameserver: vec![upstream_addr.to_string()],
        fallback: Vec::new(),
        ..DnsConfig::default()
    };
    let engine = FakeIpDnsEngine::new(&cfg).unwrap();

    // 1. A query allocates Fake-IP 198.18.0.2 and increments fake_ip_hits -> 1
    let q_a = build_dns_query(0x1001, "mail.example.com", QTYPE_A);
    let r_a = engine.handle_dns_packet(&q_a).await.unwrap();
    assert_eq!(
        extract_ip_answers(&r_a).unwrap(),
        vec![DnsAnswerData::A(Ipv4Addr::new(198, 18, 0, 2))]
    );
    assert_eq!(engine.fake_ip_hits.load(Ordering::Relaxed), 1);

    // 2. PTR query for 2.0.18.198.in-addr.arpa resolves locally to mail.example.com -> hits = 2
    let q_ptr = build_dns_query(0x1002, "2.0.18.198.in-addr.arpa", QTYPE_PTR);
    let r_ptr = engine.handle_dns_packet(&q_ptr).await.unwrap();
    let ptr_q = DnsQueryPacket::parse(&r_ptr).unwrap();
    assert_eq!(u16::from_be_bytes([r_ptr[6], r_ptr[7]]), 1); // ANCOUNT == 1
    let rdata_offset = ptr_q.question.end_offset + 12; // 2B ptr + 2B type + 2B class + 4B ttl + 2B rdlen
    let (ptr_target, _) = decode_domain_name(&r_ptr, rdata_offset).unwrap();
    assert_eq!(ptr_target, "mail.example.com");
    assert_eq!(engine.fake_ip_hits.load(Ordering::Relaxed), 2);

    // 3. TXT and MX queries are NOT swallowed as empty NOERROR by Fake-IP and forward upstream
    let q_txt = build_dns_query(0x1003, "mail.example.com", QTYPE_TXT);
    let r_txt = engine.handle_dns_packet(&q_txt).await.unwrap();
    assert_eq!(u16::from_be_bytes([r_txt[6], r_txt[7]]), 1);
    assert_eq!(engine.fake_ip_hits.load(Ordering::Relaxed), 2);

    let q_mx = build_dns_query(0x1004, "mail.example.com", QTYPE_MX);
    let r_mx = engine.handle_dns_packet(&q_mx).await.unwrap();
    assert_eq!(u16::from_be_bytes([r_mx[6], r_mx[7]]), 1);
    assert_eq!(engine.fake_ip_hits.load(Ordering::Relaxed), 2);

    upstream_task.await.unwrap();
}

#[test]
fn fake_ip_pool_eviction_keeps_bidirectional_maps_consistent() {
    let net: Ipv4Net = "198.18.0.0/29".parse().unwrap();
    let mut pool = PoolInner::new(net, 64);
    for i in 0..20 {
        let domain = format!("host-{i}.example.com");
        let (ip, newly_inserted) = pool.get_or_assign(&domain);
        assert!(newly_inserted);
        assert_eq!(pool.get_or_assign(&domain), (ip, false));
        assert_eq!(pool.lookup_domain(ip).as_deref(), Some(domain.as_str()));
        assert_eq!(pool.lookup_ip(&domain), Some(ip));
    }
    assert_eq!(pool.domain_to_ip.len(), pool.ip_to_domain.len());
    for (domain, &ip) in &pool.domain_to_ip {
        assert_eq!(pool.ip_to_domain.peek(&ip), Some(domain));
    }
}

#[tokio::test]
async fn resolve_direct_ips_caches_nxdomain_without_falling_back_to_real_ips() {
    let direct_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let direct_addr = direct_sock.local_addr().unwrap();
    let real_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let real_addr = real_sock.local_addr().unwrap();

    let direct_hits = Arc::new(AtomicU64::new(0));
    let real_hits = Arc::new(AtomicU64::new(0));

    let direct_hits_bg = Arc::clone(&direct_hits);
    let direct_task = tokio::spawn(async move {
        let mut buf = [0u8; 512];
        while let Ok((n, peer)) = direct_sock.recv_from(&mut buf).await {
            direct_hits_bg.fetch_add(1, Ordering::Relaxed);
            let req = &buf[..n];
            let parsed = DnsQueryPacket::parse(req).unwrap();
            let resp = parsed.build_response(req, 3, 30, &[]);
            let _ = direct_sock.send_to(&resp, peer).await;
        }
    });

    let real_hits_bg = Arc::clone(&real_hits);
    let real_task = tokio::spawn(async move {
        let mut buf = [0u8; 512];
        while let Ok((n, peer)) = real_sock.recv_from(&mut buf).await {
            real_hits_bg.fetch_add(1, Ordering::Relaxed);
            let req = &buf[..n];
            let parsed = DnsQueryPacket::parse(req).unwrap();
            let resp = parsed.build_response(
                req,
                0,
                60,
                &[DnsAnswerData::A(Ipv4Addr::new(198, 51, 100, 42))],
            );
            let _ = real_sock.send_to(&resp, peer).await;
        }
    });

    let cfg = DnsConfig {
        ipv6: false,
        direct_nameserver: vec![direct_addr.to_string()],
        nameserver: vec![real_addr.to_string()],
        fallback: Vec::new(),
        ..DnsConfig::default()
    };
    let engine = FakeIpDnsEngine::new(&cfg).unwrap();

    let err1 = engine
        .resolve_direct_ips("missing-cn.example.test")
        .await
        .unwrap_err()
        .to_string();
    assert!(err1.contains("NXDOMAIN"), "unexpected error: {err1}");
    assert_eq!(direct_hits.load(Ordering::Relaxed), 1);
    assert_eq!(
        real_hits.load(Ordering::Relaxed),
        0,
        "authoritative NXDOMAIN from direct-nameserver must not leak to nameserver"
    );

    // Second lookup must hit direct_ip_cache without re-querying direct_sock or real_sock
    let err2 = engine
        .resolve_direct_ips("missing-cn.example.test")
        .await
        .unwrap_err()
        .to_string();
    assert!(err2.contains("NXDOMAIN"), "unexpected cached error: {err2}");
    assert_eq!(direct_hits.load(Ordering::Relaxed), 1);
    assert_eq!(real_hits.load(Ordering::Relaxed), 0);
    let snap = engine.telemetry_snapshot();
    assert_eq!(snap.resolver_cache_hits, 1);
    assert_eq!(snap.cache_hits, 0);

    direct_task.abort();
    real_task.abort();
}

#[tokio::test]
async fn fake_ip_short_circuits_cached_nxdomain_and_assigns_fake_ip_otherwise() {
    let nx_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let nx_addr = nx_sock.local_addr().unwrap();

    let nx_task = tokio::spawn(async move {
        let mut buf = [0u8; 512];
        while let Ok((n, peer)) = nx_sock.recv_from(&mut buf).await {
            let req = &buf[..n];
            let parsed = DnsQueryPacket::parse(req).unwrap();
            let resp = parsed.build_response(req, 3, 30, &[]);
            let _ = nx_sock.send_to(&resp, peer).await;
        }
    });

    let mut policy = HashMap::new();
    policy.insert(
        "+.real-nx.example.test".to_string(),
        vec![nx_addr.to_string()],
    );
    let cfg = DnsConfig {
        ipv6: false,
        direct_nameserver: vec![nx_addr.to_string()],
        nameserver: vec![nx_addr.to_string()],
        nameserver_policy: policy,
        fallback: Vec::new(),
        ..DnsConfig::default()
    };
    let engine = FakeIpDnsEngine::new(&cfg).unwrap();

    // Populate direct_ip_cache and real_ip_cache with active NXDOMAIN entries
    assert!(
        engine
            .resolve_direct_ips("dead1.example.test")
            .await
            .is_err()
    );
    assert!(
        engine
            .resolve_real_ips("sub.real-nx.example.test")
            .await
            .is_err()
    );

    // Fake-IP DNS packet handler must return RCODE=3 (NXDOMAIN) for both cached NXDOMAINs
    let q_dead1 = build_dns_query(0x2001, "dead1.example.test", QTYPE_A);
    let r_dead1 = engine.handle_dns_packet(&q_dead1).await.unwrap();
    assert_eq!(dns_response_rcode(&r_dead1).unwrap(), 3);
    assert!(extract_ip_answers(&r_dead1).unwrap().is_empty());

    let q_dead2 = build_dns_query(0x2002, "sub.real-nx.example.test", QTYPE_A);
    let r_dead2 = engine.handle_dns_packet(&q_dead2).await.unwrap();
    assert_eq!(dns_response_rcode(&r_dead2).unwrap(), 3);

    // Normal domain without cached NXDOMAIN still receives a Fake-IP
    let q_ok = build_dns_query(0x2003, "healthy.example.test", QTYPE_A);
    let r_ok = engine.handle_dns_packet(&q_ok).await.unwrap();
    assert_eq!(dns_response_rcode(&r_ok).unwrap(), 0);
    let answers = extract_ip_answers(&r_ok).unwrap();
    assert_eq!(
        answers,
        vec![DnsAnswerData::A(Ipv4Addr::new(198, 18, 0, 2))]
    );

    let snap = engine.telemetry_snapshot();
    assert_eq!(snap.nxdomain_hits, 2);

    // Also verify proxy server DNS error string scrubs sensitive proxy hostname
    let proxy_err = engine
        .resolve_proxy_server_ips("secret-node.real-nx.example.test")
        .await
        .unwrap_err()
        .to_string();
    assert!(!proxy_err.contains("secret-node.real-nx.example.test"));

    nx_task.abort();
}

#[test]
fn save_and_load_from_path_round_trips_fake_ip_mappings_across_restart() {
    let persist_path = std::env::temp_dir().join(format!(
        "rust-clash-fakeip-persist-{:032x}.json",
        rand::random::<u128>()
    ));

    let engine1 = FakeIpDnsEngine::new(&DnsConfig::default()).unwrap();
    let ip_a = engine1.assign_fake_ip("alpha.example.com");
    let ip_b = engine1.assign_fake_ip("beta.example.com");
    let ip_c = engine1.assign_fake_ip("gamma.example.com");
    // Touch alpha so MRU order is: alpha, gamma, beta
    assert_eq!(engine1.assign_fake_ip("alpha.example.com"), ip_a);

    let saved = engine1.save_to_path(&persist_path).unwrap();
    assert_eq!(saved, 3);

    let engine2 = FakeIpDnsEngine::new(&DnsConfig::default()).unwrap();
    let loaded = engine2.load_from_path(&persist_path);
    assert_eq!(loaded, 3);

    // MRU order preserved immediately on load (alpha is first in snapshot before lookups mutate recency)
    let snap = engine2.entries_snapshot();
    assert_eq!(snap.len(), 3);
    assert_eq!(snap[0].domain, "alpha.example.com");
    assert_eq!(snap[1].domain, "gamma.example.com");
    assert_eq!(snap[2].domain, "beta.example.com");

    assert_eq!(engine2.lookup_ip("alpha.example.com"), Some(ip_a));
    assert_eq!(engine2.lookup_ip("beta.example.com"), Some(ip_b));
    assert_eq!(engine2.lookup_ip("gamma.example.com"), Some(ip_c));
    assert_eq!(
        engine2.lookup_domain(IpAddr::V4(ip_b)).as_deref(),
        Some("beta.example.com")
    );

    // Subsequent new assignment advances cursor past restored IPs without collision
    let ip_d = engine2.assign_fake_ip("delta.example.com");
    assert_ne!(ip_d, ip_a);
    assert_ne!(ip_d, ip_b);
    assert_ne!(ip_d, ip_c);
    assert_eq!(engine2.assign_fake_ip("alpha.example.com"), ip_a);

    let _ = std::fs::remove_file(&persist_path);
}

fn build_negative_response_with_optional_soa(
    req: &[u8],
    rcode: u8,
    soa_ttl: Option<u32>,
) -> Vec<u8> {
    let parsed = DnsQueryPacket::parse(req).unwrap();
    let Some(ttl) = soa_ttl else {
        return parsed.build_response(req, rcode, 0, &[]);
    };
    let mut rdata = BytesMut::new();
    encode_domain_name("ns1.example.test", &mut rdata);
    encode_domain_name("hostmaster.example.test", &mut rdata);
    rdata.put_u32(1);
    rdata.put_u32(3600);
    rdata.put_u32(600);
    rdata.put_u32(86_400);
    rdata.put_u32(ttl);

    let mut out = BytesMut::new();
    out.put_u16(parsed.id);
    out.put_u16(0x8180 | u16::from(rcode & 0x0F));
    out.put_u16(1); // QDCOUNT
    out.put_u16(0); // ANCOUNT
    out.put_u16(1); // NSCOUNT
    out.put_u16(0); // ARCOUNT
    out.put_slice(&req[12..parsed.question.end_offset]);
    encode_domain_name("example.test", &mut out);
    out.put_u16(6); // TYPE = SOA
    out.put_u16(QCLASS_IN);
    out.put_u32(ttl);
    out.put_u16(rdata.len() as u16);
    out.put_slice(&rdata);
    out.to_vec()
}

#[tokio::test]
async fn negative_cache_ttl_distinguishes_nxdomain_from_nodata() {
    let upstream_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = upstream_sock.local_addr().unwrap();

    let upstream_task = tokio::spawn(async move {
        let mut buf = [0u8; 512];
        while let Ok((n, peer)) = upstream_sock.recv_from(&mut buf).await {
            let req = &buf[..n];
            let parsed = DnsQueryPacket::parse(req).unwrap();
            let qname = parsed.question.name.to_ascii_lowercase();
            let resp = match qname.as_str() {
                "nx-no-soa.example.test" => build_negative_response_with_optional_soa(req, 3, None),
                "nx-soa-900.example.test" => {
                    build_negative_response_with_optional_soa(req, 3, Some(900))
                }
                "nx-soa-10.example.test" => {
                    build_negative_response_with_optional_soa(req, 3, Some(10))
                }
                "nx-soa-120.example.test" => {
                    build_negative_response_with_optional_soa(req, 3, Some(120))
                }
                "nodata-no-soa.example.test" => {
                    build_negative_response_with_optional_soa(req, 0, None)
                }
                "nodata-soa-900.example.test" => {
                    build_negative_response_with_optional_soa(req, 0, Some(900))
                }
                other => panic!("unexpected query domain {other}"),
            };
            let _ = upstream_sock.send_to(&resp, peer).await;
        }
    });

    let cfg = DnsConfig {
        ipv6: false,
        direct_nameserver: vec![upstream_addr.to_string()],
        nameserver: vec![upstream_addr.to_string()],
        fallback: Vec::new(),
        ..DnsConfig::default()
    };
    let engine = FakeIpDnsEngine::new(&cfg).unwrap();

    let assert_neg_ttl = |cache: &Mutex<LruCache<String, CachedIpResolution>>,
                          domain: &str,
                          before: Instant,
                          after: Instant,
                          expected_secs: u64,
                          expected_nx: bool| {
        let entry = cache
            .lock()
            .peek(domain)
            .cloned()
            .unwrap_or_else(|| panic!("missing negative cache entry for {domain}"));
        match entry {
            CachedIpResolution::Negative {
                expires_at,
                nxdomain,
                ..
            } => {
                assert_eq!(nxdomain, expected_nx, "nxdomain mismatch for {domain}");
                let dur = Duration::from_secs(expected_secs);
                assert!(
                    expires_at >= before + dur && expires_at <= after + dur,
                    "expected {expected_secs}s negative TTL for {domain}, got {:?}",
                    expires_at.saturating_duration_since(before)
                );
            }
            other => panic!("expected Negative cache entry for {domain}, got {other:?}"),
        }
    };

    // 1. NXDOMAIN without SOA -> caches for 180s (DEFAULT_NXDOMAIN_TTL_SECS)
    let before = Instant::now();
    assert!(
        engine
            .resolve_real_ips("nx-no-soa.example.test")
            .await
            .is_err()
    );
    let after = Instant::now();
    assert_neg_ttl(
        &engine.real_ip_cache,
        "nx-no-soa.example.test",
        before,
        after,
        180,
        true,
    );

    // 2. NXDOMAIN with SOA TTL 900s -> clamped to 600s (MAX_NXDOMAIN_TTL_SECS)
    let before = Instant::now();
    assert!(
        engine
            .resolve_direct_ips("nx-soa-900.example.test")
            .await
            .is_err()
    );
    let after = Instant::now();
    assert_neg_ttl(
        &engine.direct_ip_cache,
        "nx-soa-900.example.test",
        before,
        after,
        600,
        true,
    );

    // 3a. NXDOMAIN with ultra-short SOA TTL 10s (e.g. telemetry/SDK retry domains)
    //     -> clamped up to 60s (MIN_NXDOMAIN_TTL_SECS) to suppress upstream NXDOMAIN storms
    let before = Instant::now();
    assert!(
        engine
            .resolve_direct_ips("nx-soa-10.example.test")
            .await
            .is_err()
    );
    let after = Instant::now();
    assert_neg_ttl(
        &engine.direct_ip_cache,
        "nx-soa-10.example.test",
        before,
        after,
        60,
        true,
    );

    // 3b. NXDOMAIN with SOA TTL 120s -> honors 120s SOA TTL within [60, 600]
    let before = Instant::now();
    assert!(
        engine
            .resolve_real_ips("nx-soa-120.example.test")
            .await
            .is_err()
    );
    let after = Instant::now();
    assert_neg_ttl(
        &engine.real_ip_cache,
        "nx-soa-120.example.test",
        before,
        after,
        120,
        true,
    );

    // 4. RCODE=0 empty NODATA without SOA -> caches for 5s, capped <= 60s
    let before = Instant::now();
    assert!(
        engine
            .resolve_real_ips("nodata-no-soa.example.test")
            .await
            .is_err()
    );
    let after = Instant::now();
    assert_neg_ttl(
        &engine.real_ip_cache,
        "nodata-no-soa.example.test",
        before,
        after,
        5,
        false,
    );

    // 5. RCODE=0 empty NODATA with SOA TTL 900s -> capped at 60s (MAX_NEGATIVE_TTL_SECS)
    let before = Instant::now();
    assert!(
        engine
            .resolve_direct_ips("nodata-soa-900.example.test")
            .await
            .is_err()
    );
    let after = Instant::now();
    assert_neg_ttl(
        &engine.direct_ip_cache,
        "nodata-soa-900.example.test",
        before,
        after,
        60,
        false,
    );

    // 6. Wire packet_cache in normal mode also honors 60s..600s NXDOMAIN vs 5s..60s NODATA
    let normal_cfg = DnsConfig {
        enhanced_mode: "normal".to_string(),
        ..cfg
    };
    let normal_engine = FakeIpDnsEngine::new(&normal_cfg).unwrap();
    for (domain, expected_secs) in [
        ("nx-no-soa.example.test", 180u64),
        ("nx-soa-10.example.test", 60u64),
        ("nx-soa-900.example.test", 600u64),
        ("nodata-soa-900.example.test", 60u64),
    ] {
        let q = build_dns_query(0x3100, domain, QTYPE_A);
        let before = Instant::now();
        let _ = normal_engine.handle_dns_packet(&q).await.unwrap();
        let after = Instant::now();
        let cached = normal_engine
            .packet_cache
            .lock()
            .peek(&(domain.to_string(), QTYPE_A, crate::dns::wire::QCLASS_IN))
            .cloned()
            .unwrap_or_else(|| panic!("missing packet_cache entry for {domain}"));
        let dur = Duration::from_secs(expected_secs);
        assert!(
            cached.expires_at >= before + dur && cached.expires_at <= after + dur,
            "expected {expected_secs}s packet_cache TTL for {domain}, got {:?}",
            cached.expires_at.saturating_duration_since(before)
        );
    }

    upstream_task.abort();
}

#[tokio::test]
async fn resolver_cache_hits_stays_separate_from_client_packet_cache_hits() {
    let upstream_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = upstream_sock.local_addr().unwrap();

    let upstream_task = tokio::spawn(async move {
        let mut buf = [0u8; 512];
        while let Ok((n, peer)) = upstream_sock.recv_from(&mut buf).await {
            let req = &buf[..n];
            let parsed = DnsQueryPacket::parse(req).unwrap();
            let resp = parsed.build_response(
                req,
                0,
                60,
                &[DnsAnswerData::A(Ipv4Addr::new(203, 0, 113, 10))],
            );
            let _ = upstream_sock.send_to(&resp, peer).await;
        }
    });

    let cfg = DnsConfig {
        ipv6: false,
        direct_nameserver: vec![upstream_addr.to_string()],
        nameserver: vec![upstream_addr.to_string()],
        proxy_server_nameserver: vec![upstream_addr.to_string()],
        fallback: Vec::new(),
        ..DnsConfig::default()
    };
    let engine = FakeIpDnsEngine::new(&cfg).unwrap();

    assert_eq!(
        engine
            .resolve_real_ips("real.example.test")
            .await
            .unwrap()
            .len(),
        1
    );
    assert_eq!(
        engine
            .resolve_real_ips("real.example.test")
            .await
            .unwrap()
            .len(),
        1
    );
    assert_eq!(
        engine
            .resolve_direct_ips("direct.example.test")
            .await
            .unwrap()
            .len(),
        1
    );
    assert_eq!(
        engine
            .resolve_direct_ips("direct.example.test")
            .await
            .unwrap()
            .len(),
        1
    );
    assert_eq!(
        engine
            .resolve_proxy_server_ips("proxy-node.example.test")
            .await
            .unwrap()
            .len(),
        1
    );
    assert_eq!(
        engine
            .resolve_proxy_server_ips("proxy-node.example.test")
            .await
            .unwrap()
            .len(),
        1
    );

    let snap_after_resolvers = engine.telemetry_snapshot();
    assert_eq!(snap_after_resolvers.total_queries, 0);
    assert_eq!(snap_after_resolvers.cache_hits, 0);
    assert_eq!(snap_after_resolvers.resolver_cache_hits, 3);

    // Client DNS packet query increments total_queries and cache_hits without touching resolver_cache_hits
    let q_local = build_dns_query(0x4100, "localhost", QTYPE_A);
    let _ = engine.handle_dns_packet(&q_local).await.unwrap();
    let snap_after_pkt = engine.telemetry_snapshot();
    assert_eq!(snap_after_pkt.total_queries, 1);
    assert_eq!(snap_after_pkt.cache_hits, 1);
    assert_eq!(snap_after_pkt.resolver_cache_hits, 3);

    upstream_task.abort();
}

#[tokio::test]
async fn fake_ip_dirty_tracking_transitions_across_assign_save_load_and_hot_reload() {
    let persist_path = std::env::temp_dir().join(format!(
        "rust-clash-fakeip-dirty-{:032x}.json",
        rand::random::<u128>()
    ));

    let engine1 = FakeIpDnsEngine::new(&DnsConfig::default()).unwrap();
    assert!(!engine1.has_unpersisted_entries());

    let notify = engine1.assignment_notify();
    let ip_a = engine1.assign_fake_ip("a.example.com");
    assert!(engine1.has_unpersisted_entries());
    tokio::time::timeout(Duration::from_millis(100), notify.notified())
        .await
        .expect("first Fake-IP assignment must notify background persistence");

    let rev_after_first = engine1.dirty_revision.load(Ordering::Acquire);
    assert_eq!(rev_after_first, 1);

    // Repeat lookup/assignment for an already mapped domain must not bump dirty_revision or notify
    assert_eq!(engine1.assign_fake_ip("a.example.com"), ip_a);
    assert_eq!(
        engine1.dirty_revision.load(Ordering::Acquire),
        rev_after_first
    );
    assert!(
        tokio::time::timeout(Duration::from_millis(10), notify.notified())
            .await
            .is_err()
    );

    // Saving marks persisted_revision == dirty_revision -> has_unpersisted_entries() becomes false
    assert_eq!(engine1.save_to_path(&persist_path).unwrap(), 1);
    assert!(!engine1.has_unpersisted_entries());

    // Loading into a fresh engine keeps has_unpersisted_entries() == false
    let engine2 = FakeIpDnsEngine::new(&DnsConfig::default()).unwrap();
    assert_eq!(engine2.load_from_path(&persist_path), 1);
    assert!(!engine2.has_unpersisted_entries());
    assert_eq!(engine2.assign_fake_ip("a.example.com"), ip_a);
    assert!(!engine2.has_unpersisted_entries());

    // Assigning a new domain marks engine2 dirty, and hot-reloading into engine3 preserves dirty status
    let _ip_b = engine2.assign_fake_ip("b.example.com");
    assert!(engine2.has_unpersisted_entries());

    let engine3 = FakeIpDnsEngine::new(&DnsConfig::default()).unwrap();
    engine3.import_entries_from(&engine2);
    assert!(engine3.has_unpersisted_entries());

    let _ = std::fs::remove_file(&persist_path);
}

#[test]
fn ipv4_only_underlying_network_uses_single_stack_a_fast_path_and_suppresses_bypass_aaaa() {
    let _ipv6_guard = crate::platform::socket_protect::lock_ipv6_reachability_for_test();
    crate::platform::socket_protect::set_os_underlying_ipv6_available(Some(false));

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let upstream_sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let upstream_addr = upstream_sock.local_addr().unwrap();
        let a_queries = Arc::new(AtomicU64::new(0));
        let aaaa_queries = Arc::new(AtomicU64::new(0));

        let sock_bg = Arc::clone(&upstream_sock);
        let a_bg = Arc::clone(&a_queries);
        let aaaa_bg = Arc::clone(&aaaa_queries);
        let upstream_task = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            while let Ok((n, peer)) = sock_bg.recv_from(&mut buf).await {
                let req = buf[..n].to_vec();
                let parsed = DnsQueryPacket::parse(&req).unwrap();
                match parsed.question.qtype {
                    QTYPE_A => {
                        a_bg.fetch_add(1, Ordering::Relaxed);
                        let resp = parsed.build_response(
                            &req,
                            0,
                            60,
                            &[DnsAnswerData::A(Ipv4Addr::new(203, 0, 113, 88))],
                        );
                        let _ = sock_bg.send_to(&resp, peer).await;
                    }
                    QTYPE_AAAA => {
                        aaaa_bg.fetch_add(1, Ordering::Relaxed);
                        let sock_slow = Arc::clone(&sock_bg);
                        tokio::spawn(async move {
                            tokio::time::sleep(Duration::from_millis(1200)).await;
                            let resp = parsed.build_response(
                                &req,
                                0,
                                60,
                                &[DnsAnswerData::Aaaa("2409:8c1e:75b0::88".parse().unwrap())],
                            );
                            let _ = sock_slow.send_to(&resp, peer).await;
                        });
                    }
                    _ => {
                        let resp = parsed.build_response(&req, 0, 60, &[]);
                        let _ = sock_bg.send_to(&resp, peer).await;
                    }
                }
            }
        });

        let mut filters = DnsConfig::default().fake_ip_filter;
        filters.push("+.cn".to_string());
        let cfg = DnsConfig {
            ipv6: true,
            fake_ip_filter: filters,
            direct_nameserver: vec![upstream_addr.to_string()],
            nameserver: vec![upstream_addr.to_string()],
            proxy_server_nameserver: vec![upstream_addr.to_string()],
            fallback: Vec::new(),
            ..DnsConfig::default()
        };
        let engine = FakeIpDnsEngine::new(&cfg).unwrap();

        // 1. Direct, proxy-server, and real-IP resolvers send ONLY QTYPE_A (0 QTYPE_AAAA) without stalling
        let t0 = Instant::now();
        let direct_ips = engine.resolve_direct_ips("ws.xiaoheihe.cn").await.unwrap();
        assert!(
            t0.elapsed() < Duration::from_millis(500),
            "resolve_direct_ips stalled on IPv4-only network: {:?}",
            t0.elapsed()
        );
        assert_eq!(direct_ips, vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 88))]);
        assert_eq!(a_queries.load(Ordering::Relaxed), 1);
        assert_eq!(aaaa_queries.load(Ordering::Relaxed), 0);

        let t1 = Instant::now();
        let proxy_ips = engine
            .resolve_proxy_server_ips("hk01.node.example.test")
            .await
            .unwrap();
        assert!(t1.elapsed() < Duration::from_millis(500));
        assert_eq!(proxy_ips, vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 88))]);
        assert_eq!(a_queries.load(Ordering::Relaxed), 2);
        assert_eq!(aaaa_queries.load(Ordering::Relaxed), 0);

        let real_ips = engine.resolve_real_ips("geo.example.test").await.unwrap();
        assert_eq!(real_ips, vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 88))]);
        assert_eq!(a_queries.load(Ordering::Relaxed), 3);
        assert_eq!(aaaa_queries.load(Ordering::Relaxed), 0);

        // Empty direct_nameserver delegation into resolve_real_ips_inner also stays single-stack QTYPE_A
        let delegated_cfg = DnsConfig {
            ipv6: true,
            direct_nameserver: Vec::new(),
            nameserver: vec![upstream_addr.to_string()],
            fallback: Vec::new(),
            ..DnsConfig::default()
        };
        let delegated_engine = FakeIpDnsEngine::new(&delegated_cfg).unwrap();
        let delegated_ips = delegated_engine
            .resolve_direct_ips("delegated.cn")
            .await
            .unwrap();
        assert_eq!(
            delegated_ips,
            vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 88))]
        );
        assert_eq!(a_queries.load(Ordering::Relaxed), 4);
        assert_eq!(aaaa_queries.load(Ordering::Relaxed), 0);

        // Pre-existing dual-stack positive cache entry filters out unreachable IPv6 when !want_ipv6
        engine.direct_ip_cache.lock().put(
            "dual-cached.cn".to_string(),
            CachedIpResolution::new_positive(
                60,
                vec![
                    IpAddr::V4(Ipv4Addr::new(203, 0, 113, 88)),
                    IpAddr::V6("2409:8c1e:75b0::88".parse().unwrap()),
                ],
            ),
        );
        let cached_ips = engine.resolve_direct_ips("dual-cached.cn").await.unwrap();
        assert_eq!(cached_ips, vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 88))]);
        assert_eq!(a_queries.load(Ordering::Relaxed), 4);

        // 2. Client AAAA query for fake-ip-filter bypassed domain is suppressed locally (NOERROR, 0 upstream queries)
        let q_bypass_aaaa = build_dns_query(0x5101, "ws.xiaoheihe.cn", QTYPE_AAAA);
        let r_bypass_aaaa = engine.handle_dns_packet(&q_bypass_aaaa).await.unwrap();
        assert_eq!(dns_response_rcode(&r_bypass_aaaa).unwrap(), 0);
        assert!(extract_ip_answers(&r_bypass_aaaa).unwrap().is_empty());
        assert_eq!(engine.telemetry_snapshot().suppressed_queries, 1);
        assert_eq!(a_queries.load(Ordering::Relaxed), 4);
        assert_eq!(aaaa_queries.load(Ordering::Relaxed), 0);

        // Bypassed QTYPE_A still resolves real IPv4 upstream normally
        let q_bypass_a = build_dns_query(0x5102, "ws.xiaoheihe.cn", QTYPE_A);
        let r_bypass_a = engine.handle_dns_packet(&q_bypass_a).await.unwrap();
        assert_eq!(
            extract_ip_answers(&r_bypass_a).unwrap(),
            vec![DnsAnswerData::A(Ipv4Addr::new(203, 0, 113, 88))]
        );
        assert_eq!(a_queries.load(Ordering::Relaxed), 5);
        assert_eq!(aaaa_queries.load(Ordering::Relaxed), 0);

        // Non-bypassed proxied domain still receives normal Fake-IP synthesis without incrementing suppressed_queries
        let q_proxy_a = build_dns_query(0x5103, "www.google.com", QTYPE_A);
        let r_proxy_a = engine.handle_dns_packet(&q_proxy_a).await.unwrap();
        assert_eq!(
            extract_ip_answers(&r_proxy_a).unwrap(),
            vec![DnsAnswerData::A(Ipv4Addr::new(198, 18, 0, 2))]
        );
        let q_proxy_aaaa = build_dns_query(0x5104, "www.google.com", QTYPE_AAAA);
        let r_proxy_aaaa = engine.handle_dns_packet(&q_proxy_aaaa).await.unwrap();
        assert_eq!(dns_response_rcode(&r_proxy_aaaa).unwrap(), 0);
        assert!(extract_ip_answers(&r_proxy_aaaa).unwrap().is_empty());

        let snap = engine.telemetry_snapshot();
        assert_eq!(snap.fake_ip_hits, 2);
        assert_eq!(snap.suppressed_queries, 1);
        assert_eq!(a_queries.load(Ordering::Relaxed), 5);
        assert_eq!(aaaa_queries.load(Ordering::Relaxed), 0);

        upstream_task.abort();
    });
}

#[tokio::test]
async fn servfail_negative_cache_suppresses_immediate_retry_storms() {
    use std::sync::atomic::AtomicUsize;

    let upstream_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = upstream_sock.local_addr().unwrap();
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_srv = Arc::clone(&hits);

    let srv_task = tokio::spawn(async move {
        let mut buf = [0u8; 512];
        while let Ok((n, peer)) = upstream_sock.recv_from(&mut buf).await {
            hits_srv.fetch_add(1, Ordering::Relaxed);
            if let Ok(qp) = DnsQueryPacket::parse(&buf[..n]) {
                let resp = qp.build_response(&buf[..n], 2, 0, &[]);
                let _ = upstream_sock.send_to(&resp, peer).await;
            }
        }
    });

    let cfg = DnsConfig {
        enable: true,
        ipv6: false,
        enhanced_mode: "normal".to_string(),
        default_nameserver: vec![upstream_addr.to_string()],
        nameserver: vec![format!("udp://{upstream_addr}")],
        direct_nameserver: vec![format!("udp://{upstream_addr}")],
        ..DnsConfig::default()
    };
    let engine = FakeIpDnsEngine::new(&cfg).unwrap();

    // First lookup hits upstream and caches SERVFAIL negative entry briefly
    assert!(
        engine
            .resolve_direct_ips("broken-upstream.example")
            .await
            .is_err()
    );
    let first_hits = hits.load(Ordering::Relaxed);
    assert!(first_hits >= 1);

    // Immediate burst of retries hits the negative cache instead of hammering upstream
    for _ in 0..5 {
        assert!(
            engine
                .resolve_direct_ips("broken-upstream.example")
                .await
                .is_err()
        );
    }
    assert_eq!(hits.load(Ordering::Relaxed), first_hits);

    // Explicit flush_cache clears the negative cache immediately
    engine.flush_cache();
    assert!(
        engine
            .resolve_direct_ips("broken-upstream.example")
            .await
            .is_err()
    );
    assert!(hits.load(Ordering::Relaxed) > first_hits);

    srv_task.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_save_to_path_never_corrupts_state_or_leaks_temp_files() {
    let test_dir = std::env::temp_dir().join(format!(
        "rustclash_fakeip_save_race_{}_{}",
        std::process::id(),
        current_epoch_ms()
    ));
    std::fs::create_dir_all(&test_dir).unwrap();
    let cache_path = test_dir.join("fake_ip_state.json");

    let engine = Arc::new(FakeIpDnsEngine::new(&DnsConfig::default()).unwrap());

    // Phase 1: Interleave concurrent Fake-IP allocations with 12 concurrent blocking save_to_path callers
    let mut alloc_handles = Vec::new();
    for i in 0..120usize {
        let eng = Arc::clone(&engine);
        alloc_handles.push(tokio::spawn(async move {
            let q = build_dns_query(i as u16, &format!("host-{i}.concurrent.example"), QTYPE_A);
            eng.handle_dns_packet(&q).await.unwrap();
        }));
    }

    let barrier = Arc::new(std::sync::Barrier::new(12));
    let mut save_handles = Vec::new();
    for _ in 0..12 {
        let eng = Arc::clone(&engine);
        let p = cache_path.clone();
        let b = Arc::clone(&barrier);
        save_handles.push(tokio::task::spawn_blocking(move || {
            b.wait();
            for _ in 0..20 {
                eng.save_to_path(&p).unwrap();
            }
        }));
    }

    for h in alloc_handles {
        h.await.unwrap();
    }
    for h in save_handles {
        h.await.unwrap();
    }

    // Phase 2: All 120 entries are now in the pool; hammer save_to_path concurrently from two engines sharing the path
    let engine2 = Arc::new(FakeIpDnsEngine::new(&DnsConfig::default()).unwrap());
    engine2.import_entries_from(&engine);
    let barrier2 = Arc::new(std::sync::Barrier::new(8));
    let mut save_handles2 = Vec::new();
    for idx in 0..8 {
        let eng = if idx % 2 == 0 {
            Arc::clone(&engine)
        } else {
            Arc::clone(&engine2)
        };
        let p = cache_path.clone();
        let b = Arc::clone(&barrier2);
        save_handles2.push(tokio::task::spawn_blocking(move || {
            b.wait();
            for _ in 0..15 {
                assert_eq!(eng.save_to_path(&p).unwrap(), 120);
            }
        }));
    }
    for h in save_handles2 {
        h.await.unwrap();
    }

    let restored = FakeIpDnsEngine::new(&DnsConfig::default()).unwrap();
    assert_eq!(restored.load_from_path(&cache_path), 120);

    // Phase 3: Rename failure (target path is an existing directory) MUST clean up its unique .tmp file
    let dir_target = test_dir.join("cannot_overwrite_dir.json");
    std::fs::create_dir_all(&dir_target).unwrap();
    assert!(engine.save_to_path(&dir_target).is_err());

    let leftover_tmps: Vec<_> = std::fs::read_dir(&test_dir)
        .unwrap()
        .filter_map(|e| e.ok())
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|name| name.contains(".tmp."))
        .collect();
    assert!(
        leftover_tmps.is_empty(),
        "leftover temp files found: {leftover_tmps:?}"
    );

    let _ = std::fs::remove_dir_all(&test_dir);
}

#[tokio::test]
async fn handle_dns_packet_resolves_subdomain_localhost_and_short_circuits_invalid_or_null() {
    // Point nameserver to an unroutable port that never answers so any upstream leak fails/stalls
    let dead_udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let dead_addr = dead_udp.local_addr().unwrap();
    let cfg = DnsConfig {
        ipv6: true,
        nameserver: vec![dead_addr.to_string()],
        fallback: Vec::new(),
        ..Default::default()
    };

    let engine = FakeIpDnsEngine::new(&cfg).unwrap();

    // 1. `tauri.localhost` resolves locally to 127.0.0.1 / ::1 without upstream traffic
    let q_local_a = build_dns_query(0x4101, "tauri.localhost", QTYPE_A);
    let resp_local_a = engine.handle_dns_packet(&q_local_a).await.unwrap();
    let meta_local_a = crate::dns::wire::extract_dns_response_meta(&resp_local_a).unwrap();
    assert_eq!(meta_local_a.rcode, 0);
    assert_eq!(
        meta_local_a.answers,
        vec![DnsAnswerData::A(Ipv4Addr::LOCALHOST)]
    );

    let q_local_aaaa = build_dns_query(0x4102, "api.localhost", QTYPE_AAAA);
    let resp_local_aaaa = engine.handle_dns_packet(&q_local_aaaa).await.unwrap();
    let meta_local_aaaa = crate::dns::wire::extract_dns_response_meta(&resp_local_aaaa).unwrap();
    assert_eq!(meta_local_aaaa.rcode, 0);
    assert_eq!(
        meta_local_aaaa.answers,
        vec![DnsAnswerData::Aaaa(Ipv6Addr::LOCALHOST)]
    );

    // 2. `"null"`, `"undefined"`, and `"*.invalid"` immediately return local NXDOMAIN (rcode=3)
    //    with zero Fake-IP allocations and zero upstream queries.
    for (idx, bad_host) in ["null", "undefined", "invalid", "sub-blocked.invalid"]
        .into_iter()
        .enumerate()
    {
        let q = build_dns_query(0x4200 + idx as u16, bad_host, QTYPE_A);
        let resp = engine.handle_dns_packet(&q).await.unwrap();
        let meta = crate::dns::wire::extract_dns_response_meta(&resp).unwrap();
        assert_eq!(meta.rcode, 3, "expected NXDOMAIN for {bad_host}");
        assert!(meta.answers.is_empty());
    }

    let snap = engine.telemetry_snapshot();
    assert_eq!(snap.active_fake_ip_entries, 0);
    assert_eq!(snap.upstream_queries, 0);
    assert_eq!(snap.nxdomain_hits, 4);
}

#[tokio::test]
async fn stale_if_error_serves_expired_positive_on_transient_failure_but_never_overrides_nxdomain_or_flush()
 {
    use std::sync::atomic::AtomicU8;

    // Mode 0 = NOERROR (203.0.113.77), 2 = SERVFAIL, 3 = NXDOMAIN
    let mode = Arc::new(AtomicU8::new(0));
    let mode_srv = Arc::clone(&mode);
    let upstream_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = upstream_sock.local_addr().unwrap();

    let srv_task = tokio::spawn(async move {
        let mut buf = [0u8; 512];
        while let Ok((n, peer)) = upstream_sock.recv_from(&mut buf).await {
            if let Ok(qp) = DnsQueryPacket::parse(&buf[..n]) {
                let cur = mode_srv.load(Ordering::Relaxed);
                let resp = if cur == 0 {
                    qp.build_response(
                        &buf[..n],
                        0,
                        5,
                        &[DnsAnswerData::A(Ipv4Addr::new(203, 0, 113, 77))],
                    )
                } else {
                    qp.build_response(&buf[..n], cur, 30, &[])
                };
                let _ = upstream_sock.send_to(&resp, peer).await;
            }
        }
    });

    let cfg = DnsConfig {
        enable: true,
        ipv6: false,
        enhanced_mode: "fake-ip".to_string(),
        default_nameserver: vec![upstream_addr.to_string()],
        nameserver: vec![format!("udp://{upstream_addr}")],
        direct_nameserver: vec![format!("udp://{upstream_addr}")],
        ..DnsConfig::default()
    };
    let engine = FakeIpDnsEngine::new(&cfg).unwrap();

    // 1. Seed positive cache via normal resolution
    let initial = engine
        .resolve_direct_ips("t2.xiaohongshu.com")
        .await
        .unwrap();
    assert_eq!(initial, vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 77))]);

    // Expire normal TTL while keeping `stale_until` valid (simulating 30s CDN TTL expiring 10s before a 5G stall)
    {
        let mut guard = engine.direct_ip_cache.lock();
        if let Some(CachedIpResolution::Positive { expires_at, .. }) =
            guard.get_mut("t2.xiaohongshu.com")
        {
            *expires_at = Instant::now() - Duration::from_secs(1);
        }
    }

    // 2. Transient upstream failure (SERVFAIL / radio stall) MUST serve the recent positive IP via RFC 8767 stale-if-error
    mode.store(2, Ordering::Relaxed);
    let stale_served = engine
        .resolve_direct_ips("t2.xiaohongshu.com")
        .await
        .expect("stale-if-error should serve recent positive IP on transient failure");
    assert_eq!(
        stale_served,
        vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 77))]
    );

    // 3. Authoritative NXDOMAIN MUST NOT serve stale — it must evict positive cache and return NXDOMAIN
    {
        let mut guard = engine.direct_ip_cache.lock();
        if let Some(CachedIpResolution::Positive { expires_at, .. }) =
            guard.get_mut("t2.xiaohongshu.com")
        {
            *expires_at = Instant::now() - Duration::from_secs(1);
        }
    }
    mode.store(3, Ordering::Relaxed);
    let nx_err = engine
        .resolve_direct_ips("t2.xiaohongshu.com")
        .await
        .expect_err("NXDOMAIN must never serve stale positive IPs");
    assert!(
        nx_err.to_string().contains("NXDOMAIN"),
        "unexpected error: {nx_err}"
    );

    // 4. `flush_cache()` (network handoff) clears stale entries so old carrier IPs are never served
    mode.store(0, Ordering::Relaxed);
    engine.flush_cache();
    let reseeded = engine
        .resolve_direct_ips("wetype.weixin.qq.com")
        .await
        .unwrap();
    assert_eq!(reseeded, vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 77))]);
    engine.flush_cache();
    mode.store(2, Ordering::Relaxed);
    assert!(
        engine
            .resolve_direct_ips("wetype.weixin.qq.com")
            .await
            .is_err()
    );

    srv_task.abort();
}

#[tokio::test]
async fn singleflight_followers_receive_identical_error_without_double_dns_error_prefix() {
    let upstream_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = upstream_sock.local_addr().unwrap();

    let srv_task = tokio::spawn(async move {
        let mut buf = [0u8; 512];
        while let Ok((n, peer)) = upstream_sock.recv_from(&mut buf).await {
            let req = buf[..n].to_vec();
            if let Ok(qp) = DnsQueryPacket::parse(&req) {
                tokio::time::sleep(Duration::from_millis(80)).await;
                let resp = qp.build_response(&req, 2, 0, &[]);
                let _ = upstream_sock.send_to(&resp, peer).await;
            }
        }
    });

    let cfg = DnsConfig {
        enable: true,
        ipv6: false,
        enhanced_mode: "fake-ip".to_string(),
        default_nameserver: vec![upstream_addr.to_string()],
        nameserver: vec![format!("udp://{upstream_addr}")],
        direct_nameserver: vec![format!("udp://{upstream_addr}")],
        ..DnsConfig::default()
    };
    let engine = Arc::new(FakeIpDnsEngine::new(&cfg).unwrap());

    let mut tasks = Vec::new();
    for _ in 0..4 {
        let eng = Arc::clone(&engine);
        tasks.push(tokio::spawn(async move {
            eng.resolve_direct_ips("singleflight-fail.example")
                .await
                .expect_err("expected failure")
                .to_string()
        }));
    }

    let mut errs = Vec::new();
    for t in tasks {
        errs.push(t.await.unwrap());
    }
    let first = &errs[0];
    assert!(
        !first.contains("DNS error: DNS error:"),
        "unexpected double prefix: {first}"
    );
    for e in &errs[1..] {
        assert_eq!(
            e, first,
            "singleflight follower error diverged from leader error"
        );
    }

    srv_task.abort();
}

#[tokio::test]
async fn fake_ip_mode_transient_failure_cache_paces_tight_retry_loops() {
    let upstream_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = upstream_sock.local_addr().unwrap();

    let srv_task = tokio::spawn(async move {
        let mut buf = [0u8; 512];
        while let Ok((n, peer)) = upstream_sock.recv_from(&mut buf).await {
            if let Ok(qp) = DnsQueryPacket::parse(&buf[..n]) {
                let resp = qp.build_response(&buf[..n], 2, 0, &[]);
                let _ = upstream_sock.send_to(&resp, peer).await;
            }
        }
    });

    let cfg = DnsConfig {
        enable: true,
        ipv6: false,
        enhanced_mode: "fake-ip".to_string(),
        default_nameserver: vec![upstream_addr.to_string()],
        nameserver: vec![format!("udp://{upstream_addr}")],
        direct_nameserver: vec![format!("udp://{upstream_addr}")],
        ..DnsConfig::default()
    };
    let engine = FakeIpDnsEngine::new(&cfg).unwrap();

    // Cold-cache transient failure populates TransientFailure entry
    assert!(
        engine
            .resolve_direct_ips("cold-offline.example")
            .await
            .is_err()
    );

    // Immediate retry in fake-ip mode must be paced rather than spinning in 0ms
    let t0 = Instant::now();
    assert!(
        engine
            .resolve_direct_ips("cold-offline.example")
            .await
            .is_err()
    );
    assert!(
        t0.elapsed() >= Duration::from_millis(50),
        "expected Fake-IP TransientFailure pacing, got {:?}",
        t0.elapsed()
    );

    srv_task.abort();
}

#[test]
fn recover_unmapped_fake_ip_preserves_existing_and_validates_inputs() {
    let engine = FakeIpDnsEngine::new(&DnsConfig::default()).unwrap();
    let active_ip = engine.assign_fake_ip("primary.example.com");

    // Never overwrite an already-mapped Fake-IP
    assert!(!engine.recover_unmapped_fake_ip(active_ip, "hijack.example.com"));
    assert_eq!(
        engine.lookup_domain(IpAddr::V4(active_ip)).as_deref(),
        Some("primary.example.com")
    );

    // Reject reserved TUN addresses (.0, .1), outside-range IPs, and invalid hostnames
    assert!(!engine.recover_unmapped_fake_ip(Ipv4Addr::new(198, 18, 0, 1), "bad.example.com"));
    assert!(!engine.recover_unmapped_fake_ip(Ipv4Addr::new(8, 8, 8, 8), "bad.example.com"));
    let stale_ip = Ipv4Addr::new(198, 18, 9, 55);
    assert!(!engine.recover_unmapped_fake_ip(stale_ip, "198.18.1.2"));
    assert!(!engine.recover_unmapped_fake_ip(stale_ip, "localhost"));

    // Recovering a stale Fake-IP aliases the domain in ip_to_domain while keeping primary IP
    assert!(engine.recover_unmapped_fake_ip(stale_ip, "Primary.Example.COM."));
    assert_eq!(
        engine.lookup_domain(IpAddr::V4(stale_ip)).as_deref(),
        Some("primary.example.com")
    );
    assert_eq!(engine.lookup_ip("primary.example.com"), Some(active_ip));
    assert!(engine.has_unpersisted_entries());
}

#[tokio::test]
async fn cname_only_chasing_ttl_zero_bypass_tc_failover_and_https_suppression() {
    use crate::dns::wire::{QCLASS_IN, QTYPE_CNAME, QTYPE_TXT, encode_domain_name};
    use bytes::{BufMut, BytesMut};

    // Primary upstream returns unrecovered TC=1 on UDP (and no TCP listener) for `tc.example.test`,
    // CNAME-only `alias.example.test -> hop2.example.test -> final.example.test`,
    // TTL=0 for `zero-ttl.example.test`, and TXT TTL=600 for `spf.example.test`.
    let bad_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let bad_addr = bad_udp.local_addr().unwrap();
    let good_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let good_addr = good_udp.local_addr().unwrap();

    let bad_task = tokio::spawn(async move {
        let mut buf = [0u8; 512];
        while let Ok((n, peer)) = bad_udp.recv_from(&mut buf).await {
            if let Ok(qp) = DnsQueryPacket::parse(&buf[..n])
                && qp.question.name == "tc.example.test"
            {
                let tc = crate::dns::wire::build_truncated_dns_header(&buf[..n], &qp);
                let _ = bad_udp.send_to(&tc, peer).await;
            }
        }
    });

    let zero_ttl_hits = Arc::new(AtomicU64::new(0));
    let zero_ttl_bg = Arc::clone(&zero_ttl_hits);
    let good_task = tokio::spawn(async move {
        let mut buf = [0u8; 512];
        while let Ok((n, peer)) = good_udp.recv_from(&mut buf).await {
            let req = &buf[..n];
            let Ok(qp) = DnsQueryPacket::parse(req) else {
                continue;
            };
            match (qp.question.name.as_str(), qp.question.qtype) {
                ("tc.example.test", QTYPE_A) => {
                    let resp = qp.build_response(
                        req,
                        0,
                        120,
                        &[DnsAnswerData::A(Ipv4Addr::new(198, 51, 100, 77))],
                    );
                    let _ = good_udp.send_to(&resp, peer).await;
                }
                ("alias.example.test", QTYPE_A) => {
                    let mut pkt = BytesMut::new();
                    pkt.put_u16(qp.id);
                    pkt.put_u16(0x8180);
                    pkt.put_u16(1);
                    pkt.put_u16(1);
                    pkt.put_u16(0);
                    pkt.put_u16(0);
                    pkt.put_slice(&req[12..qp.question.end_offset]);
                    encode_domain_name("alias.example.test", &mut pkt);
                    pkt.put_u16(QTYPE_CNAME);
                    pkt.put_u16(QCLASS_IN);
                    pkt.put_u32(120);
                    let mut rdata = BytesMut::new();
                    encode_domain_name("final.example.test", &mut rdata);
                    pkt.put_u16(rdata.len() as u16);
                    pkt.put_slice(&rdata);
                    let _ = good_udp.send_to(&pkt, peer).await;
                }
                ("final.example.test", QTYPE_A) => {
                    let resp = qp.build_response(
                        req,
                        0,
                        90,
                        &[DnsAnswerData::A(Ipv4Addr::new(203, 0, 113, 200))],
                    );
                    let _ = good_udp.send_to(&resp, peer).await;
                }
                ("zero-ttl.example.test", QTYPE_A) => {
                    let c = zero_ttl_bg.fetch_add(1, Ordering::Relaxed);
                    let resp = qp.build_response(
                        req,
                        0,
                        0,
                        &[DnsAnswerData::A(Ipv4Addr::new(203, 0, 113, (10 + c) as u8))],
                    );
                    let _ = good_udp.send_to(&resp, peer).await;
                }
                ("spf.example.test", QTYPE_TXT) => {
                    let mut pkt = BytesMut::new();
                    pkt.put_u16(qp.id);
                    pkt.put_u16(0x8180);
                    pkt.put_u16(1);
                    pkt.put_u16(1);
                    pkt.put_u16(0);
                    pkt.put_u16(0);
                    pkt.put_slice(&req[12..qp.question.end_offset]);
                    encode_domain_name("spf.example.test", &mut pkt);
                    pkt.put_u16(QTYPE_TXT);
                    pkt.put_u16(QCLASS_IN);
                    pkt.put_u32(600);
                    let txt = [8u8, b'v', b'=', b's', b'p', b'f', b'1', b' ', b'~'];
                    pkt.put_u16(txt.len() as u16);
                    pkt.put_slice(&txt);
                    let _ = good_udp.send_to(&pkt, peer).await;
                }
                _ => {
                    let resp = qp.build_response(req, 0, 60, &[]);
                    let _ = good_udp.send_to(&resp, peer).await;
                }
            }
        }
    });

    let cfg = DnsConfig {
        ipv6: false,
        nameserver: vec![bad_addr.to_string(), good_addr.to_string()],
        direct_nameserver: vec![good_addr.to_string()],
        fallback: Vec::new(),
        ..DnsConfig::default()
    };
    let engine = FakeIpDnsEngine::new(&cfg).unwrap();

    // 1. Unrecovered TC=1 on `bad_addr` fails over cleanly to `good_addr`
    let tc_ips = engine.resolve_real_ips("tc.example.test").await.unwrap();
    assert_eq!(tc_ips, vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 77))]);

    // 2. CNAME-only response chases target (`alias.example.test -> final.example.test`)
    let cname_ips = engine
        .resolve_direct_ips("alias.example.test")
        .await
        .unwrap();
    assert_eq!(cname_ips, vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 200))]);

    // 3. TTL=0 response is NOT stored in positive cache (second call hits upstream again)
    let z1 = engine
        .resolve_direct_ips("zero-ttl.example.test")
        .await
        .unwrap();
    let z2 = engine
        .resolve_direct_ips("zero-ttl.example.test")
        .await
        .unwrap();
    assert_eq!(z1, vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10))]);
    assert_eq!(z2, vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 11))]);
    assert_eq!(zero_ttl_hits.load(Ordering::Relaxed), 2);

    // 4. QTYPE_HTTPS & QTYPE_SVCB are suppressed when `ipv6 == false`
    let q_https = build_dns_query(0x7001, "www.cloudflare.com", QTYPE_HTTPS);
    let r_https = engine.handle_dns_packet(&q_https).await.unwrap();
    assert_eq!(dns_response_rcode(&r_https).unwrap(), 0);
    assert_eq!(extract_dns_response_meta(&r_https).unwrap().ancount, 0);
    assert_eq!(engine.telemetry_snapshot().suppressed_queries, 1);

    // 5. QTYPE_TXT positive caching uses positive TTL (~600s, not negative <=60s) and preserves DNS-0x20 casing on hit
    let q_txt1 = build_dns_query(0x7010, "spf.example.test", QTYPE_TXT);
    let before = Instant::now();
    let _ = engine.handle_dns_packet(&q_txt1).await.unwrap();
    let cached_txt = engine
        .packet_cache
        .lock()
        .peek(&("spf.example.test".to_string(), QTYPE_TXT, QCLASS_IN))
        .cloned()
        .expect("TXT response must be cached");
    assert!(
        cached_txt.expires_at.saturating_duration_since(before) >= Duration::from_secs(500),
        "TXT positive response should use positive TTL, not 60s negative TTL"
    );

    let q_txt_0x20 = build_dns_query(0x7011, "SpF.ExAmPlE.TeSt", QTYPE_TXT);
    let r_txt_0x20 = engine.handle_dns_packet(&q_txt_0x20).await.unwrap();
    assert_eq!(u16::from_be_bytes([r_txt_0x20[0], r_txt_0x20[1]]), 0x7011);
    assert_eq!(&r_txt_0x20[12..30], &q_txt_0x20[12..30]);

    bad_task.abort();
    good_task.abort();
}

#[test]
fn wall_clock_dns_cache_expiry_and_stale_if_error_window_across_suspend() {
    let cache: Mutex<LruCache<String, CachedIpResolution>> =
        Mutex::new(LruCache::new(NonZeroUsize::new(16).unwrap()));
    let mono_now = Instant::now();
    let base_wall = 1_700_000_000_000u64;
    let expected_ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 99));

    cache.lock().put(
        "cdn.example.cn".to_string(),
        CachedIpResolution::Positive {
            expires_at: mono_now + Duration::from_secs(60),
            expires_wall_ms: base_wall + 60_000,
            stale_until: mono_now + Duration::from_secs(60 + STALE_IF_ERROR_MAX_AGE_SECS),
            stale_until_wall_ms: base_wall + (60 + STALE_IF_ERROR_MAX_AGE_SECS) * 1_000,
            ips: vec![expected_ip],
        },
    );

    // 1. Fresh before 60s wall-clock
    let hit = FakeIpDnsEngine::lookup_cached_ips_with_pace_at(
        &cache,
        "cdn.example.cn",
        false,
        false,
        false,
        mono_now,
        base_wall + 30_000,
    )
    .0;
    assert_eq!(hit.unwrap().unwrap(), vec![expected_ip]);

    // 2. Monotonic clock froze during 5-minute Android suspend (`mono_now`), wall-clock +300s:
    // normal positive lookup MUST treat entry as expired so fresh CDN IPs are fetched!
    let expired = FakeIpDnsEngine::lookup_cached_ips_with_pace_at(
        &cache,
        "cdn.example.cn",
        false,
        false,
        false,
        mono_now,
        base_wall + 300_000,
    )
    .0;
    assert!(expired.is_none());

    // 3. Within the 30m RFC 8767 `stale-if-error` wall-clock window (+300s < 1860s), transient
    // cellular wake-up error still rescues the cached IP with a 15s grace TTL.
    let rescued = FakeIpDnsEngine::try_serve_stale_on_error_at(
        &cache,
        "cdn.example.cn",
        false,
        false,
        mono_now,
        base_wall + 300_000,
    );
    assert_eq!(rescued, Some(vec![expected_ip]));

    // 4. Past the 30m wall-clock window (+2000s > 1860s), `stale-if-error` also refuses the entry.
    let too_stale = FakeIpDnsEngine::try_serve_stale_on_error_at(
        &cache,
        "cdn.example.cn",
        false,
        false,
        mono_now,
        base_wall + 2_000_000,
    );
    assert!(too_stale.is_none());
}

#[tokio::test]
async fn four_upstream_slice_hedges_fallback_pair_when_third_upstream_stalls() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    // Upstreams 1 & 2: UDP servers returning SERVFAIL immediately (simulating failed/rejected port-53 pair)
    let udp1 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let udp2 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr1 = udp1.local_addr().unwrap();
    let addr2 = udp2.local_addr().unwrap();
    let spawn_servfail_udp = |sock: UdpSocket| {
        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            while let Ok((n, peer)) = sock.recv_from(&mut buf).await {
                if let Ok(qp) = DnsQueryPacket::parse(&buf[..n]) {
                    let resp = qp.build_response(&buf[..n], 2, 0, &[]);
                    let _ = sock.send_to(&resp, peer).await;
                }
            }
        })
    };
    let u1_task = spawn_servfail_udp(udp1);
    let u2_task = spawn_servfail_udp(udp2);

    // Upstream 3: stalled TCP DNS server (accepts TCP, never replies -> would stall 3s without hedging)
    let tcp_stalled = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr3 = tcp_stalled.local_addr().unwrap();
    let u3_task = tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((stream, _)) = tcp_stalled.accept().await {
            held.push(stream);
        }
    });

    // Upstream 4: healthy TCP DNS server answering immediately
    let tcp_good = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr4 = tcp_good.local_addr().unwrap();
    let u4_task = tokio::spawn(async move {
        while let Ok((mut stream, _)) = tcp_good.accept().await {
            let Ok(len) = stream.read_u16().await else {
                continue;
            };
            let mut qbuf = vec![0u8; len as usize];
            if stream.read_exact(&mut qbuf).await.is_err() {
                continue;
            }
            let qp = DnsQueryPacket::parse(&qbuf).unwrap();
            let wire = qp.build_response(
                &qbuf,
                0,
                60,
                &[DnsAnswerData::A(Ipv4Addr::new(203, 0, 113, 44))],
            );
            let _ = stream.write_u16(wire.len() as u16).await;
            let _ = stream.write_all(&wire).await;
            let _ = stream.flush().await;
        }
    });

    let cfg = DnsConfig {
        enable: true,
        enhanced_mode: "fake-ip".to_string(),
        direct_nameserver: vec![
            addr1.to_string(),
            addr2.to_string(),
            format!("tcp://{addr3}"),
            format!("tcp://{addr4}"),
        ],
        ..Default::default()
    };
    let engine = FakeIpDnsEngine::new(&cfg).unwrap();

    let t0 = Instant::now();
    let ips = engine
        .resolve_direct_ips("hedged-fallback.cn")
        .await
        .expect("4th upstream should win via 350ms second-pair hedge");
    let elapsed = t0.elapsed();

    assert_eq!(ips, vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 44))]);
    assert!(
        elapsed >= Duration::from_millis(300) && elapsed < Duration::from_millis(1500),
        "expected ~350ms hedged fallback recovery instead of 3s stall, got {elapsed:?}"
    );

    u1_task.abort();
    u2_task.abort();
    u3_task.abort();
    u4_task.abort();
}

#[tokio::test]
async fn dead_udp_upstreams_enter_cooldown_and_bypass_waterfall_for_subsequent_queries() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    // Two TCP upstreams that immediately reset/refuse (simulating dead primary transports)
    // followed by a fast healthy TCP DNS server.
    let l1 = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dead1 = l1.local_addr().unwrap();
    drop(l1); // closed port -> immediate ConnectionRefused Io error

    let l2 = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dead2 = l2.local_addr().unwrap();
    drop(l2);

    let good_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let good_addr = good_listener.local_addr().unwrap();
    let good_hits = Arc::new(AtomicU64::new(0));
    let good_hits_bg = Arc::clone(&good_hits);
    let good_task = tokio::spawn(async move {
        while let Ok((mut stream, _)) = good_listener.accept().await {
            good_hits_bg.fetch_add(1, Ordering::SeqCst);
            let Ok(len) = stream.read_u16().await else {
                continue;
            };
            let mut qbuf = vec![0u8; len as usize];
            if stream.read_exact(&mut qbuf).await.is_err() {
                continue;
            }
            let Ok(parsed) = DnsQueryPacket::parse(&qbuf) else {
                continue;
            };
            let wire = parsed.build_response(
                &qbuf,
                0,
                60,
                &[DnsAnswerData::A(Ipv4Addr::new(198, 51, 100, 88))],
            );
            let _ = stream.write_u16(wire.len() as u16).await;
            let _ = stream.write_all(&wire).await;
            let _ = stream.flush().await;
        }
    });

    let cfg = DnsConfig {
        enable: true,
        enhanced_mode: "fake-ip".to_string(),
        direct_nameserver: vec![
            format!("tcp://{dead1}"),
            format!("tcp://{dead2}"),
            format!("tcp://{good_addr}"),
        ],
        ..Default::default()
    };
    let engine = FakeIpDnsEngine::new(&cfg).unwrap();

    // First two distinct domain lookups observe 2 consecutive failures on dead1 & dead2 -> enter 30s cooldown
    assert_eq!(
        engine.resolve_direct_ips("wake1.cn").await.unwrap(),
        vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 88))]
    );
    assert_eq!(
        engine.resolve_direct_ips("wake2.cn").await.unwrap(),
        vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 88))]
    );

    let now_m = Instant::now();
    let now_w = current_epoch_ms();
    let parsed_dead1 = DnsUpstream::parse(&format!("tcp://{dead1}")).unwrap();
    let parsed_dead2 = DnsUpstream::parse(&format!("tcp://{dead2}")).unwrap();
    assert!(
        engine
            .upstream_health
            .get(&parsed_dead1)
            .is_some_and(|s| s.is_cooled_down(now_m, now_w))
    );
    assert!(
        engine
            .upstream_health
            .get(&parsed_dead2)
            .is_some_and(|s| s.is_cooled_down(now_m, now_w))
    );

    // 3rd lookup goes directly to `good_addr` in a few milliseconds
    let t0 = Instant::now();
    assert_eq!(
        engine.resolve_direct_ips("wake3.cn").await.unwrap(),
        vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 88))]
    );
    assert!(t0.elapsed() < Duration::from_millis(200));
    assert_eq!(good_hits.load(Ordering::SeqCst), 3);

    // Network handoff / cache flush resets upstream health cooldowns immediately
    engine.clear_local_caches();
    assert!(engine.upstream_health.is_empty());

    good_task.abort();
}

#[test]
fn doh_429_immediately_cools_down_upstream_without_waiting_for_second_failure() {
    let cfg = DnsConfig {
        enable: true,
        enhanced_mode: "fake-ip".to_string(),
        direct_nameserver: crate::config::default_smart_cn_direct_nameservers(),
        ..Default::default()
    };
    let engine = FakeIpDnsEngine::new(&cfg).unwrap();
    assert_eq!(engine.direct_upstreams.len(), 6);

    let doh_primary = DnsUpstream::parse("https://223.5.5.5/dns-query").unwrap();
    engine.record_upstream_outcome(
        &doh_primary,
        &Err(ProxyError::Dns(
            "DoH server returned HTTP status 429".into(),
        )),
        engine.current_cache_epoch(),
    );

    let now_m = Instant::now();
    let now_w = current_epoch_ms();
    assert!(
        engine
            .upstream_health
            .get(&doh_primary)
            .is_some_and(|s| s.is_cooled_down(now_m, now_w)),
        "first HTTP 429 must immediately place DoH upstream into 15s cooldown"
    );
    // After 15s wall-clock jump (e.g. across brief sleep), cooldown expires automatically
    assert!(
        !engine
            .upstream_health
            .get(&doh_primary)
            .unwrap()
            .is_cooled_down(now_m, now_w + UPSTREAM_429_COOLDOWN_MS)
    );
}

#[tokio::test]
async fn flush_cache_isolates_inflight_queries_and_blocks_stale_writeback_while_preserving_fake_ip()
{
    use std::sync::atomic::AtomicUsize;

    let upstream_sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let upstream_addr = upstream_sock.local_addr().unwrap();

    let direct_a_queries = Arc::new(AtomicUsize::new(0));
    let packet_queries = Arc::new(AtomicUsize::new(0));
    let (q1_arrived_tx, q1_arrived_rx) = tokio::sync::oneshot::channel();
    let (release_q1_tx, release_q1_rx) = tokio::sync::oneshot::channel();
    let (pkt1_arrived_tx, pkt1_arrived_rx) = tokio::sync::oneshot::channel();
    let (release_pkt1_tx, release_pkt1_rx) = tokio::sync::oneshot::channel();

    let q1_arrived_opt = Arc::new(Mutex::new(Some(q1_arrived_tx)));
    let release_q1_opt = Arc::new(tokio::sync::Mutex::new(Some(release_q1_rx)));
    let pkt1_arrived_opt = Arc::new(Mutex::new(Some(pkt1_arrived_tx)));
    let release_pkt1_opt = Arc::new(tokio::sync::Mutex::new(Some(release_pkt1_rx)));

    let srv_sock = Arc::clone(&upstream_sock);
    let direct_cnt = Arc::clone(&direct_a_queries);
    let pkt_cnt = Arc::clone(&packet_queries);
    let srv_task = tokio::spawn(async move {
        let mut buf = [0u8; 512];
        while let Ok((n, peer)) = srv_sock.recv_from(&mut buf).await {
            let req = buf[..n].to_vec();
            let parsed = DnsQueryPacket::parse(&req).unwrap();
            let sock_tx = Arc::clone(&srv_sock);
            let qname = parsed.question.name.to_ascii_lowercase();
            let qtype = parsed.question.qtype;

            if qname == "race.example.com" {
                if qtype == QTYPE_AAAA {
                    let empty = parsed.build_response(&req, 0, 120, &[]);
                    let _ = sock_tx.send_to(&empty, peer).await;
                    continue;
                }
                let seq = direct_cnt.fetch_add(1, Ordering::SeqCst);
                let arrived = Arc::clone(&q1_arrived_opt);
                let release = Arc::clone(&release_q1_opt);
                tokio::spawn(async move {
                    if seq == 0 {
                        if let Some(tx) = arrived.lock().take() {
                            let _ = tx.send(());
                        }
                        if let Some(rx) = release.lock().await.take() {
                            let _ = rx.await;
                        }
                        // Stale pre-switch network response (198.51.100.10) arriving AFTER flush_cache()
                        let stale_resp = parsed.build_response(
                            &req,
                            0,
                            300,
                            &[DnsAnswerData::A(Ipv4Addr::new(198, 51, 100, 10))],
                        );
                        let _ = sock_tx.send_to(&stale_resp, peer).await;
                    } else {
                        // Fresh post-switch network response (203.0.113.99)
                        let fresh_resp = parsed.build_response(
                            &req,
                            0,
                            300,
                            &[DnsAnswerData::A(Ipv4Addr::new(203, 0, 113, 99))],
                        );
                        let _ = sock_tx.send_to(&fresh_resp, peer).await;
                    }
                });
            } else if qname == "portal.lan" && qtype == QTYPE_A {
                let seq = pkt_cnt.fetch_add(1, Ordering::SeqCst);
                let arrived = Arc::clone(&pkt1_arrived_opt);
                let release = Arc::clone(&release_pkt1_opt);
                tokio::spawn(async move {
                    if seq == 0 {
                        if let Some(tx) = arrived.lock().take() {
                            let _ = tx.send(());
                        }
                        if let Some(rx) = release.lock().await.take() {
                            let _ = rx.await;
                        }
                        // Stale pre-switch NXDOMAIN (`rcode = 3`) arriving AFTER flush_cache()
                        let stale_nx = parsed.build_response(&req, 3, 120, &[]);
                        let _ = sock_tx.send_to(&stale_nx, peer).await;
                    } else {
                        // Fresh post-switch positive response (203.0.113.77)
                        let fresh_resp = parsed.build_response(
                            &req,
                            0,
                            300,
                            &[DnsAnswerData::A(Ipv4Addr::new(203, 0, 113, 77))],
                        );
                        let _ = sock_tx.send_to(&fresh_resp, peer).await;
                    }
                });
            }
        }
    });

    let cfg = DnsConfig {
        enable: true,
        ipv6: false,
        enhanced_mode: "fake-ip".to_string(),
        default_nameserver: vec![upstream_addr.to_string()],
        nameserver: vec![upstream_addr.to_string()],
        direct_nameserver: vec![upstream_addr.to_string()],
        fallback: Vec::new(),
        ..DnsConfig::default()
    };
    let engine = Arc::new(FakeIpDnsEngine::new(&cfg).unwrap());

    // Assign a Fake-IP before network switch; it MUST survive `flush_cache()`.
    let pre_switch_fip = engine.assign_fake_ip("race.example.com");

    // 1. Launch pre-switch `resolve_direct_ips("race.example.com")` and `handle_dns_packet("portal.lan")`
    //    (`*.lan` matches default `fake_ip_filter`, exercising `packet_cache` + `real_ip_cache`).
    let eng_q1 = Arc::clone(&engine);
    let pre_direct_task =
        tokio::spawn(async move { eng_q1.resolve_direct_ips("race.example.com").await });

    let eng_p1 = Arc::clone(&engine);
    let pre_pkt_task = tokio::spawn(async move {
        let wire = build_dns_query(0x6101, "portal.lan", QTYPE_A);
        eng_p1.handle_dns_packet(&wire).await
    });

    tokio::time::timeout(Duration::from_secs(2), q1_arrived_rx)
        .await
        .expect("pre-switch direct query must reach upstream")
        .unwrap();
    tokio::time::timeout(Duration::from_secs(2), pkt1_arrived_rx)
        .await
        .expect("pre-switch bypassed packet query must reach upstream")
        .unwrap();

    // 2. Simulate Wi-Fi -> 5G handover (`flush_cache()`) while both pre-switch queries are still in flight!
    engine.flush_cache();
    assert_eq!(
        engine.lookup_domain(IpAddr::V4(pre_switch_fip)).as_deref(),
        Some("race.example.com"),
        "Fake-IP <-> domain bidirectional mapping must remain intact across flush_cache()"
    );
    assert_eq!(engine.assign_fake_ip("race.example.com"), pre_switch_fip);

    // 3. Post-switch queries for the SAME domains MUST NOT piggyback on the stalled pre-switch
    //    `InflightLookupGuard` and must resolve fresh 5G answers immediately.
    let post_direct = tokio::time::timeout(
        Duration::from_secs(2),
        engine.resolve_direct_ips("race.example.com"),
    )
    .await
    .expect("post-switch query must not wait on stalled pre-switch inflight lookup")
    .unwrap();
    assert_eq!(
        post_direct,
        vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 99))]
    );
    assert_eq!(direct_a_queries.load(Ordering::SeqCst), 2);

    let post_pkt_wire = build_dns_query(0x6102, "portal.lan", QTYPE_A);
    let post_pkt_resp = tokio::time::timeout(
        Duration::from_secs(2),
        engine.handle_dns_packet(&post_pkt_wire),
    )
    .await
    .expect("post-switch bypassed DNS packet must resolve immediately")
    .unwrap();
    assert_eq!(dns_response_rcode(&post_pkt_resp).unwrap(), 0);
    assert_eq!(
        extract_ip_answers(&post_pkt_resp).unwrap(),
        vec![DnsAnswerData::A(Ipv4Addr::new(203, 0, 113, 77))]
    );
    assert_eq!(packet_queries.load(Ordering::SeqCst), 2);

    // 4. Release the delayed pre-switch responses (`198.51.100.10` and `NXDOMAIN`) and verify
    //    they CANNOT overwrite or poison the post-switch caches!
    let _ = release_q1_tx.send(());
    let _ = release_pkt1_tx.send(());
    let pre_direct_res = pre_direct_task.await.unwrap().unwrap();
    assert_eq!(
        pre_direct_res,
        vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10))]
    );
    let pre_pkt_res = pre_pkt_task.await.unwrap().unwrap();
    assert_eq!(dns_response_rcode(&pre_pkt_res).unwrap(), 3);

    // Subsequent lookups hit the post-switch cache (no extra upstream queries, fresh IPs preserved!)
    let cached_direct = engine.resolve_direct_ips("race.example.com").await.unwrap();
    assert_eq!(
        cached_direct,
        vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 99))],
        "late pre-switch response must not overwrite post-switch direct_ip_cache"
    );
    assert_eq!(direct_a_queries.load(Ordering::SeqCst), 2);

    let cached_pkt_wire = build_dns_query(0x6103, "portal.lan", QTYPE_A);
    let cached_pkt_resp = engine.handle_dns_packet(&cached_pkt_wire).await.unwrap();
    assert_eq!(dns_response_rcode(&cached_pkt_resp).unwrap(), 0);
    assert_eq!(
        extract_ip_answers(&cached_pkt_resp).unwrap(),
        vec![DnsAnswerData::A(Ipv4Addr::new(203, 0, 113, 77))],
        "late pre-switch NXDOMAIN must not poison post-switch packet_cache"
    );
    assert_eq!(packet_queries.load(Ordering::SeqCst), 2);

    srv_task.abort();
}

#[tokio::test]
async fn system_and_dhcp_system_upstreams_resolve_policy_direct_and_refresh_on_flush() {
    use std::sync::atomic::AtomicUsize;

    // Spawn two mock physical/DHCP UDP DNS servers representing Network A (Wi-Fi) and Network B (Ethernet).
    let spawn_mock_dns = |ip_v4: Ipv4Addr| async move {
        let sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = sock.local_addr().unwrap();
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_c = Arc::clone(&hits);
        let task = tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            loop {
                let Ok((n, peer)) = sock.recv_from(&mut buf).await else {
                    break;
                };
                hits_c.fetch_add(1, Ordering::SeqCst);
                if let Ok(parsed) = DnsQueryPacket::parse(&buf[..n]) {
                    let ans = if parsed.question.qtype == QTYPE_A {
                        vec![DnsAnswerData::A(ip_v4)]
                    } else {
                        Vec::new()
                    };
                    let resp = parsed.build_response(&buf[..n], 0, 60, &ans);
                    let _ = sock.send_to(&resp, peer).await;
                }
            }
        });
        (addr, hits, task)
    };

    let (dns_net_a, hits_a, task_a) = spawn_mock_dns(Ipv4Addr::new(10, 20, 30, 1)).await;
    let (dns_net_b, hits_b, task_b) = spawn_mock_dns(Ipv4Addr::new(10, 20, 30, 2)).await;
    let (dns_public, hits_pub, task_pub) = spawn_mock_dns(Ipv4Addr::new(93, 184, 216, 34)).await;

    let yaml = format!(
        r#"
dns:
  enable: true
  enhanced-mode: fake-ip
  ipv6: false
  direct-nameserver: system
  direct-nameserver-follow-policy: true
  nameserver:
    - "{dns_public}"
  nameserver-policy:
    "+.bestechnic.com": system
    "+.lan": dhcp://system
    "+.local":
      - system
"#
    );
    let cfg = crate::config::ClashConfig::from_yaml_str(&yaml).unwrap();
    let engine = FakeIpDnsEngine::new(&cfg.dns).unwrap();

    let active_server = Arc::new(Mutex::new(dns_net_a));
    let active_clone = Arc::clone(&active_server);
    engine.set_system_dns_provider_for_test(move || vec![*active_clone.lock()]);

    // 1. `nameserver-policy` `+.bestechnic.com: system` and `+.lan: dhcp://system` hit Network A physical DNS.
    let bes_ips = engine.resolve_real_ips("erp.bestechnic.com").await.unwrap();
    assert_eq!(bes_ips, vec![IpAddr::V4(Ipv4Addr::new(10, 20, 30, 1))]);
    let lan_ips = engine.resolve_real_ips("nas.lan").await.unwrap();
    assert_eq!(lan_ips, vec![IpAddr::V4(Ipv4Addr::new(10, 20, 30, 1))]);
    let local_ips = engine.resolve_real_ips("printer.local").await.unwrap();
    assert_eq!(local_ips, vec![IpAddr::V4(Ipv4Addr::new(10, 20, 30, 1))]);
    assert_eq!(hits_a.load(Ordering::SeqCst), 3);
    assert_eq!(hits_pub.load(Ordering::SeqCst), 0);

    // 2. `direct-nameserver: system` (scalar form) also uses physical DNS for non-policy DIRECT domains.
    let direct_ips = engine
        .resolve_direct_ips("direct.example.org")
        .await
        .unwrap();
    assert_eq!(direct_ips, vec![IpAddr::V4(Ipv4Addr::new(10, 20, 30, 1))]);
    assert_eq!(hits_a.load(Ordering::SeqCst), 4);
    assert_eq!(hits_pub.load(Ordering::SeqCst), 0);

    // 3. Non-policy `resolve_real_ips` still uses public `nameserver`.
    let pub_ips = engine.resolve_real_ips("public.example.org").await.unwrap();
    assert_eq!(pub_ips, vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))]);
    assert_eq!(hits_pub.load(Ordering::SeqCst), 1);

    // 4. Simulate network switch to Network B + `flush_cache()` -> refreshes physical DNS server list!
    *active_server.lock() = dns_net_b;
    engine.flush_cache();

    let bes_after = engine.resolve_real_ips("erp.bestechnic.com").await.unwrap();
    assert_eq!(bes_after, vec![IpAddr::V4(Ipv4Addr::new(10, 20, 30, 2))]);
    assert_eq!(hits_b.load(Ordering::SeqCst), 1);

    task_a.abort();
    task_b.abort();
    task_pub.abort();
}

#[tokio::test]
async fn local_tcp_dns_server_breaks_cleanly_on_truncated_frame_eof_without_bogus_response() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let engine = Arc::new(FakeIpDnsEngine::new(&DnsConfig::default()).unwrap());
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let (tcp_addr, server_jh) = Arc::clone(&engine)
        .spawn_tcp_server("127.0.0.1:0", shutdown_rx)
        .await
        .unwrap();

    // Send a 2-byte length prefix claiming 50 bytes, followed by only 4 bytes and immediate FIN.
    // The server must treat `Ok(Err(UnexpectedEof))` from `timeout(..., read_exact)` as EOF
    // and close cleanly with zero response bytes (never feeding zero-padded garbage to handle_dns_packet).
    {
        let mut client = TcpStream::connect(tcp_addr).await.unwrap();
        let mut truncated = Vec::with_capacity(6);
        truncated.extend_from_slice(&50u16.to_be_bytes());
        truncated.extend_from_slice(&[0x12, 0x34, 0x01, 0x00]);
        client.write_all(&truncated).await.unwrap();
        client.shutdown().await.unwrap();

        let mut resp = Vec::new();
        let read_n = tokio::time::timeout(Duration::from_secs(2), client.read_to_end(&mut resp))
            .await
            .expect("TCP DNS server must close promptly after truncated frame EOF")
            .unwrap();
        assert_eq!(
            read_n, 0,
            "truncated TCP DNS frame must produce zero response bytes, got: {resp:?}"
        );
        assert!(resp.is_empty());
        assert_eq!(engine.entry_count(), 0);
    }

    // Verify a well-formed TCP DNS query on a subsequent connection still works normally.
    {
        let mut client = TcpStream::connect(tcp_addr).await.unwrap();
        let q = build_dns_query(0x7788, "valid-tcp.example.com", QTYPE_A);
        client.write_u16(q.len() as u16).await.unwrap();
        client.write_all(&q).await.unwrap();
        let resp_len = tokio::time::timeout(Duration::from_secs(2), client.read_u16())
            .await
            .unwrap()
            .unwrap() as usize;
        let mut resp = vec![0u8; resp_len];
        client.read_exact(&mut resp).await.unwrap();
        assert_eq!(dns_response_rcode(&resp).unwrap(), 0);
        assert_eq!(extract_ip_answers(&resp).unwrap().len(), 1);
    }

    let _ = shutdown_tx.send(true);
    let _ = tokio::time::timeout(Duration::from_secs(1), server_jh).await;
}

#[tokio::test]
async fn prewarm_proxy_server_ips_preserves_positive_cache_for_concurrent_dials_and_stale_if_error()
{
    let upstream_sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let upstream_addr = upstream_sock.local_addr().unwrap();

    let (q1_arrived_tx, q1_arrived_rx) = tokio::sync::oneshot::channel::<()>();
    let (q1_release_tx, q1_release_rx) = tokio::sync::oneshot::channel::<()>();
    let q1_arrived = Arc::new(Mutex::new(Some(q1_arrived_tx)));
    let q1_release = Arc::new(tokio::sync::Mutex::new(Some(q1_release_rx)));

    let (q2_arrived_tx, q2_arrived_rx) = tokio::sync::oneshot::channel::<()>();
    let (q2_release_tx, q2_release_rx) = tokio::sync::oneshot::channel::<()>();
    let q2_arrived = Arc::new(Mutex::new(Some(q2_arrived_tx)));
    let q2_release = Arc::new(tokio::sync::Mutex::new(Some(q2_release_rx)));

    let srv_sock = Arc::clone(&upstream_sock);
    let srv_task = tokio::spawn(async move {
        let mut buf = [0u8; 512];
        while let Ok((n, peer)) = srv_sock.recv_from(&mut buf).await {
            let req = buf[..n].to_vec();
            let Ok(parsed) = DnsQueryPacket::parse(&req) else {
                continue;
            };
            let qname = parsed.question.name.to_ascii_lowercase();
            let sock_tx = Arc::clone(&srv_sock);
            let arr1 = Arc::clone(&q1_arrived);
            let rel1 = Arc::clone(&q1_release);
            let arr2 = Arc::clone(&q2_arrived);
            let rel2 = Arc::clone(&q2_release);
            tokio::spawn(async move {
                if qname == "hk01.example.com" {
                    if let Some(tx) = arr1.lock().take() {
                        let _ = tx.send(());
                    }
                    if let Some(rx) = rel1.lock().await.take() {
                        let _ = rx.await;
                    }
                } else if qname == "hk02.example.com" {
                    if let Some(tx) = arr2.lock().take() {
                        let _ = tx.send(());
                    }
                    if let Some(rx) = rel2.lock().await.take() {
                        let _ = rx.await;
                    }
                }
                // Transient upstream failure (`SERVFAIL`, rcode = 2)
                let servfail = parsed.build_response(&req, 2, 0, &[]);
                let _ = sock_tx.send_to(&servfail, peer).await;
            });
        }
    });

    let cfg = DnsConfig {
        enable: true,
        ipv6: false,
        enhanced_mode: "fake-ip".to_string(),
        proxy_server_nameserver: vec![upstream_addr.to_string()],
        ..DnsConfig::default()
    };
    let engine = Arc::new(FakeIpDnsEngine::new(&cfg).unwrap());

    let cached_ip_1 = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 55));
    let cached_ip_2 = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 66));
    let now = Instant::now();
    let now_wall = current_epoch_ms();

    // Case 1: Positive entry with ~10s TTL remaining (< 25s prewarm threshold).
    engine.proxy_ip_cache.lock().put(
        "hk01.example.com".to_string(),
        CachedIpResolution::Positive {
            expires_at: now + Duration::from_secs(10),
            expires_wall_ms: now_wall + 10_000,
            stale_until: now + Duration::from_secs(1810),
            stale_until_wall_ms: now_wall + 1_810_000,
            ips: vec![cached_ip_1],
        },
    );

    let eng_prewarm = Arc::clone(&engine);
    let prewarm_task = tokio::spawn(async move {
        eng_prewarm
            .prewarm_proxy_server_ips("hk01.example.com")
            .await
    });

    // Wait until `prewarm_proxy_server_ips` is actively in-flight against the failing upstream.
    tokio::time::timeout(Duration::from_secs(2), q1_arrived_rx)
        .await
        .expect("prewarm must query upstream when <25s TTL remains")
        .unwrap();

    // While prewarm is in-flight, a concurrent business dial gets an INSTANT cache hit because
    // `prewarm_proxy_server_ips` did NOT pop the valid `Positive` entry!
    let concurrent_dial = tokio::time::timeout(
            Duration::from_millis(200),
            engine.resolve_proxy_server_ips("hk01.example.com"),
        )
        .await
        .expect("concurrent resolve_proxy_server_ips must hit intact Positive cache without blocking on prewarm")
        .expect("concurrent dial must succeed with cached IP");
    assert_eq!(concurrent_dial, vec![cached_ip_1]);

    // Now release upstream `SERVFAIL`: prewarm must ALSO succeed via intact `stale-if-error`
    // without caching `TransientFailure`!
    let _ = q1_release_tx.send(());
    let prewarm_res = tokio::time::timeout(Duration::from_secs(2), prewarm_task)
        .await
        .unwrap()
        .unwrap()
        .expect("prewarm must serve intact Positive entry on transient upstream failure");
    assert_eq!(prewarm_res, vec![cached_ip_1]);

    // Verify the cache entry is STILL a valid unexpired `Positive` entry (never popped or poisoned).
    {
        let guard = engine.proxy_ip_cache.lock();
        match guard.peek("hk01.example.com") {
            Some(CachedIpResolution::Positive {
                expires_at, ips, ..
            }) => {
                assert_eq!(ips, &vec![cached_ip_1]);
                assert!(*expires_at > Instant::now());
            }
            other => panic!("expected intact Positive cache entry, got: {other:?}"),
        }
    }

    // Case 2: Positive entry whose TTL just expired (still within stale-if-error window).
    // Concurrent `prewarm_proxy_server_ips` + `resolve_proxy_server_ips` coalesce onto the
    // same in-flight lookup, and BOTH must succeed via `try_serve_stale_on_error` when upstream fails!
    engine.proxy_ip_cache.lock().put(
        "hk02.example.com".to_string(),
        CachedIpResolution::Positive {
            expires_at: now.checked_sub(Duration::from_secs(1)).unwrap_or(now),
            expires_wall_ms: now_wall.saturating_sub(1_000),
            stale_until: now + Duration::from_secs(1800),
            stale_until_wall_ms: now_wall + 1_800_000,
            ips: vec![cached_ip_2],
        },
    );

    let eng_p2 = Arc::clone(&engine);
    let p2_task =
        tokio::spawn(async move { eng_p2.prewarm_proxy_server_ips("hk02.example.com").await });
    tokio::time::timeout(Duration::from_secs(2), q2_arrived_rx)
        .await
        .expect("expired prewarm must query upstream")
        .unwrap();

    let eng_r2 = Arc::clone(&engine);
    let r2_task =
        tokio::spawn(async move { eng_r2.resolve_proxy_server_ips("hk02.example.com").await });
    tokio::time::sleep(Duration::from_millis(20)).await;
    let _ = q2_release_tx.send(());

    let p2_res = tokio::time::timeout(Duration::from_secs(2), p2_task)
        .await
        .unwrap()
        .unwrap()
        .expect("expired prewarm must rescue stale Positive entry on SERVFAIL");
    let r2_res = tokio::time::timeout(Duration::from_secs(2), r2_task)
        .await
        .unwrap()
        .unwrap()
        .expect("coalesced concurrent resolve must ALSO receive stale Positive entry on SERVFAIL");
    assert_eq!(p2_res, vec![cached_ip_2]);
    assert_eq!(r2_res, vec![cached_ip_2]);

    srv_task.abort();
}

#[test]
fn fake_ip_pool_wraparound_with_long_occupied_run_avoids_premature_lru_eviction() {
    // 198.18.0.0/26 -> host span .2..=.61 (60 usable Fake-IPs), LRU cap 64 (> 60).
    let net: Ipv4Net = "198.18.0.0/26".parse().unwrap();
    let mut pool = PoolInner::new(net, 64);
    let total_span = (pool.end_host - pool.start_host) as usize + 1;
    assert_eq!(total_span, 60);

    // Occupy 12 consecutive slots (.2..=.13, strictly > 8).
    let mut initial_mappings = Vec::new();
    for i in 0..12 {
        let domain = format!("cluster-{i}.example.com");
        let (ip, newly_inserted) = pool.get_or_assign(&domain);
        assert!(newly_inserted);
        initial_mappings.push((domain, ip));
    }
    // Insert a preserved entry at `end_host` (.61) so `pool.cursor` wraps right back to `.2`,
    // directly in front of the 12-IP contiguous occupied cluster.
    let last_host = Ipv4Addr::from(pool.end_host);
    assert!(pool.insert_preserved(last_host, "tail-entry.example.com", net));
    assert_eq!(pool.cursor, pool.start_host);

    // Next allocation MUST scan past all 12 occupied slots to `.14` without evicting `.2`!
    let (wrapped_ip, newly_inserted) = pool.get_or_assign("after-wrap.example.com");
    assert!(newly_inserted);
    assert_eq!(wrapped_ip, Ipv4Addr::from(pool.start_host + 12));
    for (domain, ip) in &initial_mappings {
        assert_eq!(
            pool.lookup_ip(domain),
            Some(*ip),
            "occupied domain {domain} must NOT be prematurely evicted while free slots exist"
        );
        assert_eq!(pool.lookup_domain(*ip).as_deref(), Some(domain.as_str()));
    }
    assert_eq!(pool.lookup_ip("tail-entry.example.com"), Some(last_host));
    assert_eq!(pool.ip_to_domain.len(), 14);

    // Fill all remaining 46 free slots up to exact full occupancy (60/60) with zero evictions.
    for i in 0..(total_span - 14) {
        let (ip, newly_inserted) = pool.get_or_assign(&format!("fill-{i}.example.com"));
        assert!(newly_inserted);
        assert!(net.contains(&ip));
    }
    assert_eq!(pool.ip_to_domain.len(), total_span);
    assert_eq!(pool.domain_to_ip.len(), total_span);

    // Only once the subnet is genuinely full (60/60) should LRU eviction kick in.
    let (evicted_reused_ip, newly_inserted) = pool.get_or_assign("overflow-61.example.com");
    assert!(newly_inserted);
    assert_eq!(pool.ip_to_domain.len(), total_span);
    assert_eq!(pool.domain_to_ip.len(), total_span);
    assert_eq!(
        pool.lookup_domain(evicted_reused_ip).as_deref(),
        Some("overflow-61.example.com")
    );
}

#[tokio::test]
async fn udp_dns_server_truncates_oversized_replies_by_rfc1035_and_edns0_limit() {
    // Mock upstream returns ~700-byte TXT answer for `med.txt.example` and ~1400-byte TXT
    // answer for `big.txt.example`.
    let upstream_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = upstream_sock.local_addr().unwrap();
    let upstream_task = tokio::spawn(async move {
        let mut buf = [0u8; 4096];
        while let Ok((n, peer)) = upstream_sock.recv_from(&mut buf).await {
            let req = &buf[..n];
            let Ok(qp) = DnsQueryPacket::parse(req) else {
                continue;
            };
            let count = if qp.question.name == "big.txt.example" {
                7
            } else {
                4
            };
            let txt_chunk = "x".repeat(200);
            let answers: Vec<DnsAnswerData> = (0..count)
                .map(|_| DnsAnswerData::Txt(txt_chunk.clone()))
                .collect();
            let resp = qp.build_response(req, 0, 60, &answers);
            let _ = upstream_sock.send_to(&resp, peer).await;
        }
    });

    let cfg = DnsConfig {
        nameserver: vec![upstream_addr.to_string()],
        fallback: vec![],
        default_nameserver: vec![],
        ..DnsConfig::default()
    };
    let engine = Arc::new(FakeIpDnsEngine::new(&cfg).unwrap());
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let (dns_addr, dns_task) = Arc::clone(&engine)
        .spawn_udp_server("127.0.0.1:0", shutdown_rx)
        .await
        .unwrap();

    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut rx = vec![0u8; 4096];

    let append_edns0_opt = |base: Vec<u8>, udp_size: u16| -> Vec<u8> {
        let mut pkt = BytesMut::from(base.as_slice());
        pkt[10] = 0;
        pkt[11] = 1; // ARCOUNT = 1
        pkt.put_u8(0); // root owner
        pkt.put_u16(crate::dns::wire::QTYPE_OPT);
        pkt.put_u16(udp_size);
        pkt.put_u32(0);
        pkt.put_u16(0);
        pkt.to_vec()
    };

    // Case 1: Plain query (no EDNS0 OPT -> 512B limit) for ~880B TXT response -> MUST return TC=1!
    let q_plain = build_dns_query(0x1001, "med.txt.example", QTYPE_TXT);
    client.send_to(&q_plain, dns_addr).await.unwrap();
    let (n1, _) = tokio::time::timeout(Duration::from_secs(2), client.recv_from(&mut rx))
        .await
        .unwrap()
        .unwrap();
    let meta1 = crate::dns::wire::extract_dns_response_meta(&rx[..n1]).unwrap();
    assert!(
        meta1.truncated,
        "plain UDP query without EDNS0 must set TC=1 when reply > 512B (got {n1}B)"
    );
    assert!(n1 <= 512);
    assert_eq!(meta1.ancount, 0);

    // Case 2: EDNS0 OPT advertising 1000B for ~880B TXT response -> fits within 1000B <= 1232B,
    // MUST return full untruncated response (TC=0)!
    let q_edns_1000 = append_edns0_opt(build_dns_query(0x1002, "med.txt.example", QTYPE_TXT), 1000);
    client.send_to(&q_edns_1000, dns_addr).await.unwrap();
    let (n2, _) = tokio::time::timeout(Duration::from_secs(2), client.recv_from(&mut rx))
        .await
        .unwrap()
        .unwrap();
    let meta2 = crate::dns::wire::extract_dns_response_meta(&rx[..n2]).unwrap();
    assert!(
        !meta2.truncated,
        "EDNS0 1000B query must NOT truncate an ~880B reply (got {n2}B)"
    );
    assert!(n2 > 512 && n2 <= 1000);
    assert_eq!(meta2.ancount, 4);

    // Case 3: EDNS0 OPT advertising 600B for ~880B TXT response -> exceeds 600B, MUST return TC=1!
    let q_edns_600 = append_edns0_opt(build_dns_query(0x1003, "med.txt.example", QTYPE_TXT), 600);
    client.send_to(&q_edns_600, dns_addr).await.unwrap();
    let (n3, _) = tokio::time::timeout(Duration::from_secs(2), client.recv_from(&mut rx))
        .await
        .unwrap()
        .unwrap();
    let meta3 = crate::dns::wire::extract_dns_response_meta(&rx[..n3]).unwrap();
    assert!(
        meta3.truncated,
        "EDNS0 600B query must set TC=1 for ~880B reply (got {n3}B)"
    );

    // Case 4: EDNS0 OPT advertising 4096B (clamped to 1232B) for ~1500B TXT response -> MUST return TC=1!
    let q_edns_4096 = append_edns0_opt(build_dns_query(0x1004, "big.txt.example", QTYPE_TXT), 4096);
    client.send_to(&q_edns_4096, dns_addr).await.unwrap();
    let (n4, _) = tokio::time::timeout(Duration::from_secs(2), client.recv_from(&mut rx))
        .await
        .unwrap()
        .unwrap();
    let meta4 = crate::dns::wire::extract_dns_response_meta(&rx[..n4]).unwrap();
    assert!(
        meta4.truncated,
        "EDNS0 4096B query clamped to 1232B must set TC=1 for ~1500B reply (got {n4}B)"
    );

    let _ = shutdown_tx.send(true);
    let _ = tokio::time::timeout(Duration::from_secs(2), dns_task).await;
    upstream_task.abort();
}

#[test]
fn dual_stack_dns_does_not_stall_on_slow_aaaa_when_a_succeeds() {
    let _ipv6_guard = crate::platform::socket_protect::lock_ipv6_reachability_for_test();
    crate::platform::socket_protect::set_os_underlying_ipv6_available(Some(true));

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
            let upstream_sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
            let upstream_addr = upstream_sock.local_addr().unwrap();

            let sock_bg = Arc::clone(&upstream_sock);
            let upstream_task = tokio::spawn(async move {
                let mut buf = [0u8; 512];
                while let Ok((n, peer)) = sock_bg.recv_from(&mut buf).await {
                    let req = buf[..n].to_vec();
                    let Ok(parsed) = DnsQueryPacket::parse(&req) else {
                        continue;
                    };
                    let sock_tx = Arc::clone(&sock_bg);
                    tokio::spawn(async move {
                        match parsed.question.qtype {
                            QTYPE_A => {
                                let resp = parsed.build_response(
                                    &req,
                                    0,
                                    60,
                                    &[DnsAnswerData::A(Ipv4Addr::new(203, 0, 113, 10))],
                                );
                                let _ = sock_tx.send_to(&resp, peer).await;
                            }
                            QTYPE_AAAA => {
                                tokio::time::sleep(Duration::from_millis(1500)).await;
                                let resp = parsed.build_response(
                                    &req,
                                    0,
                                    60,
                                    &[DnsAnswerData::Aaaa(
                                        "2409:8c1e:75b0::10".parse().unwrap(),
                                    )],
                                );
                                let _ = sock_tx.send_to(&resp, peer).await;
                            }
                            _ => {}
                        }
                    });
                }
            });

            let cfg = DnsConfig {
                enable: true,
                ipv6: true,
                direct_nameserver: vec![upstream_addr.to_string()],
                nameserver: vec![upstream_addr.to_string()],
                fallback: vec![],
                default_nameserver: vec![],
                ..DnsConfig::default()
            };
            let engine = FakeIpDnsEngine::new(&cfg).unwrap();

            let start_direct = Instant::now();
            let direct_ips = engine.resolve_direct_ips("slow-aaaa.cn").await.unwrap();
            let direct_elapsed = start_direct.elapsed();
            assert_eq!(direct_ips, vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10))]);
            assert!(
                direct_elapsed < Duration::from_millis(700),
                "resolve_direct_ips must not stall waiting 1500ms on slow AAAA (elapsed={direct_elapsed:?})"
            );

            let start_real = Instant::now();
            let real_ips = engine.resolve_real_ips("slow-aaaa-real.cn").await.unwrap();
            let real_elapsed = start_real.elapsed();
            assert_eq!(real_ips, vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10))]);
            assert!(
                real_elapsed < Duration::from_millis(700),
                "resolve_real_ips must not stall waiting 1500ms on slow AAAA (elapsed={real_elapsed:?})"
            );

            upstream_task.abort();
        });

    crate::platform::socket_protect::set_os_underlying_ipv6_available(None);
}

#[test]
fn dual_stack_partial_servfail_with_aaaa_nodata_serves_stale_and_never_caches_nodata() {
    let _ipv6_guard = crate::platform::socket_protect::lock_ipv6_reachability_for_test();
    crate::platform::socket_protect::set_os_underlying_ipv6_available(Some(true));

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
            let upstream_sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
            let upstream_addr = upstream_sock.local_addr().unwrap();

            let sock_bg = Arc::clone(&upstream_sock);
            let upstream_task = tokio::spawn(async move {
                let mut buf = [0u8; 512];
                while let Ok((n, peer)) = sock_bg.recv_from(&mut buf).await {
                    let req = buf[..n].to_vec();
                    let Ok(parsed) = DnsQueryPacket::parse(&req) else {
                        continue;
                    };
                    let qname = parsed.question.name.to_ascii_lowercase();
                    let resp = if qname == "genuine-nodata.cn" {
                        parsed.build_response(&req, 0, 60, &[])
                    } else if parsed.question.qtype == QTYPE_A {
                        // Simulate A query failing with SERVFAIL (rcode = 2)
                        parsed.build_response(&req, 2, 0, &[])
                    } else {
                        // Simulate IPv4-only domain returning empty NOERROR (NODATA) for AAAA
                        parsed.build_response(&req, 0, 60, &[])
                    };
                    let _ = sock_bg.send_to(&resp, peer).await;
                }
            });

            let cfg = DnsConfig {
                enable: true,
                ipv6: true,
                direct_nameserver: vec![upstream_addr.to_string()],
                nameserver: vec![upstream_addr.to_string()],
                fallback: vec![],
                default_nameserver: vec![],
                ..DnsConfig::default()
            };
            let engine = FakeIpDnsEngine::new(&cfg).unwrap();

            // 1. Cold domain: A=SERVFAIL + AAAA=NODATA must NOT poison cache with 60s `Negative`.
            assert!(engine.resolve_direct_ips("cold-partial.cn").await.is_err());
            {
                let guard = engine.direct_ip_cache.lock();
                match guard.peek("cold-partial.cn") {
                    Some(CachedIpResolution::TransientFailure { .. }) | None => {}
                    other => panic!(
                        "partial A=SERVFAIL + AAAA=NODATA must never cache Negative/NoData, got: {other:?}"
                    ),
                }
            }

            // 2. Warm-then-expired domain: A=SERVFAIL + AAAA=NODATA must rescue stale positive IP.
            let stale_ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 22));
            let now = Instant::now();
            let now_wall = current_epoch_ms();
            engine.direct_ip_cache.lock().put(
                "stale-partial.cn".to_string(),
                CachedIpResolution::Positive {
                    expires_at: now.checked_sub(Duration::from_secs(2)).unwrap_or(now),
                    expires_wall_ms: now_wall.saturating_sub(2_000),
                    stale_until: now + Duration::from_secs(1800),
                    stale_until_wall_ms: now_wall + 1_800_000,
                    ips: vec![stale_ip],
                },
            );
            let rescued = engine
                .resolve_direct_ips("stale-partial.cn")
                .await
                .expect("stale-if-error must rescue Positive entry on A=SERVFAIL + AAAA=NODATA");
            assert_eq!(rescued, vec![stale_ip]);

            // 3. Genuine dual-stack NODATA (both A and AAAA return empty NOERROR) still caches Negative(nxdomain=false).
            assert!(
                engine
                    .resolve_direct_ips("genuine-nodata.cn")
                    .await
                    .is_err()
            );
            {
                let guard = engine.direct_ip_cache.lock();
                assert!(
                    matches!(
                        guard.peek("genuine-nodata.cn"),
                        Some(CachedIpResolution::Negative {
                            nxdomain: false,
                            ..
                        })
                    ),
                    "authoritative dual-stack empty NOERROR should still cache Negative(nxdomain=false)"
                );
            }

            upstream_task.abort();
        });

    crate::platform::socket_protect::set_os_underlying_ipv6_available(None);
}

#[test]
fn clear_transient_failure_state_preserves_positive_and_nxdomain_while_clearing_servfail() {
    let cfg = DnsConfig {
        enable: true,
        ipv6: false,
        nameserver: vec!["127.0.0.1:5353".to_string()],
        ..DnsConfig::default()
    };
    let engine = FakeIpDnsEngine::new(&cfg).unwrap();
    let now = Instant::now();
    let now_wall = current_epoch_ms();

    // Seed upstream health cooldown state.
    let upstream = engine.upstreams[0].clone();
    engine.upstream_health.insert(
        upstream,
        UpstreamHealthState {
            consecutive_failures: 3,
            cooldown_until_mono: Some(now + Duration::from_secs(60)),
            cooldown_until_wall_ms: now_wall + 60_000,
        },
    );
    assert_eq!(engine.upstream_health.len(), 1);

    // Seed IP caches with Positive, NxDomain, NoData, and TransientFailure entries.
    let pos_entry =
        CachedIpResolution::new_positive(120, vec![IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))]);
    let nx_entry = CachedIpResolution::new_negative(60, true);
    let nodata_entry = CachedIpResolution::new_negative(60, false);
    let transient_entry = CachedIpResolution::new_transient_failure();

    for cache in [
        &engine.real_ip_cache,
        &engine.direct_ip_cache,
        &engine.proxy_ip_cache,
    ] {
        let mut guard = cache.lock();
        guard.put("ok.example".to_string(), pos_entry.clone());
        guard.put("missing.example".to_string(), nx_entry.clone());
        guard.put("empty.example".to_string(), nodata_entry.clone());
        guard.put("flaky.example".to_string(), transient_entry.clone());
    }

    // Seed packet_cache with NOERROR (0), NXDOMAIN (3), SERVFAIL (2), REFUSED (5).
    let make_pkt = |name: &str, rcode: u8| {
        let q = build_dns_query(0x4242, name, QTYPE_A);
        let parsed = DnsQueryPacket::parse(&q).unwrap();
        CachedWirePacket::new(60, parsed.build_response(&q, rcode, 60, &[]))
    };
    {
        let mut guard = engine.packet_cache.lock();
        guard.put(
            ("ok.example".to_string(), QTYPE_A, 1),
            make_pkt("ok.example", 0),
        );
        guard.put(
            ("missing.example".to_string(), QTYPE_A, 1),
            make_pkt("missing.example", 3),
        );
        guard.put(
            ("servfail.example".to_string(), QTYPE_A, 1),
            make_pkt("servfail.example", 2),
        );
        guard.put(
            ("refused.example".to_string(), QTYPE_A, 1),
            make_pkt("refused.example", 5),
        );
    }

    engine.clear_transient_failure_state();

    assert!(engine.upstream_health.is_empty());
    for cache in [
        &engine.real_ip_cache,
        &engine.direct_ip_cache,
        &engine.proxy_ip_cache,
    ] {
        let guard = cache.lock();
        assert!(guard.peek("ok.example").is_some());
        assert!(guard.peek("missing.example").is_some());
        assert!(guard.peek("empty.example").is_some());
        assert!(guard.peek("flaky.example").is_none());
    }
    {
        let guard = engine.packet_cache.lock();
        assert!(
            guard
                .peek(&("ok.example".to_string(), QTYPE_A, 1))
                .is_some()
        );
        assert!(
            guard
                .peek(&("missing.example".to_string(), QTYPE_A, 1))
                .is_some()
        );
        assert!(
            guard
                .peek(&("servfail.example".to_string(), QTYPE_A, 1))
                .is_none()
        );
        assert!(
            guard
                .peek(&("refused.example".to_string(), QTYPE_A, 1))
                .is_none()
        );
    }
}

#[test]
fn overlapping_fake_ip_range_import_and_persistence_preserve_mappings_and_reject_disjoint() {
    let persist_path = std::env::temp_dir().join(format!(
        "rust-clash-fakeip-overlap-{:032x}.json",
        rand::random::<u128>()
    ));

    // 1. Allocate domains in /16 (normalized from 198.18.0.1/16) and hot-import into /15.
    let cfg_16 = DnsConfig {
        fake_ip_range: "198.18.0.1/16".to_string(),
        ..DnsConfig::default()
    };
    let eng_16 = FakeIpDnsEngine::new(&cfg_16).unwrap();
    let ip_a = eng_16.assign_fake_ip("alpha.overlap.test");
    let ip_b = eng_16.assign_fake_ip("beta.overlap.test");
    eng_16.save_to_path(&persist_path).unwrap();
    assert!(!eng_16.has_unpersisted_entries());

    let cfg_15 = DnsConfig {
        fake_ip_range: "198.18.0.0/15".to_string(),
        ..DnsConfig::default()
    };
    let eng_15 = FakeIpDnsEngine::new(&cfg_15).unwrap();
    eng_15.import_entries_from(&eng_16);
    assert_eq!(eng_15.lookup_ip("alpha.overlap.test"), Some(ip_a));
    assert_eq!(eng_15.lookup_ip("beta.overlap.test"), Some(ip_b));
    assert_eq!(
        eng_15.lookup_domain(IpAddr::V4(ip_a)).as_deref(),
        Some("alpha.overlap.test")
    );
    assert!(
        eng_15.has_unpersisted_entries(),
        "importing across differing overlapping CIDRs must mark engine dirty for re-persistence"
    );
    let ip_c = eng_15.assign_fake_ip("gamma.overlap.test");
    assert_ne!(ip_c, ip_a);
    assert_ne!(ip_c, ip_b);

    // 2. Save /15 cache including an IP in 198.19.x.x, then load into /16:
    //    overlapping 198.18.x.x entries are kept; out-of-range 198.19.0.5 is skipped safely.
    let upper_half_ip = Ipv4Addr::new(198, 19, 0, 5);
    assert!(eng_15.recover_unmapped_fake_ip(upper_half_ip, "upper.half.test"));
    eng_15.save_to_path(&persist_path).unwrap();

    let eng_16_reloaded = FakeIpDnsEngine::new(&cfg_16).unwrap();
    let loaded = eng_16_reloaded.load_from_path(&persist_path);
    assert_eq!(loaded, 3);
    assert_eq!(eng_16_reloaded.lookup_ip("alpha.overlap.test"), Some(ip_a));
    assert_eq!(eng_16_reloaded.lookup_ip("beta.overlap.test"), Some(ip_b));
    assert_eq!(eng_16_reloaded.lookup_ip("gamma.overlap.test"), Some(ip_c));
    assert_eq!(eng_16_reloaded.lookup_ip("upper.half.test"), None);
    assert_eq!(
        eng_16_reloaded.lookup_domain(IpAddr::V4(upper_half_ip)),
        None
    );

    // 3. Disjoint CIDR rejects both persisted load and live import while keeping telemetry counters.
    eng_15.total_queries.store(42, Ordering::Relaxed);
    let cfg_disjoint = DnsConfig {
        fake_ip_range: "10.200.0.0/16".to_string(),
        ..DnsConfig::default()
    };
    let eng_disjoint = FakeIpDnsEngine::new(&cfg_disjoint).unwrap();
    assert_eq!(eng_disjoint.load_from_path(&persist_path), 0);
    eng_disjoint.import_entries_from(&eng_15);
    assert_eq!(eng_disjoint.entry_count(), 0);
    assert_eq!(eng_disjoint.total_queries(), 42);

    let _ = std::fs::remove_file(&persist_path);
}
