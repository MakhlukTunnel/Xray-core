use super::{
    cache_controller::CacheController,
    dnscommon::IPRecord,
    nameserver::NameServer,
    nameserver_cached::{CachedNameServer, merge},
};
use crate::{
    common::errors::{Error, Result},
    features::dns::{IPOption, rcode_from_error},
};
use async_trait::async_trait;
use std::{
    net::IpAddr,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};
use tokio::{sync::Semaphore, time::Instant};

fn option(v4: bool, v6: bool) -> IPOption {
    IPOption {
        ipv4_enable: v4,
        ipv6_enable: v6,
        fake_enable: false,
    }
}
fn fixture_record(state: &str) -> Option<IPRecord> {
    let (ttl, ip, rcode) = match state {
        "missing" => return None,
        "v4" => (45, Some("192.0.2.1"), 0),
        "v6" => (600, Some("2001:db8::1"), 0),
        "empty" => (80, None, 0),
        "nxdomain" => (70, None, 3),
        "servfail" => (20, None, 2),
        "expired" => (-2, Some("192.0.2.2"), 0),
        "expired-negative" => (-4, None, 3),
        _ => panic!("unknown fixture {state}"),
    };
    let mut record = IPRecord::new(
        0,
        ip.map(|ip| ip.parse().unwrap()).into_iter().collect(),
        Duration::ZERO,
        rcode,
    );
    record.expire = if ttl >= 0 {
        Instant::now() + Duration::from_secs(ttl as u64)
    } else {
        Instant::now() - Duration::from_secs((-ttl) as u64)
    };
    Some(record)
}

#[tokio::test(start_paused = true)]
async fn merge_matches_512_actual_go_baseline_cases() {
    let rows: serde_json::Value = serde_json::from_str(include_str!(
        "../../testing/interop/dns/testdata/xray_merge.json"
    ))
    .unwrap();
    for row in rows.as_array().unwrap() {
        let a = fixture_record(row["a"].as_str().unwrap());
        let aaaa = fixture_record(row["aaaa"].as_str().unwrap());
        let extra = if row["extra"].as_bool().unwrap() {
            vec![Error::DnsRCode(5)]
        } else {
            vec![]
        };
        let result = merge(
            option(row["v4"].as_bool().unwrap(), row["v6"].as_bool().unwrap()),
            a.as_ref(),
            aaaa.as_ref(),
            extra,
        );
        let ips: Vec<String> = result.ips.iter().map(ToString::to_string).collect();
        assert_eq!(serde_json::json!(ips), row["ips"], "{row}");
        assert_eq!(
            result.ttl,
            i32::try_from(row["ttl"].as_i64().unwrap()).unwrap(),
            "{row}"
        );
        assert_eq!(
            result
                .error
                .as_ref()
                .map(ToString::to_string)
                .unwrap_or_default(),
            row["error"].as_str().unwrap(),
            "{row}"
        );
        assert_eq!(
            u64::from(rcode_from_error(result.error.as_ref())),
            row["rcode"].as_u64().unwrap(),
            "{row}"
        );
    }
}

struct Peer {
    calls: AtomicUsize,
    v4: Semaphore,
    v6: Semaphore,
    ttl: u64,
    code: u8,
}
impl Peer {
    fn new(ttl: u64, code: u8) -> Arc<Self> {
        Arc::new(Self {
            calls: AtomicUsize::new(0),
            v4: Semaphore::new(0),
            v6: Semaphore::new(0),
            ttl,
            code,
        })
    }
    fn release(&self) {
        self.v4.add_permits(64);
        self.v6.add_permits(64);
    }
    fn calls(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }
}
#[async_trait]
impl NameServer for Peer {
    fn name(&self) -> &str {
        "controlled-peer"
    }
    async fn query_ip(&self, _: &str) -> Result<Vec<IpAddr>> {
        unreachable!("cache must preserve raw records")
    }
    async fn query_record(&self, _: &str, qtype: u16) -> Result<IPRecord> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let gate = if qtype == 1 { &self.v4 } else { &self.v6 };
        gate.acquire().await.map_err(|_| Error::Closed)?.forget();
        let ips = if self.code == 0 {
            vec![
                if qtype == 1 {
                    "192.0.2.8"
                } else {
                    "2001:db8::8"
                }
                .parse()
                .unwrap(),
            ]
        } else {
            vec![]
        };
        Ok(IPRecord::new(
            1,
            ips,
            Duration::from_secs(self.ttl),
            self.code,
        ))
    }
}
async fn settle() {
    for _ in 0..20 {
        tokio::task::yield_now().await;
    }
}
fn cached(peer: Arc<Peer>, disabled: bool, stale: bool, expired: u64) -> Arc<CachedNameServer> {
    Arc::new(CachedNameServer::with_options(
        peer,
        disabled,
        stale,
        Duration::from_secs(expired),
    ))
}

#[tokio::test(start_paused = true)]
async fn ttl_ages_and_family_cache_merges_without_new_queries() {
    let peer = Peer::new(60, 0);
    peer.release();
    let ns = cached(peer.clone(), false, false, 0);
    assert_eq!(
        ns.query_ip_with_opt("Case.test", true, false)
            .await
            .unwrap()
            .1,
        60
    );
    tokio::time::advance(Duration::from_secs(4)).await;
    assert_eq!(
        ns.query_ip_with_opt("Case.test.", true, false)
            .await
            .unwrap()
            .1,
        56
    );
    assert_eq!(peer.calls(), 1);
    ns.query_ip_with_opt("Case.test", false, true)
        .await
        .unwrap();
    let (ips, ttl) = ns.query_ip_with_opt("Case.test", true, true).await.unwrap();
    assert_eq!(ips.len(), 2);
    assert_eq!(ttl, 56);
    assert_eq!(peer.calls(), 2);
    ns.query_ip_with_opt("case.test", true, false)
        .await
        .unwrap();
    assert_eq!(peer.calls(), 3, "Fqdn is case sensitive upstream");
}

#[tokio::test(start_paused = true)]
async fn negative_answers_cached_until_expiry_per_nameserver() {
    let peer = Peer::new(10, 3);
    peer.release();
    let ns = cached(peer.clone(), false, false, 0);
    for _ in 0..3 {
        assert!(matches!(
            ns.query_ip_with_opt("negative.test", true, true).await,
            Err(Error::DnsRCode(3))
        ));
    }
    assert_eq!(peer.calls(), 2);
    tokio::time::advance(Duration::from_secs(11)).await;
    assert!(matches!(
        ns.query_ip("negative.test").await,
        Err(Error::DnsRCode(3))
    ));
    assert_eq!(peer.calls(), 3);
    let independent = cached(peer.clone(), false, false, 0);
    assert!(matches!(
        independent.query_ip("negative.test").await,
        Err(Error::DnsRCode(3))
    ));
    assert_eq!(peer.calls(), 4);
}

#[tokio::test(start_paused = true)]
async fn concurrent_queries_singleflight_even_when_cache_disabled() {
    for disabled in [false, true] {
        let peer = Peer::new(60, 0);
        let ns = cached(peer.clone(), disabled, false, 0);
        let mut tasks = Vec::new();
        for _ in 0..32 {
            let ns = ns.clone();
            tasks.push(tokio::spawn(async move {
                ns.query_ip_with_opt("flight.test", true, true).await
            }));
        }
        settle().await;
        assert_eq!(peer.calls(), 2);
        peer.release();
        for task in tasks {
            assert_eq!(task.await.unwrap().unwrap().0.len(), 2);
        }
        ns.query_ip_with_opt("flight.test", true, true)
            .await
            .unwrap();
        assert_eq!(peer.calls(), if disabled { 4 } else { 2 });
    }
}

#[tokio::test(start_paused = true)]
async fn stale_returns_one_and_deduplicates_background_refresh() {
    for expired in [0, 5] {
        let peer = Peer::new(10, 0);
        peer.v4.add_permits(1);
        let ns = cached(peer.clone(), false, true, expired);
        ns.query_ip("stale.test").await.unwrap();
        tokio::time::advance(Duration::from_secs(12)).await;
        for _ in 0..8 {
            assert_eq!(
                ns.query_ip_with_opt("stale.test", true, false)
                    .await
                    .unwrap()
                    .1,
                1
            );
        }
        settle().await;
        assert_eq!(peer.calls(), 2);
        peer.v4.add_permits(1);
        settle().await;
        assert_eq!(
            ns.query_ip_with_opt("stale.test", true, false)
                .await
                .unwrap()
                .1,
            10
        );
        assert_eq!(peer.calls(), 2);
    }
}

#[tokio::test(start_paused = true)]
async fn finite_stale_boundary_requires_response() {
    let peer = Peer::new(10, 0);
    peer.v4.add_permits(1);
    let ns = cached(peer.clone(), false, true, 5);
    ns.query_ip("boundary.test").await.unwrap();
    tokio::time::advance(Duration::from_secs(15)).await;
    let task = {
        let ns = ns.clone();
        tokio::spawn(async move { ns.query_ip("boundary.test").await })
    };
    settle().await;
    assert!(!task.is_finished(), "strict serveExpiredTTL bound");
    assert_eq!(peer.calls(), 2);
    peer.v4.add_permits(1);
    task.await.unwrap().unwrap();
}

#[tokio::test(start_paused = true)]
async fn fresh_counterpart_published_to_dual_query_without_waiting_for_slow_family() {
    let peer = Peer::new(60, 0);
    peer.v4.add_permits(1);
    let ns = cached(peer.clone(), false, false, 0);
    ns.query_ip("partial.test").await.unwrap();
    // New dual fetch sends both queries, but the A peer withholds its response.
    peer.v6.add_permits(1);
    let task = {
        let ns = ns.clone();
        tokio::spawn(async move { ns.query_ip_with_opt("partial.test", true, true).await })
    };
    settle().await;
    assert!(
        task.is_finished(),
        "updateRecord must publish the existing valid counterpart"
    );
    assert_eq!(task.await.unwrap().unwrap().0.len(), 2);
    assert_eq!(peer.calls(), 3);
    ns.shutdown();
}

#[tokio::test(start_paused = true)]
async fn caller_cancellation_does_not_cancel_other_waiters_and_shutdown_wakes_them() {
    let peer = Peer::new(60, 0);
    let ns = cached(peer.clone(), false, false, 0);
    let first = {
        let ns = ns.clone();
        tokio::spawn(async move { ns.query_ip("cancel.test").await })
    };
    let second = {
        let ns = ns.clone();
        tokio::spawn(async move { ns.query_ip("cancel.test").await })
    };
    settle().await;
    assert_eq!(peer.calls(), 1);
    first.abort();
    peer.v4.add_permits(1);
    assert_eq!(second.await.unwrap().unwrap().len(), 1);
    let blocked = {
        let ns = ns.clone();
        tokio::spawn(async move { ns.query_ip("shutdown.test").await })
    };
    settle().await;
    ns.shutdown();
    assert!(matches!(blocked.await.unwrap(), Err(Error::Closed)));
    assert!(matches!(
        ns.query_ip("cached.test").await,
        Err(Error::Closed)
    ));
}

#[tokio::test(start_paused = true)]
async fn cleanup_preserves_unexpired_other_family_and_stale_policy() {
    for (stale, extra) in [(false, 0), (true, 0), (true, 50)] {
        let cache =
            CacheController::new("cleanup".into(), false, stale, Duration::from_secs(extra));
        cache.update_record(
            "ttl.test.",
            1,
            IPRecord::new(
                1,
                vec!["192.0.2.1".parse().unwrap()],
                Duration::from_secs(1),
                0,
            ),
        );
        cache.update_record(
            "ttl.test.",
            28,
            IPRecord::new(
                2,
                vec!["2001:db8::1".parse().unwrap()],
                Duration::from_secs(1000),
                0,
            ),
        );
        tokio::time::advance(Duration::from_secs(10)).await;
        if !stale || extra != 0 {
            cache.cache_cleanup();
        }
        let records = cache.find_records("ttl.test.").unwrap();
        assert_eq!(records.a.is_some(), stale);
        assert!(records.aaaa.is_some());
        tokio::time::advance(Duration::from_secs(1000)).await;
        if !stale || extra != 0 {
            cache.cache_cleanup();
        }
        assert_eq!(cache.find_records("ttl.test.").is_some(), stale);
        if stale && extra != 0 {
            assert!(cache.find_records("ttl.test.").unwrap().a.is_none());
        }
    }
}

#[tokio::test(start_paused = true)]
async fn expired_leader_deadline_releases_singleflight_without_late_cache() {
    let peer = Peer::new(60, 0);
    let ns = cached(peer.clone(), false, false, 0);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(1);
    let task = {
        let ns = ns.clone();
        tokio::spawn(async move {
            ns.query_ip_until("expired-flight.test", true, true, deadline)
                .await
        })
    };
    settle().await;
    assert_eq!(peer.calls(), 2);
    tokio::time::advance(Duration::from_secs(1)).await;
    assert!(matches!(task.await.unwrap(), Err(Error::DnsRecordNotFound)));
    // A response arriving after the caller deadline must not populate the cache.
    peer.release();
    settle().await;
    assert!(ns.cached_ips("expired-flight.test", true, true).is_none());

    let retry = {
        let ns = ns.clone();
        tokio::spawn(async move {
            ns.query_ip_until(
                "expired-flight.test",
                true,
                true,
                tokio::time::Instant::now() + Duration::from_secs(2),
            )
            .await
        })
    };
    settle().await;
    assert_eq!(peer.calls(), 4, "expired flight remained registered");
    retry.await.unwrap().unwrap();
}

#[tokio::test(start_paused = true)]
async fn shorter_waiter_deadline_does_not_cancel_longer_singleflight_leader() {
    let peer = Peer::new(60, 0);
    let ns = cached(peer.clone(), false, false, 0);
    let leader = {
        let ns = ns.clone();
        tokio::spawn(async move {
            ns.query_ip_until(
                "waiter-deadline.test",
                true,
                false,
                tokio::time::Instant::now() + Duration::from_secs(5),
            )
            .await
        })
    };
    settle().await;
    assert_eq!(peer.calls(), 1);
    let waiter = {
        let ns = ns.clone();
        tokio::spawn(async move {
            ns.query_ip_until(
                "waiter-deadline.test",
                true,
                false,
                tokio::time::Instant::now() + Duration::from_secs(1),
            )
            .await
        })
    };
    settle().await;
    tokio::time::advance(Duration::from_secs(1)).await;
    settle().await;
    assert!(!waiter.is_finished());
    assert!(!leader.is_finished());
    peer.release();
    let answer = leader.await.unwrap().unwrap();
    assert_eq!(answer.0.len(), 1);
    assert_eq!(waiter.await.unwrap().unwrap(), answer);
    assert_eq!(peer.calls(), 1);
}
