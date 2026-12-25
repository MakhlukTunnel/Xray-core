#[cfg(test)]
mod tests {
    use super::super::fake::FakeDnsHolder;
    use std::net::IpAddr;

    #[test]
    fn test_fakedns_domain_ip_mapping() {
        let holder = FakeDnsHolder::new("198.18.0.0/15").unwrap();

        let ip1 = holder.get_fake_ip_for_domain("example.com");
        assert!(holder.is_fake_ip(&IpAddr::V4(ip1)));

        let ip2 = holder.get_fake_ip_for_domain("example.com");
        assert_eq!(ip1, ip2);

        let domain = holder.get_domain_for_fake_ip(&ip1);
        assert_eq!(domain, Some("example.com".to_string()));
    }

    #[test]
    fn pool_size_lru_eviction() {
        let holder = FakeDnsHolder::with_pool_size("198.18.0.0/15", 2).unwrap();
        let a = holder.get_fake_ip_for_domain("a.example");
        let b = holder.get_fake_ip_for_domain("b.example");
        // Touch a so b becomes least-recently-used.
        assert_eq!(holder.get_fake_ip_for_domain("a.example"), a);
        let c = holder.get_fake_ip_for_domain("c.example");
        assert_eq!(holder.len(), 2);
        assert_eq!(
            holder.get_domain_for_fake_ip(&a).as_deref(),
            Some("a.example")
        );
        assert_eq!(
            holder.get_domain_for_fake_ip(&c).as_deref(),
            Some("c.example")
        );
        assert_ne!(c, a);
        // b was evicted; asking again allocates (evicting the LRU).
        let b2 = holder.get_fake_ip_for_domain("b.example");
        assert_eq!(
            holder.get_domain_for_fake_ip(&b2).as_deref(),
            Some("b.example")
        );
        let _ = b;
    }
}
