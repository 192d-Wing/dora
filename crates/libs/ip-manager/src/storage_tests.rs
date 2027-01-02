//! Backend-neutral conformance suite for [`Storage`](crate::Storage)
//! implementations.
//!
//! Every backend module instantiates [`storage_conformance_tests!`] with an
//! expression that evaluates to a future of a fresh, isolated store, e.g.
//!
//! ```ignore
//! #[cfg(test)]
//! mod conformance {
//!     storage_conformance_tests!(crate::postgres::PostgresDb::new_test());
//! }
//! ```
//!
//! The same cases then run against each backend, which is what keeps their
//! allocation and lifecycle semantics identical. `manager_tests` exercise the
//! [`IpManager`](crate::IpManager) API (they need an ICMPv4 socket);
//! `storage_level_tests` call the trait directly.

macro_rules! storage_conformance_tests {
    ($new:expr) => {
        mod manager_tests {
    use std::net::Ipv4Addr;

    use $crate::*;
    use config::LeaseTime;
    use config::v4::{NetRange, Network};
    use tracing_test::traced_test;

    type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

    // get multiple first-available IPs in a range
    // this mimics what happens when multiple clients simultaneously 'DISCOVER'
    #[tokio::test]
    #[traced_test]
    async fn test_first_available() -> Result<()> {
        let mgr = IpManager::new($new.await?)?;
        let range = NetRange::new(
            Ipv4Addr::new(192, 168, 1, 100)..=Ipv4Addr::new(192, 168, 1, 255),
            LeaseTime::new(
                Duration::from_secs(5),
                Duration::from_secs(3),
                Duration::from_secs(10),
            ),
        );
        let mut network = Network::default();
        network
            .set_subnet("192.168.1.0/24".parse()?)
            .set_ranges(vec![range.clone()]);
        let client_id = &[1, 2, 3, 4, 5, 6];
        let expires_at = SystemTime::now() + Duration::from_secs(60);
        let ip = mgr
            .reserve_first(&range, &network, client_id, expires_at, None)
            .await?;
        assert_eq!(ip, IpAddr::V4(Ipv4Addr::new(192, 168, 1, 100)));
        assert_eq!(
            mgr.lookup_id(client_id).await?,
            IpAddr::V4(Ipv4Addr::new(192, 168, 1, 100))
        );

        let client_id = &[2, 2, 3, 4, 5, 6];
        let ip = mgr
            .reserve_first(&range, &network, client_id, expires_at, None)
            .await?;
        assert_eq!(ip, IpAddr::V4(Ipv4Addr::new(192, 168, 1, 101)));
        assert_eq!(
            mgr.lookup_id(client_id).await?,
            IpAddr::V4(Ipv4Addr::new(192, 168, 1, 101))
        );

        let client_id = &[3, 2, 3, 4, 5, 6];
        let ip = mgr
            .reserve_first(&range, &network, client_id, expires_at, None)
            .await?;
        assert_eq!(ip, IpAddr::V4(Ipv4Addr::new(192, 168, 1, 102)));
        assert_eq!(
            mgr.lookup_id(client_id).await?,
            IpAddr::V4(Ipv4Addr::new(192, 168, 1, 102))
        );

        let client_id = &[4, 2, 3, 4, 5, 6];
        let ip = mgr
            .reserve_first(&range, &network, client_id, expires_at, None)
            .await?;
        assert_eq!(ip, IpAddr::V4(Ipv4Addr::new(192, 168, 1, 103)));
        assert_eq!(
            mgr.lookup_id(client_id).await?,
            IpAddr::V4(Ipv4Addr::new(192, 168, 1, 103))
        );

        Ok(())
    }

    //
    #[tokio::test]
    #[traced_test]
    async fn test_reserve_first() -> Result<()> {
        let mgr = IpManager::new($new.await?)?;
        let range = NetRange::new(
            Ipv4Addr::new(192, 168, 1, 100)..=Ipv4Addr::new(192, 168, 1, 255),
            LeaseTime::new(
                Duration::from_secs(5),
                Duration::from_secs(3),
                Duration::from_secs(10),
            ),
        );
        let mut network = Network::default();
        network
            .set_subnet("192.168.1.0/24".parse()?)
            .set_ranges(vec![range.clone()]);
        let client_id = &[1, 2, 3, 4, 5, 6];
        // Expiry is stored at 1-second granularity and looked up with a strict
        // `expires_at > now`, so a 1s lease reserved just before a second boundary
        // can read back as already-expired (lookup_id -> Unreserved). Use a few
        // seconds so the immediate lookup is reliable; the sleep below still
        // outlives it to exercise the expired-entry cleanup.
        let expires_at = SystemTime::now() + Duration::from_secs(3);
        let ip = mgr
            .reserve_first(&range, &network, client_id, expires_at, None)
            .await?;
        assert_eq!(ip, IpAddr::V4(Ipv4Addr::new(192, 168, 1, 100)));
        assert_eq!(
            mgr.lookup_id(client_id).await?,
            IpAddr::V4(Ipv4Addr::new(192, 168, 1, 100))
        );

        // outlive the 3s lease above so the entry is expired for the next reserve
        tokio::time::sleep(Duration::from_secs(5)).await;

        // try another range with the same client id-- should delete previous expired
        // entry
        let range = NetRange::new(
            Ipv4Addr::new(192, 168, 5, 100)..=Ipv4Addr::new(192, 168, 5, 255),
            LeaseTime::new(
                Duration::from_secs(5),
                Duration::from_secs(3),
                Duration::from_secs(10),
            ),
        );
        let mut network = Network::default();
        network
            .set_subnet("192.168.5.0/24".parse()?)
            .set_ranges(vec![range.clone()]);
        let client_id = &[1, 2, 3, 4, 5, 6];
        // long lease: this is the final lookup, so it just needs to stay valid
        let expires_at = SystemTime::now() + Duration::from_secs(60);
        let ip = mgr
            .reserve_first(&range, &network, client_id, expires_at, None)
            .await?;

        assert_eq!(ip, IpAddr::V4(Ipv4Addr::new(192, 168, 5, 100)));
        assert_eq!(
            mgr.lookup_id(client_id).await?,
            IpAddr::V4(Ipv4Addr::new(192, 168, 5, 100))
        );

        Ok(())
    }

    // DISCOVER - ACK
    // get lease on discover like in a rapid commit response
    #[tokio::test]
    #[traced_test]
    async fn test_first_available_ack() -> Result<()> {
        let mgr = IpManager::new($new.await?)?;
        let range = NetRange::new(
            Ipv4Addr::new(192, 168, 1, 100)..=Ipv4Addr::new(192, 168, 1, 255),
            LeaseTime::new(
                Duration::from_secs(5),
                Duration::from_secs(3),
                Duration::from_secs(10),
            ),
        );
        let mut network = Network::default();
        network
            .set_subnet("192.168.1.0/24".parse()?)
            .set_ranges(vec![range.clone()]);
        let client_id = &[1, 2, 3, 4, 5, 6];
        let expires_at = SystemTime::now() + Duration::from_secs(60);
        // go straight to lease
        let ip = mgr
            .reserve_first(
                &range,
                &network,
                client_id,
                expires_at,
                Some(IpState::Lease),
            )
            .await?;
        assert_eq!(ip, IpAddr::V4(Ipv4Addr::new(192, 168, 1, 100)));
        assert_eq!(
            mgr.lookup_id(client_id).await?,
            IpAddr::V4(Ipv4Addr::new(192, 168, 1, 100))
        );

        Ok(())
    }

    // do reserve and lease in 2 steps like usual
    #[tokio::test]
    #[traced_test]
    async fn test_lease() -> Result<()> {
        let mgr = IpManager::new($new.await?)?;
        let range = NetRange::new(
            Ipv4Addr::new(192, 168, 1, 100)..=Ipv4Addr::new(192, 168, 1, 255),
            LeaseTime::new(
                Duration::from_secs(5),
                Duration::from_secs(3),
                Duration::from_secs(10),
            ),
        );
        let mut network = Network::default();
        network
            .set_subnet("192.168.1.0/24".parse()?)
            .set_ranges(vec![range.clone()]);
        let client_id = &[1, 2, 3, 4, 5, 6];
        let expires_at = SystemTime::now() + Duration::from_secs(5);
        // reserve from range
        let ip = mgr
            .reserve_first(&range, &network, client_id, expires_at, None)
            .await?;
        assert_eq!(ip, IpAddr::V4(Ipv4Addr::new(192, 168, 1, 100)));

        // make lease
        mgr.try_lease([192, 168, 1, 100].into(), client_id, expires_at, &network)
            .await?;
        let ip = mgr.lookup_id(client_id).await?;
        assert_eq!(ip, IpAddr::V4(Ipv4Addr::new(192, 168, 1, 100)));

        Ok(())
    }

    // add some leases then select *
    #[tokio::test]
    #[traced_test]
    async fn test_select_all() -> Result<()> {
        let mgr = IpManager::new($new.await?)?;
        let range = NetRange::new(
            Ipv4Addr::new(192, 168, 1, 100)..=Ipv4Addr::new(192, 168, 1, 255),
            LeaseTime::new(
                Duration::from_secs(5),
                Duration::from_secs(3),
                Duration::from_secs(10),
            ),
        );
        let mut network = Network::default();
        network
            .set_subnet("192.168.1.0/24".parse()?)
            .set_ranges(vec![range.clone()]);
        let mut res = vec![];

        let expires_at = SystemTime::now() + Duration::from_secs(30);
        for i in 0..5 {
            let client_id = &[1, 1, 1, 1, 1, 1 + i];
            // reserve from range
            let ip = mgr
                .reserve_first(&range, &network, client_id, expires_at, None)
                .await?;
            assert_eq!(ip, IpAddr::V4(Ipv4Addr::new(192, 168, 1, 100 + i)));

            // make lease
            mgr.try_lease(ip, client_id, expires_at, &network).await?;
            let state = mgr.get(ip).await?.expect("not found");
            assert_eq!(
                state.as_ref().ip(),
                IpAddr::V4(Ipv4Addr::new(192, 168, 1, 100 + i))
            );
            assert_eq!(state.as_ref().id().unwrap(), &[1, 1, 1, 1, 1, 1 + i]);

            res.push(State::Leased(ClientInfo {
                ip: state.as_ref().ip(),
                id: Some(client_id.to_vec().clone()),
                // systtime we get back has no nano seconds
                expires_at: state.as_ref().expires_at(),
                network: network.subnet().into(),
                delegated_len: None,
            }));
        }

        let leases = mgr.select_all().await?;
        assert_eq!(
            leases.into_iter().collect::<HashSet<_>>(),
            res.into_iter().collect()
        );

        Ok(())
    }

    // do reserve and lease in 2 steps like usual
    #[tokio::test]
    #[traced_test]
    async fn test_lease_authoritative() -> Result<()> {
        let mgr = IpManager::new($new.await?)?;
        let range = NetRange::new(
            Ipv4Addr::new(192, 168, 1, 100)..=Ipv4Addr::new(192, 168, 1, 255),
            LeaseTime::new(
                Duration::from_secs(5),
                Duration::from_secs(3),
                Duration::from_secs(10),
            ),
        );
        let mut network = Network::default();
        network
            .set_subnet("192.168.1.0/24".parse()?)
            .set_ranges(vec![range.clone()])
            .set_authoritative(true);
        let client_id = &[1, 2, 3, 4, 5, 6];
        let expires_at = SystemTime::now() + Duration::from_secs(1);
        // reserve from range, expires in 1s
        let ip = mgr
            .reserve_first(&range, &network, client_id, expires_at, None)
            .await?;
        assert_eq!(ip, IpAddr::V4(Ipv4Addr::new(192, 168, 1, 100)));

        // different client makes a lease using just a REQUEST
        let client_id = &[1, 2, 3, 4, 5, 7];
        mgr.try_lease(
            [192, 168, 1, 101].into(),
            client_id,
            SystemTime::now() + Duration::from_secs(5),
            &network,
        )
        .await?;
        let ip = mgr.lookup_id(client_id).await?;
        assert_eq!(ip, IpAddr::V4(Ipv4Addr::new(192, 168, 1, 101)));

        tokio::time::sleep(Duration::from_secs(2)).await;

        // client 1's reserve expired, reserve it again
        let client_id = &[1, 2, 3, 4, 5, 8];
        let ip = mgr
            .reserve_first(&range, &network, client_id, expires_at, None)
            .await?;
        // ip 100 available now since client 1 never claimed it
        assert_eq!(ip, IpAddr::V4(Ipv4Addr::new(192, 168, 1, 100)));

        Ok(())
    }

    // reserve 2 ips then ack them both
    #[tokio::test]
    #[traced_test]
    async fn test_multiple_ranges() -> Result<()> {
        let mgr = IpManager::new($new.await?)?;
        let range_a = NetRange::new(
            Ipv4Addr::new(192, 168, 1, 100)..=Ipv4Addr::new(192, 168, 1, 255),
            LeaseTime::new(
                Duration::from_secs(5),
                Duration::from_secs(3),
                Duration::from_secs(10),
            ),
        );
        let range_b = NetRange::new(
            Ipv4Addr::new(10, 10, 1, 100)..=Ipv4Addr::new(10, 10, 1, 255),
            LeaseTime::new(
                Duration::from_secs(5),
                Duration::from_secs(3),
                Duration::from_secs(10),
            ),
        );
        let mut network_a = Network::default();
        network_a
            .set_subnet("192.168.1.0/24".parse()?)
            .set_ranges(vec![range_a.clone()]);
        let mut network_b = Network::default();
        network_b
            .set_subnet("10.10.1.0/24".parse()?)
            .set_ranges(vec![range_b.clone()]);
        // reserve from range a
        {
            let client_id = &[1, 2, 3, 4, 5, 6];
            let expires_at = SystemTime::now() + Duration::from_secs(5);
            let ip = mgr
                .reserve_first(&range_a, &network_a, client_id, expires_at, None)
                .await?;
            assert_eq!(ip, IpAddr::V4(Ipv4Addr::new(192, 168, 1, 100)));
        }
        // reserve from range b
        {
            let client_id = &[2, 2, 3, 4, 5, 6];
            let expires_at = SystemTime::now() + Duration::from_secs(5);
            let ip = mgr
                .reserve_first(&range_b, &network_b, client_id, expires_at, None)
                .await?;
            assert_eq!(ip, IpAddr::V4(Ipv4Addr::new(10, 10, 1, 100)));
        }
        mgr.try_lease(
            [192, 168, 1, 100].into(),
            &[1, 2, 3, 4, 5, 6],
            SystemTime::now() + Duration::from_secs(60),
            &network_a,
        )
        .await?;
        assert_eq!(
            mgr.lookup_id(&[1, 2, 3, 4, 5, 6]).await?,
            IpAddr::V4(Ipv4Addr::new(192, 168, 1, 100))
        );
        // make other range lease
        mgr.try_lease(
            [10, 10, 1, 100].into(),
            &[2, 2, 3, 4, 5, 6],
            SystemTime::now() + Duration::from_secs(60),
            &network_b,
        )
        .await?;
        assert_eq!(
            mgr.lookup_id(&[2, 2, 3, 4, 5, 6]).await?,
            IpAddr::V4(Ipv4Addr::new(10, 10, 1, 100))
        );

        Ok(())
    }

    // programmatically fill a range
    #[tokio::test]
    #[traced_test]
    async fn test_fill_range() -> Result<()> {
        let mgr = IpManager::new($new.await?)?;
        let range = NetRange::new(
            Ipv4Addr::new(192, 168, 1, 100)..=Ipv4Addr::new(192, 168, 1, 255),
            LeaseTime::new(
                Duration::from_secs(5),
                Duration::from_secs(3),
                Duration::from_secs(10),
            ),
        );
        let mut network = Network::default();
        network
            .set_subnet("192.168.1.0/24".parse()?)
            .set_ranges(vec![range.clone()]);

        // fill up range with new clients
        for range_ip in range.iter() {
            let client_id = (1..6).map(|_| rand::random()).collect::<Vec<u8>>();
            let expires_at = SystemTime::now() + Duration::from_secs(60);
            let ip = mgr
                .reserve_first(&range, &network, &client_id, expires_at, None)
                .await?;
            assert_eq!(range_ip, ip);
            assert_eq!(mgr.lookup_id(&client_id).await?, range_ip);
        }

        // range is empty, should error
        let expires_at = SystemTime::now() + Duration::from_secs(60);
        let ip = mgr
            .reserve_first(&range, &network, &[2, 3, 4, 6, 6], expires_at, None)
            .await;
        assert!(ip.is_err());

        Ok(())
    }

    // test RELEASE
    #[tokio::test]
    #[traced_test]
    async fn test_release_ip() -> Result<()> {
        let mgr = IpManager::new($new.await?)?;
        let range = NetRange::new(
            Ipv4Addr::new(192, 168, 1, 100)..=Ipv4Addr::new(192, 168, 1, 255),
            LeaseTime::new(
                Duration::from_secs(5),
                Duration::from_secs(3),
                Duration::from_secs(10),
            ),
        );
        let mut network = Network::default();
        network
            .set_subnet("192.168.1.0/24".parse()?)
            .set_ranges(vec![range.clone()]);

        // lease an IP
        let client_id = (1..6).map(|_| rand::random()).collect::<Vec<u8>>();
        let expires_at = SystemTime::now() + Duration::from_secs(60);
        let ip = mgr
            .reserve_first(
                &range,
                &network,
                &client_id,
                expires_at,
                Some(IpState::Lease),
            )
            .await?;
        assert_eq!(mgr.lookup_id(&client_id).await?, ip);

        // release IP
        let info = mgr.release_ip(ip, &client_id).await?;
        assert_eq!(
            info.unwrap().ip,
            IpAddr::V4(Ipv4Addr::new(192, 168, 1, 100))
        );

        // try a new client, should get the same IP
        let client_id = (1..6).map(|_| rand::random()).collect::<Vec<u8>>();
        let expires_at = SystemTime::now() + Duration::from_secs(60);
        let _ip = mgr
            .reserve_first(
                &range,
                &network,
                &client_id,
                expires_at,
                Some(IpState::Lease),
            )
            .await?;
        assert_eq!(
            mgr.lookup_id(&client_id).await?,
            IpAddr::V4(Ipv4Addr::new(192, 168, 1, 100))
        );
        Ok(())
    }

    // test DECLINE
    #[tokio::test]
    #[traced_test]
    async fn test_probate_ip() -> Result<()> {
        let mgr = IpManager::new($new.await?)?;
        let range = NetRange::new(
            Ipv4Addr::new(192, 168, 1, 100)..=Ipv4Addr::new(192, 168, 1, 255),
            LeaseTime::new(
                Duration::from_secs(5),
                Duration::from_secs(3),
                Duration::from_secs(10),
            ),
        );
        let mut network = Network::default();
        network
            .set_subnet("192.168.1.0/24".parse()?)
            .set_ranges(vec![range.clone()]);

        // lease an IP
        let client_id = (1..6).map(|_| rand::random()).collect::<Vec<u8>>();
        let expires_at = SystemTime::now() + Duration::from_secs(60);
        let ip = mgr
            .reserve_first(
                &range,
                &network,
                &client_id,
                expires_at,
                Some(IpState::Lease),
            )
            .await?;
        assert_eq!(mgr.lookup_id(&client_id).await?, ip);

        // probate IP
        mgr.probate_ip(ip, &client_id, SystemTime::now() + Duration::from_secs(180))
            .await?;
        assert!(mgr.lookup_id(&client_id).await.is_err());

        // try a new client, should skip probated IP
        let client_id = (1..6).map(|_| rand::random()).collect::<Vec<u8>>();
        let expires_at = SystemTime::now() + Duration::from_secs(60);
        let _ip = mgr
            .reserve_first(
                &range,
                &network,
                &client_id,
                expires_at,
                Some(IpState::Lease),
            )
            .await?;
        assert_eq!(
            mgr.lookup_id(&client_id).await?,
            IpAddr::V4(Ipv4Addr::new(192, 168, 1, 101))
        );
        Ok(())
    }

    // test ping failure
    #[tokio::test]
    #[traced_test]
    async fn test_ping_fail() -> Result<()> {
        let mgr = IpManager::new($new.await?)?;
        let range = NetRange::new(
            Ipv4Addr::new(192, 168, 1, 100)..=Ipv4Addr::new(192, 168, 1, 255),
            LeaseTime::new(
                Duration::from_secs(5),
                Duration::from_secs(3),
                Duration::from_secs(10),
            ),
        );
        let mut network = Network::default();
        network
            .set_subnet("192.168.1.0/24".parse()?)
            .set_ranges(vec![range.clone()])
            .set_ping_check(true);
        // mark this IP as in-use in the DAD cache
        let ip = Ipv4Addr::new(192, 168, 1, 100);
        mgr.ping_insert(ip.into(), true).await;
        // lease an IP
        let client_id = (1..6).map(|_| rand::random()).collect::<Vec<u8>>();
        let expires_at = SystemTime::now() + Duration::from_secs(60);
        let _ip = mgr
            .reserve_first(
                &range,
                &network,
                &client_id,
                expires_at,
                Some(IpState::Lease),
            )
            .await?;
        assert_eq!(
            mgr.lookup_id(&client_id).await?,
            IpAddr::V4(Ipv4Addr::new(192, 168, 1, 101))
        );
        Ok(())
    }

    // test bad lookup
    #[tokio::test]
    #[traced_test]
    async fn test_bad_lookup() -> Result<()> {
        let mgr = IpManager::new($new.await?)?;
        let range = NetRange::new(
            Ipv4Addr::new(192, 168, 1, 100)..=Ipv4Addr::new(192, 168, 1, 255),
            LeaseTime::new(
                Duration::from_secs(5),
                Duration::from_secs(3),
                Duration::from_secs(10),
            ),
        );
        let mut network = Network::default();
        network
            .set_subnet("192.168.1.0/24".parse()?)
            .set_ranges(vec![range.clone()])
            .set_ping_check(true);

        // lease an IP
        let client_id = (1..6).map(|_| rand::random()).collect::<Vec<u8>>();

        assert!(mgr.lookup_id(&client_id).await.is_err());
        Ok(())
    }

    // the generalized allocator hands out v6 addresses from a v6 config pool
    // through the same reserve_first path used by v4.
    #[tokio::test]
    #[traced_test]
    async fn test_v6_reserve_first_generalized() -> Result<()> {
        use config::DhcpConfig;
        let cfg = DhcpConfig::parse_str(include_str!("../../config/sample/config_v6_pools.yaml"))
            .unwrap();
        let (_subnet, net) = cfg.v6().get_first().expect("a v6 network");
        let range = &net.ranges()[0];

        let mgr = IpManager::new($new.await?)?;
        let exp = SystemTime::now() + Duration::from_secs(60);

        // first two clients get sequential addresses from the pool start
        let a = mgr
            .reserve_first(range, net, &[1, 1, 1], exp, Some(IpState::Reserve))
            .await?;
        assert_eq!(a, IpAddr::V6("2001:db8:1::100".parse()?));
        let b = mgr
            .reserve_first(range, net, &[2, 2, 2], exp, Some(IpState::Reserve))
            .await?;
        assert_eq!(b, IpAddr::V6("2001:db8:1::101".parse()?));

        // the reserved v6 binding is found by DUID+IAID identity, and not by the
        // v4 identity lookup
        assert_eq!(mgr.held_v6(&[1, 1, 1]).await?[0].as_ref().ip(), a);
        assert!(mgr.lookup_id(&[1, 1, 1]).await.is_err());

        // commit the lease (Request/Reply) and confirm it persists as Leased
        mgr.try_lease(a, &[1, 1, 1], exp, net).await?;
        assert!(matches!(mgr.get(a).await?, Some(State::Leased(_))));
        Ok(())
    }

    // renew() extends an existing binding but never creates one (Renew/Rebind)
    #[tokio::test]
    #[traced_test]
    async fn test_renew_extends_only_existing() -> Result<()> {
        use config::DhcpConfig;
        let cfg = DhcpConfig::parse_str(include_str!("../../config/sample/config_v6_pools.yaml"))
            .unwrap();
        let (_subnet, net) = cfg.v6().get_first().expect("a v6 network");
        let range = &net.ranges()[0];

        let mgr = IpManager::new($new.await?)?;
        let now = SystemTime::now();
        let ip = mgr
            .reserve_first(
                range,
                net,
                &[7, 7, 7],
                now + Duration::from_secs(60),
                Some(IpState::Lease),
            )
            .await?;

        // existing (ip,id) -> extended
        let later = now + Duration::from_secs(120);
        assert_eq!(mgr.renew(ip, &[7, 7, 7], later).await?, Some(ip));
        // wrong id -> no binding created/extended
        assert_eq!(mgr.renew(ip, &[9, 9, 9], later).await?, None);
        // address we don't hold -> None (no insert)
        let other = IpAddr::V6("2001:db8:1::105".parse()?);
        assert_eq!(mgr.renew(other, &[7, 7, 7], later).await?, None);
        assert!(
            mgr.get(other).await?.is_none(),
            "renew must not create a binding"
        );
        Ok(())
    }

    /// `renew_as` extends a running entry of the client, under its old or its new
    /// identifier, and keeps it under the new one. It never adds or takes one over.
    #[tokio::test]
    async fn renew_as_extends_only_the_clients_own() -> Result<()> {
        let db = $new.await?;
        let mgr = IpManager::new(db.clone())?;
        let (old, new, other): (&[u8], &[u8], &[u8]) = (&[1], &[2], &[3]);
        let ip = IpAddr::V4(Ipv4Addr::new(10, 16, 20, 1));
        let now = SystemTime::now();
        let (hour, minute) = (Duration::from_secs(3600), Duration::from_secs(60));
        let (lease, offer, probation) = (IpState::Lease, IpState::Reserve, IpState::Probate);
        for (owner, state, expires_at, extended) in [
            (old, lease, now + minute, true),
            (old, offer, now + minute, true),
            // moved by an earlier message of the client
            (new, lease, now + minute, true),
            (old, lease, now - minute, false),
            (new, lease, now - minute, false),
            (other, lease, now + minute, false),
            (other, lease, now - minute, false),
            (&[], probation, now + minute, false),
        ] {
            let what = format!("{owner:?} {state:?} {extended}");
            db.delete(ip).await?;
            db.insert(ip, ip, owner, expires_at, Some(state)).await?;
            let before = mgr.get(ip).await?;
            let got = mgr.renew_as(ip, old, now + hour, new).await?;
            assert_eq!(got, extended.then_some(ip), "{what}");
            let after = mgr.get(ip).await?;
            if !extended {
                assert_eq!(after, before, "{what}");
                continue;
            }
            let Some(State::Leased(info)) = after else {
                panic!("{what}: {after:?}");
            };
            assert_eq!(info.id(), Some(new), "{what}");
            assert!(info.expires_at() > now + hour - minute, "{what}");
        }
        // no entry
        db.delete(ip).await?;
        for id in [old, new] {
            assert_eq!(mgr.renew_as(ip, id, now + hour, new).await?, None);
        }
        assert!(mgr.select_all().await?.is_empty());
        Ok(())
    }

    /// A lease that moves to another identifier of the client doesn't end earlier.
    #[tokio::test]
    async fn renewal_under_another_id_keeps_the_end() -> Result<()> {
        let db = $new.await?;
        let mgr = IpManager::new(db.clone())?;
        let (old, new): (&[u8], &[u8]) = (&[11], &[1]);
        let lease = Some(IpState::Lease);
        for ip in [RESERVED, "2001:db8::50".parse()?] {
            for claim in [false, true] {
                db.delete(ip).await?;
                db.insert(ip, ip, old, in_secs(1000), lease).await?;
                let end = mgr.get(ip).await?.map(|state| state.as_ref().expires_at());
                if claim {
                    mgr.claim_ip(ip, ip, new, Some(old), in_secs(60), lease).await?;
                } else {
                    assert_eq!(mgr.renew_as(ip, old, in_secs(60), new).await?, Some(ip));
                }
                let Some(State::Leased(info)) = mgr.get(ip).await? else {
                    panic!("{ip} {claim}: not leased");
                };
                assert_eq!(info.id(), Some(new), "{ip} {claim}");
                assert_eq!(Some(info.expires_at()), end, "{ip} {claim}");
            }
        }
        Ok(())
    }

    /// Messages of one client that are handled at once, by several servers: each extends
    /// the entry, whichever moves it to the new identifier. Other clients that ask for
    /// the address at the same time don't get it, and there is one entry in the end.
    #[tokio::test]
    async fn renew_as_at_once() -> Result<()> {
        const MESSAGES: u8 = 8;
        let db = $new.await?;
        let mgr = IpManager::new(db.clone())?;
        let (old, new): (&[u8], &[u8]) = (&[1], &[2]);
        for expired in [false, true] {
            db.delete(RESERVED).await?;
            let end = if expired { SystemTime::now() - Duration::from_secs(10) } else { in_secs(60) };
            db.insert(RESERVED, RESERVED_NET, old, end, Some(IpState::Lease)).await?;
            let barrier = Arc::new(tokio::sync::Barrier::new(2 * MESSAGES as usize));
            let (mut own, mut others) = (Vec::new(), Vec::new());
            for n in 0..MESSAGES {
                let (mgr_own, barrier_own) = (mgr.clone(), Arc::clone(&barrier));
                own.push(tokio::spawn(async move {
                    barrier_own.wait().await;
                    mgr_own.renew_as(RESERVED, old, in_secs(3600), new).await
                }));
                let (mgr, barrier) = (mgr.clone(), Arc::clone(&barrier));
                others.push(tokio::spawn(async move {
                    barrier.wait().await;
                    let id = [100 + n];
                    let lease = Some(IpState::Lease);
                    mgr.claim_ip(RESERVED, RESERVED_NET, &id, None, in_secs(3600), lease).await
                }));
            }
            for task in own {
                let renewed = task.await??;
                assert_eq!(renewed, (!expired).then_some(RESERVED), "expired: {expired}");
            }
            let mut winners = 0;
            for task in others {
                match task.await? {
                    Ok(()) => winners += 1,
                    Err(IpError::AddrInUse(_)) => {}
                    Err(err) => return Err(err.into()),
                }
            }
            assert_eq!(winners, usize::from(expired));
            let entries = mgr.select_all().await?;
            let [State::Leased(info)] = &entries[..] else {
                panic!("{entries:?}");
            };
            assert_eq!(info.id() == Some(new), !expired, "{info:?}");
            assert_ne!(info.id(), Some(old));
        }
        Ok(())
    }

    // IA_PD: delegate /64s from a /56 pool, reuse per client, renew, release
    #[tokio::test]
    #[traced_test]
    async fn test_allocate_pd() -> Result<()> {
        use config::DhcpConfig;
        let cfg = DhcpConfig::parse_str(include_str!("../../config/sample/config_v6_pools.yaml"))
            .unwrap();
        let (_subnet, net) = cfg.v6().get_first().expect("a v6 network");
        let pool = &net.pd_pools()[0]; // 2001:db8:100::/56 delegating /64
        let subnet = IpAddr::V6(net.full_subnet().network());

        let mgr = IpManager::new($new.await?)?;
        let exp = SystemTime::now() + Duration::from_secs(60);

        // sequential clients get consecutive /64s from the pool start
        let (p1, len) = mgr
            .allocate_pd(pool, subnet, &[1, 1, 1], exp, IpState::Lease, &[])
            .await?
            .unwrap();
        assert_eq!(len, 64);
        assert_eq!(p1, "2001:db8:100::".parse::<Ipv6Addr>()?);
        let (p2, _) = mgr
            .allocate_pd(pool, subnet, &[2, 2, 2], exp, IpState::Lease, &[])
            .await?
            .unwrap();
        assert_eq!(p2, "2001:db8:100:1::".parse::<Ipv6Addr>()?);

        // same client reuses its delegation
        let (p1b, _) = mgr
            .allocate_pd(pool, subnet, &[1, 1, 1], exp, IpState::Lease, &[])
            .await?
            .unwrap();
        assert_eq!(p1b, p1);

        // renew extends, release frees
        let later = exp + Duration::from_secs(60);
        assert_eq!(
            mgr.renew_pd(IpAddr::V6(p1), 64, &[1, 1, 1], later).await?,
            Some(IpAddr::V6(p1))
        );
        assert!(
            mgr.release_pd(IpAddr::V6(p1), 64, &[1, 1, 1])
                .await?
                .is_some()
        );
        // renewing a released prefix returns None (no binding)
        assert_eq!(
            mgr.renew_pd(IpAddr::V6(p1), 64, &[1, 1, 1], later).await?,
            None
        );
        Ok(())
    }

    const RESERVED: IpAddr = IpAddr::V4(Ipv4Addr::new(10, 14, 0, 50));
    const RESERVED_NET: IpAddr = IpAddr::V4(Ipv4Addr::new(10, 14, 0, 0));

    fn in_secs(secs: u64) -> SystemTime {
        SystemTime::now() + Duration::from_secs(secs)
    }

    // claim_ip takes a free or expired address and extends the client's own
    #[tokio::test]
    async fn claim_ip_free_expired_and_own() -> Result<()> {
        let db = $new.await?;
        let mgr = IpManager::new(db.clone())?;
        let reserve = Some(IpState::Reserve);
        mgr.claim_ip(RESERVED, RESERVED_NET, &[1], None, in_secs(60), reserve).await?;
        assert!(matches!(mgr.get(RESERVED).await?, Some(State::Reserved(_))));
        // own: extended and leased
        mgr.claim_ip(RESERVED, RESERVED_NET, &[1], None, in_secs(600), Some(IpState::Lease)).await?;
        let Some(State::Leased(info)) = mgr.get(RESERVED).await? else {
            panic!("not leased");
        };
        assert_eq!(info.id(), Some(&[1][..]));
        assert!(info.expires_at() > in_secs(300));

        // expired: another client's lease has ended
        db.delete(RESERVED).await?;
        let ended = SystemTime::now() - Duration::from_secs(10);
        db.insert(RESERVED, RESERVED_NET, &[2], ended, Some(IpState::Lease)).await?;
        mgr.claim_ip(RESERVED, RESERVED_NET, &[1], None, in_secs(60), reserve).await?;
        assert_eq!(mgr.lookup_id(&[1]).await?, RESERVED);
        Ok(())
    }

    // a live lease, offer or probation of someone else is never taken over
    #[tokio::test]
    async fn claim_ip_held_by_another() -> Result<()> {
        let db = $new.await?;
        let mgr = IpManager::new(db.clone())?;
        let claim = || mgr.claim_ip(RESERVED, RESERVED_NET, &[1], Some(&[11]), in_secs(60), None);
        for state in [IpState::Lease, IpState::Reserve] {
            db.delete(RESERVED).await?;
            db.insert(RESERVED, RESERVED_NET, &[2], in_secs(60), Some(state)).await?;
            assert!(matches!(claim().await, Err(IpError::AddrInUse(RESERVED))));
            assert_eq!(mgr.lookup_id(&[2]).await?, RESERVED);
        }
        mgr.probate_ip(RESERVED, &[2], in_secs(60)).await?;
        assert!(matches!(claim().await, Err(IpError::AddrInUse(RESERVED))));
        assert!(matches!(mgr.get(RESERVED).await?, Some(State::Probated(_))));
        Ok(())
    }

    // the client already leases the address under its client identifier
    #[tokio::test]
    async fn claim_ip_held_under_the_other_id() -> Result<()> {
        let mgr = IpManager::new($new.await?)?;
        let lease = Some(IpState::Lease);
        mgr.claim_ip(RESERVED, RESERVED_NET, &[11], None, in_secs(60), lease).await?;
        mgr.claim_ip(RESERVED, RESERVED_NET, &[1], Some(&[11]), in_secs(60), lease).await?;
        assert_eq!(mgr.lookup_id(&[1]).await?, RESERVED);
        assert!(mgr.lookup_id(&[11]).await.is_err());
        Ok(())
    }

    // several clients or replicas: whether the address is free or expired, one
    // gets it, and the others learn that it is in use
    #[tokio::test]
    async fn claim_ip_concurrent_claims_have_one_winner() -> Result<()> {
        const CLIENTS: u8 = 16;
        let db = $new.await?;
        let mgr = IpManager::new(db.clone())?;
        for expired in [false, true] {
            db.delete(RESERVED).await?;
            if expired {
                let ended = SystemTime::now() - Duration::from_secs(10);
                db.insert(RESERVED, RESERVED_NET, &[0xff], ended, Some(IpState::Lease)).await?;
            }
            let barrier = Arc::new(tokio::sync::Barrier::new(CLIENTS as usize));
            let mut tasks = Vec::new();
            for client in 0..CLIENTS {
                let (mgr, barrier) = (mgr.clone(), Arc::clone(&barrier));
                tasks.push(tokio::spawn(async move {
                    barrier.wait().await;
                    mgr.claim_ip(RESERVED, RESERVED_NET, &[client], None, in_secs(60), None).await
                }));
            }
            let mut winners = 0;
            for task in tasks {
                match task.await? {
                    Ok(()) => winners += 1,
                    Err(IpError::AddrInUse(_)) => {}
                    Err(err) => return Err(err.into()),
                }
            }
            assert_eq!(winners, 1, "expired: {expired}");
        }
        Ok(())
    }

    // only a lease of another client makes an address taken, not a failure to add
    // one, for which the client must not get a NAK
    #[tokio::test]
    async fn try_lease_tells_failure_from_address_in_use() -> Result<()> {
        let db = $new.await?;
        let mgr = IpManager::new(db.clone())?;
        let mut network = Network::default();
        network.set_subnet("10.14.0.0/24".parse()?).set_authoritative(true);
        let free = IpAddr::V4(Ipv4Addr::new(10, 14, 0, 51));
        db.insert(RESERVED, RESERVED_NET, &[2], in_secs(60), Some(IpState::Lease)).await?;
        db.fail_inserts_for_test().await;
        let lease = async |ip| mgr.try_lease(ip, &[1], in_secs(60), &network).await;
        let taken = lease(RESERVED).await;
        assert!(matches!(taken, Err(IpError::AddrInUse(RESERVED))), "{taken:?}");
        let failed = lease(free).await;
        assert!(matches!(failed, Err(IpError::DbError(_))), "{failed:?}");
        Ok(())
    }

    // a prefix that is excluded, or of another pool, is not reused, and one that
    // can be is found among several
    #[tokio::test]
    async fn allocate_pd_reuses_a_prefix_of_the_pool() -> Result<()> {
        use config::DhcpConfig;
        let mgr = IpManager::new($new.await?)?;
        let cfg = DhcpConfig::parse_str(
            "
v6:
    server_id: { type: LL, identifier: 'fe80::1', persist: false }
    networks:
        2001:db8:1::/64:
            config: { lease_time: { default: 3600 }, preferred_time: { default: 3600 } }
            pd_pools:
                - { prefix: '2001:db8:100::/56', delegated_len: 60, except: [ '2001:db8:100:5::/64' ] }
",
        )?;
        let (_, network) = cfg.v6().get_first().unwrap();
        let pool = &network.pd_pools()[0];
        let subnet = IpAddr::V6(network.subnet());
        let lease = IpState::Lease;
        for held in ["2001:db8:99::", "2001:db8:100::", "2001:db8:100:30::"] {
            let held = mgr.reserve_pd(held.parse()?, 60, subnet, &[1], in_secs(60), lease);
            assert!(held.await?.is_some());
        }
        let got = mgr.allocate_pd(pool, subnet, &[1], in_secs(60), lease, &[]).await?;
        assert_eq!(got, Some(("2001:db8:100:30::".parse()?, 60)));
        // the first one of the pool contains the excluded prefix
        let got = mgr.allocate_pd(pool, subnet, &[2], in_secs(60), lease, &[]).await?;
        assert_eq!(got, Some(("2001:db8:100:10::".parse()?, 60)));
        Ok(())
    }

    /// Two ranges, of one address and of two, and a pool of /60 prefixes.
    const V6_CONFIG: &str = "
v6:
    server_id: { type: LL, identifier: 'fe80::1', persist: false }
    networks:
        2001:db8:1::/64:
            ping_check: PING
            ping_timeout_ms: 10
            config: { lease_time: { default: 3600 }, preferred_time: { default: 3600 } }
            ranges:
                - { start: '2001:db8:1::100', end: '2001:db8:1::100', options: { values: {} } }
                - { start: '2001:db8:1::200', end: '2001:db8:1::201', options: { values: {} } }
            pd_pools:
                - { prefix: '2001:db8:100::/56', delegated_len: 60 }
";

    /// The same ranges in DHCPv4.
    const V4_CONFIG: &str = "
v4:
    networks:
        10.14.1.0/24:
            ping_check: PING
            ping_timeout_ms: 10
            ranges:
                - { start: 10.14.1.1, end: 10.14.1.1, options: { values: {} } }
                - { start: 10.14.1.10, end: 10.14.1.11, options: { values: {} } }
";

    /// The config with or without `ping_check`
    fn config(yaml: &str, ping_check: bool) -> config::DhcpConfig {
        config::DhcpConfig::parse_str(yaml.replace("PING", &ping_check.to_string())).unwrap()
    }

    // `id` has a lease of `own`, the first address of `range`
    async fn offers_the_live_lease<S: Storage>(
        db: &S,
        mgr: &IpManager<S>,
        network: &impl NetworkParams,
        range: &(impl Pool + fmt::Debug),
        id: &[u8],
    ) -> Result<()> {
        let (own, subnet) = (range.start(), network.subnet());
        let offer = Some(IpState::Reserve);
        db.insert(own, subnet, id, in_secs(1000), Some(IpState::Lease)).await?;
        let before = mgr.get(own).await?;
        assert!(matches!(before, Some(State::Leased(_))));
        mgr.try_ip(own, subnet, id, in_secs(60), network, offer).await?;
        assert_eq!(mgr.get(own).await?, before);
        let got = mgr
            .reserve_first_except(range, network, id, in_secs(60), offer, HashSet::new())
            .await?;
        assert_eq!(got, own);
        assert_eq!(mgr.get(own).await?, before);
        Ok(())
    }

    // a client that is offered an address or prefix it has a lease of by now gets
    // that one, and the lease stays as it is
    #[tokio::test]
    async fn offer_returns_the_live_lease() -> Result<()> {
        let db = $new.await?;
        let mgr = IpManager::new(db.clone())?;
        let cfg = config(V6_CONFIG, false);
        let (_, network) = cfg.v6().get_first().unwrap();
        let (subnet, id) = (IpAddr::V6(network.subnet()), &[1]);

        for range in network.ranges() {
            offers_the_live_lease(&db, &mgr, network, range, id).await?;
        }

        let (own, reserve) = ("2001:db8:100:20::".parse()?, IpState::Reserve);
        let lease = Some(IpState::Lease);
        db.claim_pd(IpAddr::V6(own), 60, subnet, id, in_secs(1000), lease).await?;
        let before = db.get_pd(IpAddr::V6(own), 60).await?;
        let got = mgr.reserve_pd(own, 60, subnet, id, in_secs(60), reserve).await?;
        assert_eq!(got, Some((own, 60)));
        assert_eq!(db.get_pd(IpAddr::V6(own), 60).await?, before);
        let pool = &network.pd_pools()[0];
        let got = mgr.allocate_pd(pool, subnet, id, in_secs(60), reserve, &[]).await?;
        assert_eq!(got, Some((own, 60)));
        assert_eq!(db.get_pd(IpAddr::V6(own), 60).await?, before);
        Ok(())
    }

    #[tokio::test]
    async fn v4_offer_returns_the_live_lease() -> Result<()> {
        let db = $new.await?;
        let mgr = IpManager::new(db.clone())?;
        let cfg = config(V4_CONFIG, false);
        let (_, network) = cfg.v4().get_first().unwrap();
        for range in network.ranges() {
            offers_the_live_lease(&db, &mgr, network, range, &[1]).await?;
        }
        // a reserved address, which is claimed under `[1]`
        let lease = Some(IpState::Lease);
        for (owner, also) in [(1, None), (1, Some(&[11][..])), (11, Some(&[11][..]))] {
            for state in [Some(IpState::Reserve), None] {
                db.delete(RESERVED).await?;
                db.insert(RESERVED, RESERVED_NET, &[owner], in_secs(1000), lease).await?;
                let before = mgr.get(RESERVED).await?;
                mgr.claim_ip(RESERVED, RESERVED_NET, &[1], also, in_secs(60), state).await?;
                assert_eq!(mgr.get(RESERVED).await?, before, "{owner} {also:?} {state:?}");
            }
        }
        // the REQUEST moves the lease to the key
        mgr.claim_ip(RESERVED, RESERVED_NET, &[1], Some(&[11]), in_secs(60), lease).await?;
        let Some(State::Leased(info)) = mgr.get(RESERVED).await? else {
            panic!("not leased");
        };
        assert_eq!(info.id(), Some(&[1][..]));
        Ok(())
    }

    // holding an address for an offer never shortens a lease, and it has to be the
    // client's
    #[tokio::test]
    async fn hold_keeps_the_later_end_of_a_lease() -> Result<()> {
        let db = $new.await?;
        let mgr = IpManager::new(db.clone())?;
        let ip = Ipv4Addr::new(10, 14, 0, 50);
        // who has the address, as what and for how long, and how long after that
        for (owner, state, left, held) in [
            (1, IpState::Lease, 1000, Some(1000)),
            (1, IpState::Lease, 20, Some(60)),
            (1, IpState::Reserve, 20, Some(60)),
            (1, IpState::Lease, -10, None),
            (2, IpState::Lease, 1000, None),
            (2, IpState::Lease, -10, None),
        ] {
            let what = format!("{owner} {state:?} {left}");
            let past = SystemTime::now() - Duration::from_secs(100);
            let end = |secs: i64| past + Duration::from_secs((100 + secs) as u64);
            db.delete(RESERVED).await?;
            db.insert(RESERVED, RESERVED_NET, &[owner], end(left), Some(state)).await?;
            let before = mgr.get(RESERVED).await?.unwrap();
            let got = mgr.hold(ip, &[1], end(60)).await?;
            assert_eq!(got, held.map(|_| RESERVED), "{what}");
            let after = mgr.get(RESERVED).await?.unwrap();
            let Some(held) = held else {
                assert_eq!(after, before, "{what}");
                continue;
            };
            assert_eq!(matches!(after, State::Leased(_)), state == IpState::Lease, "{what}");
            let info = after.as_ref();
            assert_eq!(info.id(), Some(&[1][..]), "{what}");
            // stored in whole seconds
            let off = match info.expires_at().duration_since(end(held)) {
                Ok(later) => later,
                Err(earlier) => earlier.duration(),
            };
            assert!(off < Duration::from_secs(5), "{what}: {off:?}");
        }
        // there is nothing to hold
        db.delete(RESERVED).await?;
        assert_eq!(mgr.hold(ip, &[1], in_secs(60)).await?, None);
        assert_eq!(mgr.get(RESERVED).await?, None);
        Ok(())
    }

    // an address that the client has a lease of is not probed when it is offered: the
    // host that answers may be the client itself
    #[tokio::test]
    async fn probe_answered_by_the_client_keeps_its_lease() -> Result<()> {
        let cfg = config(V6_CONFIG, true);
        let (_, network) = cfg.v6().get_first().unwrap();
        probes_all_but_the_live_lease($new.await?, network, &network.ranges()[1]).await?;
        let cfg = config(V4_CONFIG, true);
        let (_, network) = cfg.v4().get_first().unwrap();
        probes_all_but_the_live_lease($new.await?, network, &network.ranges()[1]).await
    }

    // `range` has two addresses
    async fn probes_all_but_the_live_lease<S: Storage + Clone>(
        db: S,
        network: &impl NetworkParams,
        range: &(impl Pool + fmt::Debug),
    ) -> Result<()> {
        let mgr = IpManager::new(db.clone())?;
        let (subnet, id) = (network.subnet(), &[1]);
        let (offer, lease) = (Some(IpState::Reserve), Some(IpState::Lease));
        let (first, second) = (range.start(), range.end());

        for known_in_use in [false, true] {
            if known_in_use {
                mgr.ping_insert(first, true).await;
            }
            for state in [offer, None] {
                db.delete(first).await?;
                db.insert(first, subnet, id, in_secs(1000), lease).await?;
                let before = mgr.get(first).await?;
                let got = mgr.reserve_first(range, network, id, in_secs(60), state).await?;
                assert_eq!(got, first, "{state:?}");
                assert_eq!(mgr.get(first).await?, before, "{state:?}");
                // the result of a probe would be there
                assert_eq!(mgr.ping_cache.contains_key(&first), known_in_use, "{state:?}");
            }
        }
        // whichever of its identifiers the lease is under, but not under another's
        for (ids, good) in [([&[1][..], &[11]], true), ([&[11], &[1]], true), ([&[11], &[2]], false)] {
            db.delete(first).await?;
            db.insert(first, subnet, id, in_secs(1000), lease).await?;
            let got = mgr.ping_check_for(first, &ids, offer, network).await;
            assert_eq!(got.is_ok(), good, "{ids:?}: {got:?}");
            let kept = matches!(mgr.get(first).await?, Some(State::Leased(_)));
            assert_eq!(kept, good, "{ids:?}");
        }
        // nor when it has ended
        db.delete(first).await?;
        let past = SystemTime::now() - Duration::from_secs(10);
        db.insert(first, subnet, id, past, lease).await?;
        let got = mgr.ping_check_for(first, &[id], offer, network).await;
        assert!(matches!(got, Err(IpError::AddrInUse(_))), "{got:?}");
        mgr.ping_insert(second, false).await;

        // but an address that is only offered is given up, and so is one the client
        // is about to lease
        for (stored, state) in [(offer, offer), (offer, lease), (lease, lease)] {
            for ip in [first, second] {
                db.delete(ip).await?;
            }
            db.insert(first, subnet, id, in_secs(1000), stored).await?;
            let got = mgr.reserve_first(range, network, id, in_secs(60), state).await?;
            assert_eq!(got, second, "{stored:?} {state:?}");
            let probated = mgr.get(first).await?;
            assert!(matches!(probated, Some(State::Probated(_))), "{probated:?}");
        }

        // and so is one that had no entry
        db.delete(first).await?;
        let got = mgr.try_ip(first, subnet, id, in_secs(60), network, offer).await;
        assert!(matches!(got, Err(IpError::AddrInUse(_))), "{got:?}");
        assert!(matches!(mgr.get(first).await?, Some(State::Probated(_))));
        Ok(())
    }

    /// A network that tells when a probe is about to start.
    struct Probed<'a, N> {
        network: &'a N,
        starts: tokio::sync::Notify,
    }

    impl<N: NetworkParams> NetworkParams for Probed<'_, N> {
        fn subnet(&self) -> IpAddr {
            self.network.subnet()
        }
        fn authoritative(&self) -> bool {
            self.network.authoritative()
        }
        fn ping_check(&self) -> bool {
            self.network.ping_check()
        }
        fn ping_timeout(&self) -> Duration {
            self.starts.notify_one();
            self.network.ping_timeout()
        }
        fn probation_period(&self) -> Duration {
            self.network.probation_period()
        }
    }

    // a lease that is stored while the probe is under way says nothing about who
    // answers it: the address goes on probation, as it does without the lease
    #[tokio::test]
    async fn address_leased_during_the_probe_goes_on_probation() -> Result<()> {
        let (v4, v6) = (config(V4_CONFIG, true), config(V6_CONFIG, true));
        let (_, v4) = v4.v4().get_first().unwrap();
        let (_, v6) = v6.v6().get_first().unwrap();
        // an address without an entry, and one with an expired lease of another client
        for (recycled, leased) in [(false, false), (false, true), (true, false), (true, true)] {
            let ip = "10.14.1.1".parse()?;
            leased_during_the_probe($new.await?, v4, ip, recycled, leased).await?;
            let ip = "2001:db8:1::100".parse()?;
            leased_during_the_probe($new.await?, v6, ip, recycled, leased).await?;
        }
        Ok(())
    }

    async fn leased_during_the_probe<S: Storage + Clone>(
        db: S,
        network: &impl NetworkParams,
        ip: IpAddr,
        recycled: bool,
        leased: bool,
    ) -> Result<()> {
        let what = format!("{ip}, recycled: {recycled}, leased: {leased}");
        let subnet = network.subnet();
        let mgr = IpManager::new(db.clone())?;
        if recycled {
            let past = SystemTime::now() - Duration::from_secs(10);
            db.insert(ip, subnet, &[2], past, Some(IpState::Lease)).await?;
        }
        // the probe of the offer waits for this one, which finds the address in use
        let (started, is_started) = tokio::sync::oneshot::channel::<()>();
        let (answer, answered) = tokio::sync::oneshot::channel::<()>();
        let cache = mgr.ping_cache.clone();
        let probe = tokio::spawn(async move {
            let answered = async {
                let _ = started.send(());
                answered.await.is_ok()
            };
            cache.get_with(ip, answered).await
        });
        is_started.await?;
        let network = Probed { network, starts: tokio::sync::Notify::new() };
        let offer = mgr.try_ip(ip, subnet, &[1], in_secs(60), &network, Some(IpState::Reserve));
        let meanwhile = async {
            tokio::time::timeout(Duration::from_secs(10), network.starts.notified()).await?;
            let offered = db.get(ip).await?;
            assert!(matches!(offered, Some(State::Reserved(_))), "{what}: {offered:?}");
            if leased {
                let lease = Some(IpState::Lease);
                assert!(db.update_expired(ip, lease, &[1], in_secs(1000)).await?, "{what}");
            }
            answer.send(()).unwrap();
            Result::Ok(())
        };
        let (got, meanwhile) = tokio::join!(offer, meanwhile);
        meanwhile?;
        assert!(probe.await?, "{what}");
        assert!(matches!(got, Err(IpError::AddrInUse(_))), "{what}: {got:?}");
        let after = db.get(ip).await?;
        assert!(matches!(after, Some(State::Probated(_))), "{what}: {after:?}");
        Ok(())
    }

    // the entry is read before the probe of an offer, and if that fails there is
    // neither a probe nor a verdict on the address. Nothing is read otherwise.
    #[tokio::test]
    async fn only_the_probe_of_an_offer_reads_the_entry() -> Result<()> {
        let db = $new.await?;
        let mgr = IpManager::new(db.clone())?;
        db.fail_for_test().await;
        for ping_check in [true, false] {
            let (v4, v6) = (config(V4_CONFIG, ping_check), config(V6_CONFIG, ping_check));
            let (_, v4) = v4.v4().get_first().unwrap();
            let (_, v6) = v6.v6().get_first().unwrap();
            reads_the_entry_for_an_offer(&mgr, v4, "10.14.1.1".parse()?).await?;
            reads_the_entry_for_an_offer(&mgr, v6, "2001:db8:1::100".parse()?).await?;
        }
        Ok(())
    }

    async fn reads_the_entry_for_an_offer<S: Storage>(
        mgr: &IpManager<S>,
        network: &impl NetworkParams,
        ip: IpAddr,
    ) -> Result<()> {
        mgr.ping_cache.invalidate(&ip).await;
        for state in [Some(IpState::Reserve), None] {
            let got = mgr.ping_check_for(ip, &[&[1]], state, network).await;
            if network.ping_check() {
                assert!(matches!(got, Err(IpError::DbError(_))), "{ip} {state:?}: {got:?}");
            } else {
                assert!(got.is_ok(), "{ip} {state:?}: {got:?}");
            }
            assert!(!mgr.ping_cache.contains_key(&ip), "{ip} {state:?}");
        }
        mgr.ping_insert(ip, false).await;
        mgr.ping_check_for(ip, &[&[1]], Some(IpState::Lease), network).await?;
        Ok(())
    }

    // the prefixes behind an exception are found, however large it is
    #[tokio::test]
    async fn allocate_pd_behind_a_large_exception() -> Result<()> {
        let mgr = IpManager::new($new.await?)?;
        let cfg = config::DhcpConfig::parse_str(
            "
v6:
    server_id: { type: LL, identifier: 'fe80::1', persist: false }
    networks:
        2001:db8:1::/64:
            config: { lease_time: { default: 3600 }, preferred_time: { default: 3600 } }
            pd_pools:
                - { prefix: '2001:db8::/32', delegated_len: 64, except: [ '2001:db8::/33' ] }
",
        )?;
        let (_, network) = cfg.v6().get_first().unwrap();
        let pool = &network.pd_pools()[0];
        let subnet = IpAddr::V6(network.subnet());
        for (client, prefix) in [(1, "2001:db8:8000::"), (2, "2001:db8:8000:1::")] {
            let got = mgr
                .allocate_pd(pool, subnet, &[client], in_secs(60), IpState::Reserve, &[])
                .await?;
            assert_eq!(got, Some((prefix.parse()?, 64)));
        }
        Ok(())
    }

    // a storage failure says nothing about the address or the range
    #[tokio::test]
    async fn storage_failure_is_reported_as_such() -> Result<()> {
        let db = $new.await?;
        let mgr = IpManager::new(db.clone())?;
        let range = NetRange::new(
            Ipv4Addr::new(10, 14, 0, 1)..=Ipv4Addr::new(10, 14, 0, 9),
            LeaseTime::new(
                Duration::from_secs(5),
                Duration::from_secs(3),
                Duration::from_secs(10),
            ),
        );
        let mut network = Network::default();
        network
            .set_subnet("10.14.0.0/24".parse()?)
            .set_ranges(vec![range.clone()]);
        db.fail_for_test().await;
        let claimed = mgr.claim_ip(RESERVED, RESERVED_NET, &[1], None, in_secs(60), None).await;
        assert!(matches!(claimed, Err(IpError::DbError(_))), "{claimed:?}");
        let reserved = mgr.reserve_first(&range, &network, &[1], in_secs(60), None).await;
        assert!(matches!(reserved, Err(IpError::DbError(_))), "{reserved:?}");
        Ok(())
    }

        }

        mod storage_level_tests {
    use std::collections::HashSet;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use std::time::{Duration, SystemTime};

    use $crate::{
        ConfigCandidateRecord, IpState, OperationRecord, OperationStatus,
        DnsRecord, RuntimeReservationRecord, State, Storage,
    };

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    fn v6(s: &str) -> IpAddr {
        IpAddr::V6(s.parse::<Ipv6Addr>().unwrap())
    }

    fn v4(s: &str) -> IpAddr {
        IpAddr::V4(s.parse::<Ipv4Addr>().unwrap())
    }

    fn secs_from_now(delta: i64) -> SystemTime {
        let now = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        SystemTime::UNIX_EPOCH + Duration::from_secs((now + delta) as u64)
    }

    fn op(id: &str, status: OperationStatus, created_at: SystemTime) -> OperationRecord {
        OperationRecord {
            operation_id: id.to_owned(),
            action: "test".to_owned(),
            status,
            actor: Some("tester".to_owned()),
            input_summary: None,
            result: None,
            error_code: None,
            error_message: None,
            created_at,
            started_at: None,
            completed_at: None,
        }
    }

    fn reservation(family: &str, ip: &str) -> RuntimeReservationRecord {
        RuntimeReservationRecord {
            family: family.to_owned(),
            ip: ip.to_owned(),
            prefix: None,
            network: Some("net".to_owned()),
            match_json: "{}".to_owned(),
            options_json: None,
            class: None,
            lease_time: Some(300),
            created_at: secs_from_now(0),
        }
    }

    fn candidate(id: &str, status: &str, created_at: SystemTime) -> ConfigCandidateRecord {
        ConfigCandidateRecord {
            candidate_id: id.to_owned(),
            status: status.to_owned(),
            document: "v4: {}".to_owned(),
            message: None,
            validation: None,
            created_at,
            activated_at: None,
        }
    }

    /// The address, and the length if it is a prefix, of each entry
    fn held(states: Vec<State>) -> Vec<(IpAddr, Option<u8>)> {
        let info = states.iter().map(State::as_ref);
        info.map(|info| (info.ip(), info.delegated_len())).collect()
    }

    /// mimics IpManager::reserve_first's two-step: try next_expired (or id
    /// match), else insert the next available address in the range.
    async fn alloc<S: Storage>(
        db: &S,
        range: &std::ops::RangeInclusive<IpAddr>,
        excl: &HashSet<IpAddr>,
        network: IpAddr,
        id: &[u8],
        expires_at: SystemTime,
    ) -> Result<IpAddr, Box<dyn std::error::Error>> {
        if let Some(ip) = db
            .next_expired(
                range.clone(),
                excl,
                network,
                id,
                expires_at,
                Some(IpState::Reserve),
            )
            .await?
        {
            return Ok(ip);
        }
        Ok(db
            .insert_max_in_range(
                range.clone(),
                excl,
                network,
                id,
                expires_at,
                Some(IpState::Reserve),
            )
            .await?
            .expect("range should have an available address"))
    }

    #[tokio::test]
    async fn v6_insert_get_id_release() -> TestResult {
        let db = $new.await?;
        let addr = v6("2001:db8:1::100");
        let net = v6("2001:db8:1::");
        let id: &[u8] = &[0xaa, 0xbb, 0xcc];
        let exp = SystemTime::now() + Duration::from_secs(60);

        db.insert(addr, net, id, exp, Some(IpState::Lease)).await?;

        match db.get(addr).await? {
            Some(State::Leased(info)) => {
                assert_eq!(info.ip(), addr);
                assert_eq!(info.id(), Some(id));
                assert_eq!(info.network(), net);
            }
            other => panic!("expected Leased, got {other:?}"),
        }
        assert_eq!(held(db.held_v6(id).await?), [(addr, None)]);

        // a release carrying the wrong id must NOT delete another client's lease
        let wrong = db.release_ip(addr, &[0xde, 0xad]).await?;
        assert!(wrong.is_none(), "wrong-id release returns no info");
        assert!(
            db.get(addr).await?.is_some(),
            "lease must survive wrong-id release"
        );

        let released = db.release_ip(addr, id).await?;
        assert!(released.is_some(), "release should return prior info");
        // The row is retained but expired + unowned (reclaimable) rather than
        // deleted, so released addresses aren't leaked from the allocator.
        assert!(
            matches!(db.get(addr).await?, Some(State::Reserved(_))),
            "released address is retained as reclaimable, not leased/deleted"
        );
        assert!(
            db.held_v6(id).await?.is_empty(),
            "released id no longer maps to a live lease"
        );
        Ok(())
    }

    #[tokio::test]
    async fn v6_next_available_sequential_honors_exclusions() -> TestResult {
        let db = $new.await?;
        let net = v6("2001:db8:1::");
        let range = v6("2001:db8:1::100")..=v6("2001:db8:1::110");
        let exp = SystemTime::now() + Duration::from_secs(60);
        let mut excl = HashSet::new();
        excl.insert(v6("2001:db8:1::101"));

        // empty range -> start of range
        assert_eq!(
            alloc(&db, &range, &excl, net, &[1], exp).await?,
            v6("2001:db8:1::100")
        );
        // ::101 excluded -> ::102
        assert_eq!(
            alloc(&db, &range, &excl, net, &[2], exp).await?,
            v6("2001:db8:1::102")
        );
        // then ::103
        assert_eq!(
            alloc(&db, &range, &excl, net, &[3], exp).await?,
            v6("2001:db8:1::103")
        );

        // same id returns its existing address (idempotent via next_expired id-match)
        assert_eq!(
            alloc(&db, &range, &excl, net, &[2], exp).await?,
            v6("2001:db8:1::102")
        );
        Ok(())
    }

    #[tokio::test]
    async fn v6_empty_range_skips_excluded_start() -> TestResult {
        // regression: an empty range whose first address is excluded must not
        // hand out that excluded address (which would then be rejected and loop).
        let db = $new.await?;
        let net = v6("2001:db8:1::");
        let range = v6("2001:db8:1::100")..=v6("2001:db8:1::110");
        let exp = SystemTime::now() + Duration::from_secs(60);
        let mut excl = HashSet::new();
        excl.insert(v6("2001:db8:1::100")); // exclude the start

        assert_eq!(
            alloc(&db, &range, &excl, net, &[1], exp).await?,
            v6("2001:db8:1::101")
        );
        Ok(())
    }

    #[tokio::test]
    async fn v6_reserve_then_lease_via_update_unexpired() -> TestResult {
        let db = $new.await?;
        let addr = v6("2001:db8:1::100");
        let net = v6("2001:db8:1::");
        let id: &[u8] = &[9, 9, 9];
        let exp = SystemTime::now() + Duration::from_secs(60);

        // reserve (offer), then transition to lease (request/reply)
        db.insert(addr, net, id, exp, Some(IpState::Reserve))
            .await?;
        let leased = db
            .update_unexpired(addr, IpState::Lease, id, exp, Some(id))
            .await?;
        assert_eq!(leased, Some(addr));
        assert!(matches!(db.get(addr).await?, Some(State::Leased(_))));
        Ok(())
    }

    #[tokio::test]
    async fn v4_and_v6_coexist_in_separate_tables() -> TestResult {
        let db = $new.await?;
        let v4 = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 50));
        let v4net = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 0));
        let a6 = v6("2001:db8:1::100");
        let n6 = v6("2001:db8:1::");
        let exp = SystemTime::now() + Duration::from_secs(60);

        db.insert(v4, v4net, &[1, 2, 3], exp, Some(IpState::Lease))
            .await?;
        db.insert(a6, n6, &[4, 5, 6], exp, Some(IpState::Lease))
            .await?;

        assert!(matches!(db.get(v4).await?, Some(State::Leased(i)) if i.ip() == v4));
        assert!(matches!(db.get(a6).await?, Some(State::Leased(i)) if i.ip() == a6));
        assert_eq!(held(db.held_v6(&[4, 5, 6]).await?), [(a6, None)]);
        assert_eq!(db.get_id(&[1, 2, 3]).await?, Some(v4));
        // family lookups do not cross tables: v6 id absent from v4 table and vice versa
        assert_eq!(db.get_id(&[4, 5, 6]).await?, None);
        assert_eq!(db.held_v6(&[1, 2, 3]).await?, []);

        // select_all and count(Lease) include both families
        assert_eq!(db.select_all().await?.len(), 2);
        assert_eq!(db.count(IpState::Lease).await?, 2);
        Ok(())
    }


    // ----- semantics every backend must share --------------------------------

    #[tokio::test]
    async fn insert_pk_conflict_errors() -> TestResult {
        let db = $new.await?;
        let (ip, net) = (v4("10.1.0.5"), v4("10.1.0.0"));
        let exp = secs_from_now(60);
        db.insert(ip, net, &[1], exp, Some(IpState::Lease)).await?;
        assert!(
            db.insert(ip, net, &[2], exp, Some(IpState::Lease)).await.is_err(),
            "a second insert of the same address must fail (try_lease maps it to AddrInUse)"
        );
        // the original owner is untouched
        assert_eq!(db.get(ip).await?.unwrap().as_ref().id(), Some(&[1u8][..]));
        Ok(())
    }

    #[tokio::test]
    async fn expiry_comparison_is_strict() -> TestResult {
        let db = $new.await?;
        let net = v4("10.2.0.0");
        // expires_at == now (second-truncated) is neither live nor expired
        let edge = v4("10.2.0.1");
        db.insert(edge, net, &[1], secs_from_now(0), Some(IpState::Lease)).await?;
        assert_eq!(db.get_id(&[1]).await?, None, "expires_at == now is not live");
        assert_eq!(db.count(IpState::Lease).await?, 0);
        // clearly expired: anyone may take it over
        let old = v4("10.2.0.2");
        db.insert(old, net, &[2], secs_from_now(-10), Some(IpState::Lease)).await?;
        assert!(db.update_expired(old, Some(IpState::Lease), &[9], secs_from_now(60)).await?);
        assert_eq!(db.get(old).await?.unwrap().as_ref().id(), Some(&[9u8][..]));
        // live: only the owner may update it
        let live = v4("10.2.0.3");
        db.insert(live, net, &[3], secs_from_now(60), Some(IpState::Lease)).await?;
        assert!(!db.update_expired(live, Some(IpState::Lease), &[9], secs_from_now(90)).await?);
        assert!(db.update_expired(live, Some(IpState::Lease), &[3], secs_from_now(90)).await?);
        assert_eq!(db.get_id(&[3]).await?, Some(live));
        Ok(())
    }

    #[tokio::test]
    async fn update_unexpired_none_id_clears_client() -> TestResult {
        let db = $new.await?;
        let (ip, net) = (v4("10.3.0.5"), v4("10.3.0.0"));
        db.insert(ip, net, &[1], secs_from_now(60), Some(IpState::Lease)).await?;
        // probate_ip: declined address loses its owner
        assert_eq!(
            db.update_unexpired(ip, IpState::Probate, &[1], secs_from_now(120), None).await?,
            Some(ip)
        );
        match db.get(ip).await? {
            Some(State::Probated(info)) => assert_eq!(info.id(), None),
            other => panic!("expected Probated with no owner, got {other:?}"),
        }
        assert_eq!(db.get_id(&[1]).await?, None);
        // wrong id / expired rows are not touched
        let other = v4("10.3.0.6");
        db.insert(other, net, &[2], secs_from_now(-5), Some(IpState::Lease)).await?;
        assert_eq!(
            db.update_unexpired(other, IpState::Lease, &[2], secs_from_now(60), Some(&[2])).await?,
            None,
            "expired rows are not renewable via update_unexpired"
        );
        Ok(())
    }

    #[tokio::test]
    async fn release_ip_keeps_row_expired_unowned() -> TestResult {
        let db = $new.await?;
        let (ip, net) = (v4("10.4.0.5"), v4("10.4.0.0"));
        db.insert(ip, net, &[1], secs_from_now(60), Some(IpState::Lease)).await?;
        let prior = db.release_ip(ip, &[1]).await?.expect("release returns prior info");
        assert_eq!(prior.id(), Some(&[1u8][..]));
        assert_eq!(prior.ip(), ip);
        match db.get(ip).await? {
            Some(State::Reserved(info)) => {
                assert_eq!(info.id(), None);
                assert_eq!(info.expires_at(), SystemTime::UNIX_EPOCH);
                assert_eq!(info.network(), net, "network is retained");
            }
            other => panic!("expected retained Reserved row, got {other:?}"),
        }
        assert_eq!(db.get_id(&[1]).await?, None);
        // and it is immediately reclaimable
        let range = v4("10.4.0.1")..=v4("10.4.0.10");
        assert_eq!(
            db.next_expired(range, &HashSet::new(), net, &[7], secs_from_now(60), Some(IpState::Lease)).await?,
            Some(ip)
        );
        Ok(())
    }

    /// The network and four addresses of block `n`, in each family.
    fn blocks(n: u8) -> [[IpAddr; 5]; 2] {
        let host = [0, 1, 2, 3, 4];
        [
            host.map(|host: u8| v4(&format!("10.20.{n}.{host}"))),
            host.map(|host: u8| v6(&format!("2001:db8:20:{n:x}::{host}"))),
        ]
    }

    /// Lease an address of `range` to `id` for a minute, through `next_expired`.
    async fn take<S: Storage>(
        db: &S,
        range: std::ops::RangeInclusive<IpAddr>,
        id: u8,
    ) -> Result<Option<IpAddr>, S::Error> {
        let (net, lease) = (*range.start(), Some(IpState::Lease));
        db.next_expired(range, &HashSet::new(), net, &[id], secs_from_now(60), lease).await
    }

    /// The client's own address comes before one that has expired, whatever their
    /// order and whether its own is live or not.
    #[tokio::test]
    async fn next_expired_prefers_the_own_row() -> TestResult {
        let db = $new.await?;
        for (n, ttl) in [(0, 60), (1, -10)] {
            // one time for both rows, or they may differ by a second
            let own = secs_from_now(ttl);
            for [net, a, b, c, d] in blocks(n) {
                db.insert(a, net, &[8], secs_from_now(-100), Some(IpState::Lease)).await?;
                db.insert(b, net, &[1], own, Some(IpState::Lease)).await?;
                db.insert(c, net, &[9], secs_from_now(-100), Some(IpState::Lease)).await?;
                db.insert(d, net, &[1], own, Some(IpState::Lease)).await?;
                let others = [db.get(a).await?, db.get(c).await?, db.get(d).await?];
                assert_eq!(take(&db, a..=d, 1).await?, Some(b), "the lowest own address");
                assert_eq!(lease_of(db.get(b).await?), (true, Some(vec![1]), 60));
                assert_eq!([db.get(a).await?, db.get(c).await?, db.get(d).await?], others);
            }
        }
        Ok(())
    }

    /// The client's running offer comes before its expired lease at a lower address,
    /// and of two expired ones the later one.
    #[tokio::test]
    async fn next_expired_prefers_the_latest_own_row() -> TestResult {
        let db = $new.await?;
        for [net, a, b, c, d] in blocks(7) {
            db.insert(a, net, &[1], secs_from_now(-100), Some(IpState::Lease)).await?;
            db.insert(b, net, &[1], secs_from_now(-10), Some(IpState::Lease)).await?;
            db.insert(c, net, &[1], secs_from_now(60), Some(IpState::Reserve)).await?;
            let exp = secs_from_now(60);
            let offer = Some(IpState::Reserve);
            assert_eq!(db.next_expired(a..=d, &HashSet::new(), net, &[1], exp, offer).await?, Some(c));
            db.delete(c).await?;
            assert_eq!(db.next_expired(a..=d, &HashSet::new(), net, &[1], exp, offer).await?, Some(b));
        }
        Ok(())
    }

    #[tokio::test]
    async fn next_expired_takes_the_first_to_expire() -> TestResult {
        let db = $new.await?;
        for [net, a, b, c, d] in blocks(2) {
            for (ip, ttl) in [(a, -10), (b, -100), (c, -100), (d, 60)] {
                db.insert(ip, net, &[9], secs_from_now(ttl), Some(IpState::Lease)).await?;
            }
            db.release_ip(d, &[9]).await?;
            // released, then by expiry, then by address
            for (id, expected) in [(1, Some(d)), (2, Some(b)), (3, Some(c)), (4, Some(a)), (5, None)] {
                assert_eq!(take(&db, a..=d, id).await?, expected);
            }
        }
        Ok(())
    }

    #[tokio::test]
    async fn next_expired_ends_expired_probation_only() -> TestResult {
        let db = $new.await?;
        for [net, a, b, _, d] in blocks(3) {
            db.insert(a, net, &[8], secs_from_now(60), Some(IpState::Probate)).await?;
            db.insert(b, net, &[9], secs_from_now(-10), Some(IpState::Probate)).await?;
            assert_eq!(take(&db, a..=d, 1).await?, Some(b));
            match db.get(b).await? {
                Some(State::Leased(info)) => assert_eq!(info.id(), Some(&[1u8][..])),
                other => panic!("expected Leased by us (probation cleared), got {other:?}"),
            }
            assert_eq!(take(&db, a..=d, 2).await?, None);
            assert!(matches!(db.get(a).await?, Some(State::Probated(_))));
        }
        Ok(())
    }

    #[tokio::test]
    async fn next_expired_leaves_expired_rows_outside_the_range() -> TestResult {
        let db = $new.await?;
        for [net, a, b, c, d] in blocks(4) {
            for ip in [a, d] {
                db.insert(ip, net, &[9], secs_from_now(-10), Some(IpState::Lease)).await?;
            }
            let outside = [db.get(a).await?, db.get(d).await?];
            assert_eq!(take(&db, b..=c, 1).await?, None);
            assert_eq!([db.get(a).await?, db.get(d).await?], outside);
        }
        Ok(())
    }

    /// Whether an address can be taken follows from the last write to it.
    #[tokio::test]
    async fn next_expired_follows_every_write() -> TestResult {
        let db = $new.await?;
        for [net, ip, ..] in blocks(5) {
            let range = ip..=ip;
            db.insert(ip, net, &[1], secs_from_now(60), Some(IpState::Lease)).await?;
            assert_eq!(take(&db, range.clone(), 2).await?, None, "leased");
            db.release_ip(ip, &[1]).await?;
            assert_eq!(take(&db, range.clone(), 2).await?, Some(ip), "released");
            assert_eq!(take(&db, range.clone(), 3).await?, None, "taken");
            db.update_ip(ip, IpState::Lease, Some(&[2]), secs_from_now(-10)).await?;
            assert!(db.update_expired(ip, Some(IpState::Lease), &[2], secs_from_now(60)).await?);
            assert_eq!(take(&db, range.clone(), 3).await?, None, "renewed");
            db.update_unexpired(ip, IpState::Probate, &[2], secs_from_now(60), None).await?;
            assert_eq!(take(&db, range.clone(), 2).await?, None, "on probation");
            db.update_ip(ip, IpState::Probate, None, secs_from_now(-10)).await?;
            assert_eq!(take(&db, range.clone(), 3).await?, Some(ip), "probation is over");
            db.update_ip(ip, IpState::Lease, Some(&[3]), secs_from_now(-10)).await?;
            db.delete(ip).await?;
            assert_eq!(take(&db, range.clone(), 3).await?, None, "deleted");
            db.insert(ip, net, &[4], secs_from_now(60), Some(IpState::Lease)).await?;
            assert_eq!(take(&db, range, 3).await?, None, "leased again");
        }
        Ok(())
    }

    #[tokio::test]
    async fn next_expired_ignores_delegated_prefixes() -> TestResult {
        let db = $new.await?;
        let [_, [net, a, b, c, d]] = blocks(6);
        db.upsert_pd(a, 64, net, &[1], secs_from_now(-10), Some(IpState::Lease)).await?;
        // neither as an expired row nor as the client's own
        assert_eq!(take(&db, a..=d, 1).await?, None);
        assert_eq!(take(&db, a..=d, 2).await?, None);
        // but a /128 is an address
        db.upsert_pd(b, 128, net, &[1], secs_from_now(-10), Some(IpState::Lease)).await?;
        assert_eq!(take(&db, a..=d, 2).await?, Some(b));
        // and a client's prefix doesn't keep it from an expired address
        db.insert(c, net, &[9], secs_from_now(-10), Some(IpState::Lease)).await?;
        assert_eq!(take(&db, a..=d, 1).await?, Some(c));
        Ok(())
    }

    /// More clients than expired addresses, all at the same moment: each address
    /// goes to exactly one of them.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn concurrent_clients_share_out_the_expired_rows() -> TestResult {
        const ROWS: u8 = 15;
        let db = std::sync::Arc::new($new.await?);
        for (net, end) in [("10.21.0.0", "10.21.0.99"), ("2001:db8:21::", "2001:db8:21::99")] {
            let (net, end): (IpAddr, IpAddr) = (net.parse()?, end.parse()?);
            for n in 1..=ROWS {
                let ip = if net.is_ipv4() { v4(&format!("10.21.0.{n}")) } else { v6(&format!("2001:db8:21::{n}")) };
                db.insert(ip, net, &[0xff], secs_from_now(-10), Some(IpState::Lease)).await?;
            }
            let mut tasks = tokio::task::JoinSet::new();
            for id in 0..40 {
                let db = std::sync::Arc::clone(&db);
                tasks.spawn(async move { take(&*db, net..=end, id).await.unwrap() });
            }
            let mut taken = Vec::new();
            while let Some(got) = tasks.join_next().await {
                taken.extend(got?);
            }
            let distinct: HashSet<_> = taken.iter().collect();
            assert_eq!((taken.len(), distinct.len()), (ROWS.into(), ROWS.into()));
        }
        Ok(())
    }

    #[tokio::test]
    async fn next_expired_id_match_is_range_bounded() -> TestResult {
        let db = $new.await?;
        let net = v4("10.6.0.0");
        db.insert(v4("10.6.0.5"), net, &[1], secs_from_now(60), Some(IpState::Lease)).await?;
        let other_range = v4("192.168.1.100")..=v4("192.168.1.110");
        assert_eq!(
            db.next_expired(other_range, &HashSet::new(), net, &[1], secs_from_now(60), Some(IpState::Lease)).await?,
            None,
            "a binding outside the range must not be reused"
        );
        Ok(())
    }

    #[tokio::test]
    async fn insert_max_in_range_excluded_max_does_not_skip() -> TestResult {
        let db = $new.await?;
        let net = v4("10.7.0.0");
        let range = v4("10.7.0.100")..=v4("10.7.0.110");
        let mut excl = HashSet::new();
        excl.insert(v4("10.7.0.105"));
        excl.insert(v4("10.7.0.107"));
        for i in 100..=105u8 {
            db.insert(v4(&format!("10.7.0.{i}")), net, &[i], secs_from_now(60), Some(IpState::Lease))
                .await?;
        }
        // max (.105) is itself excluded (an exclusion added after it was
        // allocated): the next free address is .106, not .107 (#62)
        let got = db
            .insert_max_in_range(range.clone(), &excl, net, &[0xee], secs_from_now(60), Some(IpState::Reserve))
            .await?;
        assert_eq!(got, Some(v4("10.7.0.106")));
        // and an excluded address above max is still stepped over
        let got = db
            .insert_max_in_range(range, &excl, net, &[0xef], secs_from_now(60), Some(IpState::Reserve))
            .await?;
        assert_eq!(got, Some(v4("10.7.0.108")));
        Ok(())
    }

    #[tokio::test]
    async fn insert_max_in_range_exhausted_returns_none() -> TestResult {
        let db = $new.await?;
        let net = v4("10.8.0.0");
        let range = v4("10.8.0.1")..=v4("10.8.0.3");
        let excl = HashSet::new();
        for i in 1..=3u8 {
            assert_eq!(
                db.insert_max_in_range(range.clone(), &excl, net, &[i], secs_from_now(60), None)
                    .await?,
                Some(v4(&format!("10.8.0.{i}")))
            );
        }
        assert_eq!(
            db.insert_max_in_range(range.clone(), &excl, net, &[9], secs_from_now(60), None)
                .await?,
            None
        );
        // a fully excluded empty range is also exhausted
        let range2 = v4("10.8.1.1")..=v4("10.8.1.2");
        let all: HashSet<IpAddr> = [v4("10.8.1.1"), v4("10.8.1.2")].into_iter().collect();
        assert_eq!(
            db.insert_max_in_range(range2, &all, net, &[9], secs_from_now(60), None).await?,
            None
        );
        Ok(())
    }

    #[tokio::test]
    async fn pd_ia_na_separation() -> TestResult {
        let db = $new.await?;
        let addr = v6("2001:db8:2::1");
        let net = v6("2001:db8:2::");
        let exp = secs_from_now(60);
        db.insert(addr, net, &[1], exp, Some(IpState::Lease)).await?;
        db.upsert_pd(addr, 64, net, &[2], exp, Some(IpState::Lease)).await?;
        // same address, two bindings
        assert_eq!(db.get(addr).await?.unwrap().as_ref().id(), Some(&[1u8][..]));
        assert_eq!(db.get_pd(addr, 64).await?.unwrap().as_ref().id(), Some(&[2u8][..]));
        // a /128 "prefix" addresses the IA_NA binding
        assert_eq!(db.get_pd(addr, 128).await?.unwrap().as_ref().id(), Some(&[1u8][..]));
        assert_eq!(held(db.held_v6(&[1]).await?), [(addr, None)]);
        assert_eq!(db.held_v6(&[2]).await?, [], "PD rows are not IA_NA");
        assert_eq!(held(db.held_pd(&[2]).await?), [(addr, Some(64))]);
        assert_eq!(db.held_pd(&[1]).await?, [], "IA_NA rows are not PD");
        // every way to read them tells an address from a prefix
        let len = |state: Option<State>| state.unwrap().as_ref().delegated_len();
        assert_eq!(len(db.get(addr).await?), None);
        assert_eq!(len(db.get_pd(addr, 128).await?), None);
        assert_eq!(len(db.get_pd(addr, 64).await?), Some(64));
        let all = db.select_all().await?;
        assert_eq!(all.len(), 2);
        for lease in all.iter().map(|state| state.as_ref()) {
            let expected = (lease.id() == Some(&[2])).then_some(64);
            assert_eq!((lease.ip(), lease.delegated_len()), (addr, expected));
        }
        assert_eq!(db.count(IpState::Lease).await?, 2, "count includes PD");
        // delete only removes the IA_NA row
        db.delete(addr).await?;
        assert!(db.get(addr).await?.is_none());
        assert!(db.get_pd(addr, 64).await?.is_some());
        // v4 inputs are a no-op
        assert!(db.get_pd(v4("10.0.0.1"), 24).await?.is_none());
        assert!(!db.claim_pd(v4("10.0.0.1"), 24, v4("10.0.0.0"), &[1], exp, None).await?);
        Ok(())
    }

    // a client that moved has entries on several links: all of them are found,
    // whatever their state, but no expired ones and nobody else's
    #[tokio::test]
    async fn v6_entries_of_a_client_on_all_links() -> TestResult {
        let db = $new.await?;
        let (one, two) = (v6("2001:db8:1::"), v6("2001:db8:2::"));
        let live = secs_from_now(60);
        let lease = Some(IpState::Lease);
        db.insert(v6("2001:db8:2::9"), two, &[1], live, lease).await?;
        db.insert(v6("2001:db8:1::9"), one, &[1], live, None).await?;
        db.insert(v6("2001:db8:1::8"), one, &[1], secs_from_now(-10), lease).await?;
        db.insert(v6("2001:db8:1::7"), one, &[2], live, lease).await?;
        let found = db.held_v6(&[1]).await?;
        assert!(matches!(found[..], [State::Reserved(_), State::Leased(_)]), "{found:?}");
        assert_eq!(found[0].as_ref().id(), Some(&[1][..]));
        assert_eq!(found[1].as_ref().network(), two);
        assert!(found[1].as_ref().expires_at() > secs_from_now(30));
        assert_eq!(
            held(found),
            [(v6("2001:db8:1::9"), None), (v6("2001:db8:2::9"), None)]
        );

        db.upsert_pd(v6("2001:db8:b::"), 56, two, &[1], live, lease).await?;
        db.upsert_pd(v6("2001:db8:a::"), 64, one, &[1], live, None).await?;
        db.upsert_pd(v6("2001:db8:a::"), 60, one, &[1], live, lease).await?;
        db.upsert_pd(v6("2001:db8:9::"), 64, one, &[1], secs_from_now(-10), lease).await?;
        db.upsert_pd(v6("2001:db8:8::"), 64, one, &[2], live, lease).await?;
        let found = db.held_pd(&[1]).await?;
        assert!(matches!(found[1], State::Reserved(_)), "{found:?}");
        assert_eq!(
            held(found),
            [
                (v6("2001:db8:a::"), Some(60)),
                (v6("2001:db8:a::"), Some(64)),
                (v6("2001:db8:b::"), Some(56)),
            ]
        );
        Ok(())
    }

    #[tokio::test]
    async fn claim_pd_free_expired_own_vs_blocked() -> TestResult {
        let db = $new.await?;
        let p = v6("2001:db8:3:100::");
        let net = v6("2001:db8:3::");
        // free
        assert!(db.claim_pd(p, 56, net, &[1], secs_from_now(60), Some(IpState::Lease)).await?);
        // live and someone else's: blocked, owner unchanged
        assert!(!db.claim_pd(p, 56, net, &[2], secs_from_now(60), Some(IpState::Lease)).await?);
        assert_eq!(db.get_pd(p, 56).await?.unwrap().as_ref().id(), Some(&[1u8][..]));
        // live and ours: ok
        assert!(db.claim_pd(p, 56, net, &[1], secs_from_now(120), Some(IpState::Lease)).await?);
        // expired: anyone may take it
        db.upsert_pd(p, 56, net, &[1], secs_from_now(-10), Some(IpState::Lease)).await?;
        assert!(db.claim_pd(p, 56, net, &[2], secs_from_now(60), Some(IpState::Lease)).await?);
        assert_eq!(db.get_pd(p, 56).await?.unwrap().as_ref().id(), Some(&[2u8][..]));
        // renew: only owner + live; sets leased
        assert_eq!(db.renew_pd(p, 56, &[1], secs_from_now(90)).await?, None);
        assert_eq!(db.renew_pd(p, 56, &[2], secs_from_now(90)).await?, Some(p));
        assert!(matches!(db.get_pd(p, 56).await?, Some(State::Leased(_))));
        Ok(())
    }

    #[tokio::test]
    async fn release_pd_deletes_and_returns_prior() -> TestResult {
        let db = $new.await?;
        let p = v6("2001:db8:4:200::");
        let net = v6("2001:db8:4::");
        db.upsert_pd(p, 60, net, &[1], secs_from_now(60), Some(IpState::Lease)).await?;
        assert!(db.release_pd(p, 60, &[9]).await?.is_none(), "wrong id releases nothing");
        assert!(db.get_pd(p, 60).await?.is_some());
        let prior = db.release_pd(p, 60, &[1]).await?.expect("prior info");
        assert_eq!(prior.ip(), p);
        assert_eq!(prior.id(), Some(&[1u8][..]));
        assert!(db.get_pd(p, 60).await?.is_none(), "released delegations are deleted");
        assert_eq!(db.held_pd(&[1]).await?, []);
        Ok(())
    }

    #[tokio::test]
    async fn operations_dup_errors_update_absent_noop_created_at_kept() -> TestResult {
        let db = $new.await?;
        let created = secs_from_now(-100);
        db.insert_operation(&op("op-1", OperationStatus::Accepted, created)).await?;
        assert!(
            db.insert_operation(&op("op-1", OperationStatus::Running, created)).await.is_err(),
            "duplicate operation id must error"
        );
        // update of an unknown id is a silent no-op
        db.update_operation(&op("nope", OperationStatus::Failed, created)).await?;
        assert!(db.get_operation("nope").await?.is_none());
        // update never rewrites created_at
        let mut upd = op("op-1", OperationStatus::Succeeded, secs_from_now(0));
        upd.completed_at = Some(secs_from_now(0));
        db.update_operation(&upd).await?;
        let got = db.get_operation("op-1").await?.expect("exists");
        assert_eq!(got.status, OperationStatus::Succeeded);
        assert_eq!(got.created_at, created);
        assert_eq!(got.completed_at, upd.completed_at);
        Ok(())
    }

    #[tokio::test]
    async fn reservations_upsert_get_delete_list_ordered() -> TestResult {
        let db = $new.await?;
        db.upsert_reservation(&reservation("v6", "2001:db8::10")).await?;
        db.upsert_reservation(&reservation("v4", "10.0.0.20")).await?;
        db.upsert_reservation(&reservation("v4", "10.0.0.10")).await?;
        let mut again = reservation("v4", "10.0.0.10");
        again.class = Some("printers".to_owned());
        db.upsert_reservation(&again).await?; // upsert replaces
        let got = db.get_reservation("v4", "10.0.0.10").await?.expect("exists");
        assert_eq!(got.class.as_deref(), Some("printers"));
        let keys: Vec<(String, String)> = db
            .list_reservations()
            .await?
            .into_iter()
            .map(|r| (r.family, r.ip))
            .collect();
        assert_eq!(
            keys,
            vec![
                ("v4".to_owned(), "10.0.0.10".to_owned()),
                ("v4".to_owned(), "10.0.0.20".to_owned()),
                ("v6".to_owned(), "2001:db8::10".to_owned()),
            ],
            "ordered by (family, ip)"
        );
        assert!(db.delete_reservation("v4", "10.0.0.20").await?);
        assert!(!db.delete_reservation("v4", "10.0.0.20").await?);
        assert_eq!(db.list_reservations().await?.len(), 2);
        Ok(())
    }

    #[tokio::test]
    async fn candidates_list_desc_active_latest_and_activate() -> TestResult {
        let db = $new.await?;
        db.upsert_config_candidate(&candidate("c-old", "valid", secs_from_now(-300))).await?;
        db.upsert_config_candidate(&candidate("c-new", "valid", secs_from_now(-100))).await?;
        let (page, total) = db.list_config_candidates(0, 10).await?;
        assert!(page.iter().all(|c| c.document.is_empty()), "documents are omitted");
        let ids: Vec<String> = page.into_iter().map(|c| c.candidate_id).collect();
        assert_eq!(ids, vec!["c-new".to_owned(), "c-old".to_owned()], "created_at DESC");
        assert_eq!(total, 2);
        let (page, total) = db.list_config_candidates(1, 1).await?;
        assert_eq!((page[0].candidate_id.as_str(), page.len(), total), ("c-old", 1, 2));
        assert_eq!(db.list_config_candidates(2, 10).await?, (Vec::new(), 2));
        assert!(db.active_config_candidate().await?.is_none());

        // capture the timestamps once: `secs_from_now` re-reads the clock and a
        // second boundary between two calls would shift the expected value
        let (act_old, act_new) = (secs_from_now(-50), secs_from_now(-10));
        db.activate_config_candidate("c-old", act_old).await?;
        db.activate_config_candidate("c-new", act_new).await?;
        let active = db.active_config_candidate().await?.expect("active");
        assert_eq!(active.candidate_id, "c-new");
        assert_eq!(active.status, "activated");
        assert_eq!(active.activated_at, Some(act_new));
        let old = db.get_config_candidate("c-old").await?.expect("exists");
        assert_eq!(old.status, "superseded", "activation supersedes in the same txn");
        Ok(())
    }

    #[tokio::test]
    async fn prune_keeps_the_newest_and_the_activated_candidates() -> TestResult {
        let db = $new.await?;
        for (id, age) in [("c-1", 500), ("c-2", 400), ("c-3", 300), ("c-4", 200), ("c-5", 100)] {
            db.upsert_config_candidate(&candidate(id, "valid", secs_from_now(-age))).await?;
        }
        // one superseded, one active
        db.activate_config_candidate("c-1", secs_from_now(-50)).await?;
        db.activate_config_candidate("c-2", secs_from_now(-10)).await?;
        assert_eq!(db.prune_config_candidates(3).await?, 0);
        assert_eq!(db.prune_config_candidates(1).await?, 2);
        let (page, _) = db.list_config_candidates(0, 10).await?;
        let ids: Vec<_> = page.iter().map(|c| c.candidate_id.as_str()).collect();
        assert_eq!(ids, vec!["c-5", "c-2", "c-1"]);
        assert!(!db.get_config_candidate("c-2").await?.unwrap().document.is_empty());
        Ok(())
    }

    #[tokio::test]
    async fn activate_unknown_id_leaves_none_active() -> TestResult {
        let db = $new.await?;
        db.upsert_config_candidate(&candidate("c-a", "valid", secs_from_now(-100))).await?;
        db.activate_config_candidate("c-a", secs_from_now(-50)).await?;
        assert_eq!(db.active_config_candidate().await?.unwrap().candidate_id, "c-a");
        db.activate_config_candidate("does-not-exist", secs_from_now(0)).await?;
        assert_eq!(db.get_config_candidate("c-a").await?.unwrap().status, "superseded");
        assert!(db.active_config_candidate().await?.is_none());
        Ok(())
    }

    #[tokio::test]
    async fn server_mode_fresh_is_normal_then_set() -> TestResult {
        let db = $new.await?;
        assert_eq!(db.get_server_mode().await?, Some("normal".to_owned()));
        db.set_server_mode("drain").await?;
        assert_eq!(db.get_server_mode().await?, Some("drain".to_owned()));
        db.set_server_mode("normal").await?;
        assert_eq!(db.get_server_mode().await?, Some("normal".to_owned()));
        Ok(())
    }

    #[tokio::test]
    async fn server_duid_first_writer_wins() -> TestResult {
        let db = $new.await?;
        assert_eq!(db.server_duid_or_insert(&[0, 1, 0xff]).await?, [0, 1, 0xff]);
        assert_eq!(db.server_duid_or_insert(&[0, 1, 2, 3]).await?, [0, 1, 0xff]);
        // the server mode is kept in the same place
        db.set_server_mode("drain").await?;
        assert_eq!(db.server_duid_or_insert(&[7]).await?, [0, 1, 0xff]);
        assert_eq!(db.get_server_mode().await?, Some("drain".to_owned()));
        Ok(())
    }

    /// Replicas that start at the same time end up with the same DUID.
    #[tokio::test]
    async fn concurrent_server_duids_agree() -> TestResult {
        const SERVERS: u8 = 8;
        let db = std::sync::Arc::new($new.await?);
        let barrier = std::sync::Arc::new(tokio::sync::Barrier::new(SERVERS as usize));
        let mut tasks = Vec::new();
        for server in 0..SERVERS {
            let (db, barrier) = (std::sync::Arc::clone(&db), std::sync::Arc::clone(&barrier));
            tasks.push(tokio::spawn(async move {
                barrier.wait().await;
                db.server_duid_or_insert(&[0, 1, server]).await.unwrap()
            }));
        }
        let mut duids = HashSet::new();
        for task in tasks {
            duids.insert(task.await?);
        }
        assert_eq!(duids.len(), 1, "{duids:?}");
        Ok(())
    }

    /// A client chooses the address it asks for, so an entry at the end of the
    /// range must not make the never-used addresses below it unreachable.
    #[tokio::test]
    async fn held_in_range_and_release_others() -> TestResult {
        let db = $new.await?;
        let net = v4("10.0.0.0");
        let id: &[u8] = &[1];
        let live = secs_from_now(60);
        let range = Ipv4Addr::new(10, 0, 0, 0)..=Ipv4Addr::new(10, 0, 0, 255);
        db.insert(v4("10.0.0.1"), net, id, live, Some(IpState::Lease)).await?;
        db.insert(v4("10.0.0.2"), net, id, live, None).await?;
        db.insert(v4("10.0.0.3"), net, id, live, None).await?;
        db.insert(v4("10.0.0.4"), net, id, secs_from_now(-60), Some(IpState::Lease)).await?;
        db.insert(v4("10.0.0.5"), net, &[2], live, Some(IpState::Lease)).await?;
        db.insert(v4("10.0.0.6"), net, id, live, Some(IpState::Probate)).await?;
        db.insert(v4("10.0.1.1"), v4("10.0.1.0"), id, live, Some(IpState::Lease)).await?;

        let ips = |states: Vec<State>| states.iter().map(|s| s.as_ref().ip()).collect::<Vec<_>>();
        let held = db.held_in_range(range.clone(), id).await?;
        assert!(matches!(held[0], State::Leased(_)), "{held:?}");
        assert!(matches!(held[1], State::Reserved(_)), "{held:?}");
        assert_eq!(
            ips(held),
            [v4("10.0.0.1"), v4("10.0.0.2"), v4("10.0.0.3"), v4("10.0.0.6")]
        );

        // only offers
        let keep = Ipv4Addr::new(10, 0, 0, 3);
        assert_eq!(
            db.release_others(range.clone(), id, keep, false).await?,
            [Ipv4Addr::new(10, 0, 0, 2)]
        );
        // leases too, but not probation, other clients or other networks
        assert_eq!(
            db.release_others(range.clone(), id, keep, true).await?,
            [Ipv4Addr::new(10, 0, 0, 1)]
        );
        assert_eq!(
            ips(db.held_in_range(range.clone(), id).await?),
            [v4("10.0.0.3"), v4("10.0.0.6")]
        );
        assert_eq!(ips(db.held_in_range(range, &[2]).await?), [v4("10.0.0.5")]);
        assert!(db.get(v4("10.0.1.1")).await?.unwrap().as_ref().id().is_some());
        // a released address can be handed out again
        assert!(db.update_expired(v4("10.0.0.1"), None, &[3], live).await?);
        assert_eq!(db.get_id(&[3]).await?, Some(v4("10.0.0.1")));
        Ok(())
    }

    #[tokio::test]
    async fn dns_records_swap_and_go_stale() -> TestResult {
        let db = $new.await?;
        let record = |name: &str| DnsRecord {
            name: name.to_owned(),
            dhcid_type: 1,
            dhcid: vec![1, 2, 3],
            forward: true,
        };
        let (a, b) = (Ipv4Addr::new(10, 0, 0, 1), Ipv4Addr::new(10, 0, 0, 2));
        assert_eq!(db.swap_dns_record(a, None).await?, None);
        assert_eq!(db.swap_dns_record(a, Some(record("a."))).await?, None);
        assert_eq!(db.swap_dns_record(a, Some(record("a."))).await?, None, "unchanged");
        assert_eq!(db.swap_dns_record(a, Some(record("b."))).await?, Some(record("a.")));
        assert_eq!(db.swap_dns_record(a, None).await?, Some(record("b.")));
        assert_eq!(db.swap_dns_record(a, None).await?, None);

        // only records without a live lease are stale
        let net = v4("10.0.0.0");
        db.insert(a.into(), net, &[1], secs_from_now(60), Some(IpState::Lease)).await?;
        db.insert(b.into(), net, &[2], secs_from_now(-60), Some(IpState::Lease)).await?;
        db.swap_dns_record(a, Some(record("a."))).await?;
        db.swap_dns_record(b, Some(record("b."))).await?;
        assert!(db.take_stale_dns_records(0).await?.is_empty());
        assert_eq!(db.take_stale_dns_records(9).await?, [(b, record("b."))]);
        assert!(db.take_stale_dns_records(9).await?.is_empty());
        db.release_ip(a.into(), &[1]).await?;
        assert_eq!(db.take_stale_dns_records(9).await?, [(a, record("a."))]);
        Ok(())
    }

    /// A release must never free an address that went to another client between
    /// the check of its owner and the write.
    #[tokio::test]
    async fn concurrent_release_and_reassignment_keep_the_new_lease() -> TestResult {
        let db = std::sync::Arc::new($new.await?);
        let net = v4("10.0.0.0");
        for round in 0..20u8 {
            let ip = IpAddr::V4(Ipv4Addr::new(10, 0, 0, round));
            db.insert(ip, net, &[1], secs_from_now(-60), Some(IpState::Lease)).await?;
            let releases = (0..4).map(|_| {
                let db = db.clone();
                tokio::spawn(async move { db.release_ip(ip, &[1]).await.map(|r| r.is_some()) })
            }).collect::<Vec<_>>();
            assert!(db.update_expired(ip, Some(IpState::Lease), &[2], secs_from_now(60)).await?);
            let mut released = 0;
            for task in releases {
                released += usize::from(task.await??);
            }
            assert!(released <= 1, "one release at most takes effect");
            assert_eq!(db.get(ip).await?.unwrap().as_ref().id(), Some(&[2u8][..]));
        }
        Ok(())
    }

    #[tokio::test]
    async fn entry_at_range_end_does_not_strand_the_rest() -> TestResult {
        let db = $new.await?;
        for (net, prefix) in [(v4("10.10.0.0"), "10.10.0."), (v6("2001:db8:a::"), "2001:db8:a::")] {
            let ip = |n: u8| match net {
                IpAddr::V4(_) => v4(&format!("{prefix}{n}")),
                IpAddr::V6(_) => v6(&format!("{prefix}{n:x}")),
            };
            let range = ip(10)..=ip(15);
            // the first address and one in the middle are excluded
            let excl: HashSet<IpAddr> = [ip(10), ip(13)].into_iter().collect();
            db.insert(ip(15), net, &[0xff], secs_from_now(60), None).await?;
            for (id, want) in [(1, Some(11)), (2, Some(12)), (3, Some(14)), (4, None)] {
                let got = db
                    .insert_max_in_range(range.clone(), &excl, net, &[id], secs_from_now(60), None)
                    .await?;
                assert_eq!(got, want.map(ip));
            }
        }
        Ok(())
    }

    /// The gap search reads the taken addresses in pages on PostgreSQL; cross
    /// a page boundary before the gap.
    #[tokio::test]
    async fn gap_beyond_many_entries_is_found() -> TestResult {
        let db = $new.await?;
        for (net, first) in [(v4("10.11.0.0"), v4("10.11.0.1")), (v6("2001:db8:b::"), v6("2001:db8:b::1"))] {
            let ip = |n: u32| match first {
                IpAddr::V4(ip) => IpAddr::from(std::net::Ipv4Addr::from(u32::from(ip) + n)),
                IpAddr::V6(ip) => IpAddr::from(std::net::Ipv6Addr::from(u128::from(ip) + n as u128)),
            };
            for n in (0..1100).chain([1200]) {
                db.insert(ip(n), net, &n.to_be_bytes(), secs_from_now(600), None).await?;
            }
            let got = db
                .insert_max_in_range(ip(0)..=ip(1200), &HashSet::new(), net, b"new", secs_from_now(60), None)
                .await?;
            assert_eq!(got, Some(ip(1100)));
        }
        Ok(())
    }

    /// An address excluded (or reserved) after it was leased stays out of
    /// rotation, and doesn't block the expired addresses above it.
    #[tokio::test]
    async fn next_expired_skips_exclusions() -> TestResult {
        let db = $new.await?;
        for (net, a, b) in [
            (v4("10.12.0.0"), v4("10.12.0.1"), v4("10.12.0.2")),
            (v6("2001:db8:c::"), v6("2001:db8:c::1"), v6("2001:db8:c::2")),
        ] {
            for ip in [a, b] {
                db.insert(ip, net, &[1], secs_from_now(-10), Some(IpState::Lease)).await?;
            }
            let excl: HashSet<IpAddr> = [a].into_iter().collect();
            let exp = secs_from_now(60);
            // neither as an expired row nor as the client's own
            assert_eq!(db.next_expired(a..=b, &excl, net, &[1], exp, None).await?, Some(b));
            assert_eq!(db.next_expired(a..=b, &excl, net, &[2], exp, None).await?, None);
            // an excluded own row doesn't keep the client from an expired one
            db.update_ip(b, IpState::Lease, Some(&[3]), secs_from_now(-5)).await?;
            assert_eq!(db.next_expired(a..=b, &excl, net, &[1], exp, None).await?, Some(b));
        }
        Ok(())
    }

    /// Several clients (tasks or replicas) race for one expired address: exactly
    /// one may get it, through either way of claiming it.
    #[tokio::test]
    async fn concurrent_claims_of_expired_address_have_one_winner() -> TestResult {
        const CLIENTS: u8 = 8;
        let db = std::sync::Arc::new($new.await?);
        for round in 0..20u8 {
            for (net, ip) in [
                (v4("10.13.0.0"), v4(&format!("10.13.0.{}", round + 1))),
                (v6("2001:db8:d::"), v6(&format!("2001:db8:d::{:x}", round + 1))),
            ] {
                for by_range in [false, true] {
                    db.delete(ip).await?;
                    db.insert(ip, net, &[0xff], secs_from_now(-10), Some(IpState::Lease)).await?;
                    let barrier = std::sync::Arc::new(tokio::sync::Barrier::new(CLIENTS as usize));
                    let mut tasks = Vec::new();
                    for client in 0..CLIENTS {
                        let (db, barrier) = (std::sync::Arc::clone(&db), std::sync::Arc::clone(&barrier));
                        tasks.push(tokio::spawn(async move {
                            let (exp, lease) = (secs_from_now(60), Some(IpState::Lease));
                            barrier.wait().await;
                            if by_range {
                                db.next_expired(ip..=ip, &HashSet::new(), net, &[client], exp, lease)
                                    .await
                                    .unwrap()
                                    .is_some()
                            } else {
                                db.update_expired(ip, lease, &[client], exp).await.unwrap()
                            }
                        }));
                    }
                    let mut winners = 0;
                    for task in tasks {
                        winners += task.await? as u8;
                    }
                    assert_eq!(winners, 1, "{ip} claimed by {winners} clients (by_range: {by_range})");
                }
            }
        }
        Ok(())
    }

    #[tokio::test]
    async fn taken_pds_lists_only_live_prefixes_of_others() -> TestResult {
        let db = $new.await?;
        let net = v6("2001:db8:e::");
        let p = |n: u8| v6(&format!("2001:db8:e:{n:x}::"));
        for (n, len, id, ttl) in [(1, 64, 1, 60), (2, 64, 2, 60), (3, 64, 1, -10), (4, 60, 1, 60), (5, 64, 1, 60)] {
            db.upsert_pd(p(n), len, net, &[id], secs_from_now(ttl), None).await?;
        }
        let ip6 = |ip: IpAddr| match ip {
            IpAddr::V6(ip) => ip,
            IpAddr::V4(_) => unreachable!(),
        };
        let range = ip6(p(1))..=ip6(p(9));
        assert_eq!(db.taken_pds(range.clone(), 64, &[2], 10).await?, [ip6(p(1)), ip6(p(5))]);
        assert_eq!(db.taken_pds(range, 64, &[9], 2).await?, [ip6(p(1)), ip6(p(2))]);
        Ok(())
    }

    /// The writes that can store an offer or a lease over an entry.
    #[derive(Debug, Clone, Copy)]
    enum Write {
        UpdateExpired,
        NextExpired,
        /// of a /64 prefix, the others of an address
        ClaimPd,
        /// of an entry that has not expired, offers in DHCPv4 only
        UpdateUnexpired,
        /// of a /64 prefix that has not expired, only as a lease
        RenewPd,
    }

    /// Each that can store an offer, with an address or prefix, which contains `n`.
    fn writes(n: u8) -> [(Write, IpAddr); 6] {
        let v4 = v4(&format!("10.16.{n}.1"));
        let v6 = v6(&format!("2001:db8:{n:x}::"));
        [
            (Write::UpdateExpired, v4),
            (Write::NextExpired, v4),
            (Write::UpdateUnexpired, v4),
            (Write::UpdateExpired, v6),
            (Write::NextExpired, v6),
            (Write::ClaimPd, v6),
        ]
    }

    /// The same for a lease.
    fn lease_writes(n: u8) -> Vec<(Write, IpAddr)> {
        let v6 = v6(&format!("2001:db8:{n:x}::"));
        let others = [(Write::UpdateUnexpired, v6), (Write::RenewPd, v6)];
        writes(n).into_iter().chain(others).collect()
    }

    impl Write {
        fn is_pd(self) -> bool {
            matches!(self, Write::ClaimPd | Write::RenewPd)
        }

        /// Whether `ip` was written.
        async fn to<S: Storage>(
            self,
            db: &S,
            ip: IpAddr,
            id: &[u8],
            ttl: i64,
            state: Option<IpState>,
        ) -> Result<bool, S::Error> {
            let exp = secs_from_now(ttl);
            // not that of the entries that `seed` stores
            let net = if ip.is_ipv6() { v6("2001:db8:ffff::") } else { v4("10.255.0.0") };
            match self {
                Write::UpdateExpired => db.update_expired(ip, state, id, exp).await,
                Write::NextExpired => {
                    let got = db.next_expired(ip..=ip, &HashSet::new(), net, id, exp, state).await?;
                    Ok(got == Some(ip))
                }
                Write::ClaimPd => db.claim_pd(ip, 64, net, id, exp, state).await,
                Write::UpdateUnexpired => {
                    let state = state.unwrap_or(IpState::Reserve);
                    Ok(db.update_unexpired(ip, state, id, exp, Some(id)).await? == Some(ip))
                }
                Write::RenewPd => {
                    assert_eq!(state, Some(IpState::Lease));
                    Ok(db.renew_pd(ip, 64, id, exp).await? == Some(ip))
                }
            }
        }

        async fn stored<S: Storage>(self, db: &S, ip: IpAddr) -> Result<Option<State>, S::Error> {
            if self.is_pd() {
                db.get_pd(ip, 64).await
            } else {
                db.get(ip).await
            }
        }

        /// Replace the entry of `ip`, and return the new one.
        async fn seed<S: Storage>(
            self,
            db: &S,
            ip: IpAddr,
            id: &[u8],
            ttl: i64,
            state: IpState,
        ) -> Result<Option<State>, S::Error> {
            let (exp, state) = (secs_from_now(ttl), Some(state));
            if self.is_pd() {
                db.upsert_pd(ip, 64, ip, id, exp, state).await?;
            } else {
                db.delete(ip).await?;
                db.insert(ip, ip, id, exp, state).await?;
            }
            self.stored(db, ip).await
        }
    }

    /// Whether the entry is a lease, who has it, and for how many seconds, in steps
    /// of 20.
    fn lease_of(state: Option<State>) -> (bool, Option<Vec<u8>>, u64) {
        let state = state.expect("an entry");
        let info = state.as_ref();
        let left = info.expires_at().duration_since(SystemTime::now()).unwrap_or_default();
        let left = (left.as_secs_f64() / 20.0).round() as u64 * 20;
        (matches!(state, State::Leased(_)), info.id().map(<[u8]>::to_vec), left)
    }

    /// The client has more than it is being offered.
    #[tokio::test]
    async fn offer_keeps_live_lease() -> TestResult {
        let db = $new.await?;
        for (write, ip) in writes(1) {
            for state in [Some(IpState::Reserve), None] {
                let before = write.seed(&db, ip, &[1], 1000, IpState::Lease).await?;
                assert!(write.to(&db, ip, &[1], 60, state).await?, "{write:?} {state:?}");
                let after = write.stored(&db, ip).await?;
                assert_eq!(after, before, "{write:?} {state:?}");
                assert!(matches!(after, Some(State::Leased(_))), "{write:?} {state:?}");
            }
        }
        Ok(())
    }

    #[tokio::test]
    async fn offer_replaces_expired_lease_and_own_offer() -> TestResult {
        let db = $new.await?;
        let offer = Some(IpState::Reserve);
        for (write, ip) in writes(2) {
            for (owner, ttl, state) in [
                (1, -10, IpState::Lease),
                (1, 0, IpState::Lease),
                (2, -10, IpState::Lease),
                (1, 1000, IpState::Reserve),
            ] {
                let before = write.seed(&db, ip, &[owner], ttl, state).await?;
                let written = write.to(&db, ip, &[1], 60, offer).await?;
                if let (Write::UpdateUnexpired, ..=0) = (write, ttl) {
                    assert!(!written, "{owner} {ttl}");
                    assert_eq!(write.stored(&db, ip).await?, before, "{owner} {ttl}");
                    continue;
                }
                assert!(written, "{write:?} {owner} {ttl}");
                let got = lease_of(write.stored(&db, ip).await?);
                assert_eq!(got, (false, Some(vec![1]), 60), "{write:?} {owner} {ttl}");
            }
        }
        // an expired lease without an owner
        let recycles = |write| matches!(write, Write::UpdateExpired | Write::NextExpired);
        for (write, ip) in writes(2).into_iter().filter(|(write, _)| recycles(*write)) {
            write.seed(&db, ip, &[2], 60, IpState::Lease).await?;
            db.update_ip(ip, IpState::Lease, None, secs_from_now(-10)).await?;
            assert!(write.to(&db, ip, &[1], 60, offer).await?, "{write:?}");
            let got = lease_of(write.stored(&db, ip).await?);
            assert_eq!(got, (false, Some(vec![1]), 60), "{write:?}");
        }
        Ok(())
    }

    #[tokio::test]
    async fn commit_after_offer_and_lease() -> TestResult {
        let db = $new.await?;
        for (write, ip) in writes(3) {
            for stored in [IpState::Reserve, IpState::Lease] {
                // whether that is later or earlier
                for ttl in [2000, 60] {
                    write.seed(&db, ip, &[1], 1000, stored).await?;
                    let lease = Some(IpState::Lease);
                    assert!(write.to(&db, ip, &[1], ttl, lease).await?, "{write:?} {stored:?}");
                    let got = lease_of(write.stored(&db, ip).await?);
                    let left = if stored == IpState::Lease { ttl.max(1000) } else { ttl };
                    assert_eq!(got, (true, Some(vec![1]), left as u64), "{write:?} {stored:?}");
                }
            }
            // a lease that an offer left alone can be extended
            write.seed(&db, ip, &[1], 1000, IpState::Lease).await?;
            assert!(write.to(&db, ip, &[1], 60, None).await?, "{write:?}");
            let exp = secs_from_now(2000);
            let renewed = match write {
                Write::ClaimPd => db.renew_pd(ip, 64, &[1], exp).await?,
                _ => db.update_unexpired(ip, IpState::Lease, &[1], exp, Some(&[1])).await?,
            };
            assert_eq!(renewed, Some(ip), "{write:?}");
            let got = lease_of(write.stored(&db, ip).await?);
            assert_eq!(got, (true, Some(vec![1]), 2000), "{write:?}");
        }
        Ok(())
    }

    /// The client may still rely on the later end.
    #[tokio::test]
    async fn lease_keeps_its_later_end() -> TestResult {
        let db = $new.await?;
        for (write, ip) in lease_writes(10) {
            write.seed(&db, ip, &[1], 1000, IpState::Lease).await?;
            assert!(write.to(&db, ip, &[1], 60, Some(IpState::Lease)).await?, "{write:?} {ip}");
            let got = lease_of(write.stored(&db, ip).await?);
            assert_eq!(got, (true, Some(vec![1]), 1000), "{write:?} {ip}");
        }
        Ok(())
    }

    /// An end that is further away, like that of a BOOTP entry or an infinite lease, is
    /// replaced.
    #[tokio::test]
    async fn lease_end_is_kept_up_to_a_year() -> TestResult {
        const DAY: i64 = 24 * 60 * 60;
        let db = $new.await?;
        for (write, ip) in lease_writes(11) {
            for (ttl, left) in [
                (364 * DAY, 364 * DAY as u64),
                (366 * DAY, 60),
                (3360 * DAY, 60),
                (u32::MAX.into(), 60),
            ] {
                let what = format!("{write:?} {ip} {ttl}");
                write.seed(&db, ip, &[1], ttl, IpState::Lease).await?;
                assert!(write.to(&db, ip, &[1], 60, Some(IpState::Lease)).await?, "{what}");
                let got = lease_of(write.stored(&db, ip).await?);
                assert_eq!(got, (true, Some(vec![1]), left), "{what}");
            }
        }
        Ok(())
    }

    /// Whichever of the two is written last, the later end stays.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn concurrent_leases_keep_the_later_end() -> TestResult {
        let db = std::sync::Arc::new($new.await?);
        for round in 0..20u8 {
            for (write, ip) in lease_writes(12) {
                // skips the entry while the other one writes it
                if let Write::NextExpired = write {
                    continue;
                }
                write.seed(&*db, ip, &[1], 20, IpState::Lease).await?;
                let barrier = std::sync::Arc::new(tokio::sync::Barrier::new(2));
                let tasks = [60, 1000].map(|ttl| {
                    let (db, barrier) = (std::sync::Arc::clone(&db), std::sync::Arc::clone(&barrier));
                    tokio::spawn(async move {
                        barrier.wait().await;
                        write.to(&*db, ip, &[1], ttl, Some(IpState::Lease)).await.unwrap()
                    })
                });
                for task in tasks {
                    assert!(task.await?, "{write:?} {ip} {round}");
                }
                let got = lease_of(write.stored(&*db, ip).await?);
                assert_eq!(got, (true, Some(vec![1]), 1000), "{write:?} {ip} {round}");
            }
        }
        Ok(())
    }

    /// Any other entry that the client may take gets the end of the new lease.
    #[tokio::test]
    async fn only_a_running_lease_of_the_client_keeps_its_end() -> TestResult {
        let db = $new.await?;
        let lease = Some(IpState::Lease);
        for (write, ip) in lease_writes(13) {
            for (owner, ttl, state) in [
                (Some(1), 1000, IpState::Reserve),
                (Some(1), 1000, IpState::Probate),
                (Some(1), -10, IpState::Lease),
                (Some(2), -10, IpState::Lease),
                (None, -10, IpState::Lease),
            ] {
                let what = format!("{write:?} {ip} {owner:?} {ttl} {state:?}");
                write.seed(&db, ip, &[owner.unwrap_or(2)], ttl, state).await?;
                if owner.is_none() {
                    // no delegated prefix is without one
                    if write.is_pd() {
                        continue;
                    }
                    db.update_ip(ip, state, None, secs_from_now(ttl)).await?;
                }
                let before = write.stored(&db, ip).await?;
                let written = write.to(&db, ip, &[1], 60, lease).await?;
                let after = write.stored(&db, ip).await?;
                if let (Write::UpdateUnexpired | Write::RenewPd, ..0) = (write, ttl) {
                    assert!(!written, "{what}");
                    assert_eq!(after, before, "{what}");
                    continue;
                }
                assert!(written, "{what}");
                assert_eq!(lease_of(after), (true, Some(vec![1]), 60), "{what}");
            }
        }
        Ok(())
    }

    /// Nothing of an expired lease is kept, not even an end that is later.
    #[tokio::test]
    async fn expired_lease_gets_any_new_end() -> TestResult {
        let db = $new.await?;
        for (write, ip) in lease_writes(16) {
            // these need an entry that has not expired
            if let Write::UpdateUnexpired | Write::RenewPd = write {
                continue;
            }
            for owner in [1, 2] {
                write.seed(&db, ip, &[owner], -10, IpState::Lease).await?;
                assert!(write.to(&db, ip, &[1], -1000, Some(IpState::Lease)).await?, "{write:?}");
                let stored = write.stored(&db, ip).await?.expect("an entry");
                assert!(stored.as_ref().expires_at() < secs_from_now(-900), "{write:?} {ip}");
            }
        }
        Ok(())
    }

    /// Whatever ends a lease also ends one that was renewed for a shorter time.
    #[tokio::test]
    async fn a_kept_lease_can_be_ended() -> TestResult {
        let db = $new.await?;
        let lease = Some(IpState::Lease);
        for (write, ip) in lease_writes(14) {
            for end in ["release", "probation", "conflict"] {
                let what = format!("{write:?} {ip} {end}");
                // the others are for addresses
                if write.is_pd() && end != "release" {
                    continue;
                }
                write.seed(&db, ip, &[1], 1000, IpState::Lease).await?;
                assert!(write.to(&db, ip, &[1], 60, lease).await?, "{what}");
                let exp = secs_from_now(60);
                match end {
                    "release" if write.is_pd() => {
                        assert!(db.release_pd(ip, 64, &[1]).await?.is_some(), "{what}");
                    }
                    "release" => {
                        assert!(db.release_ip(ip, &[1]).await?.is_some(), "{what}");
                    }
                    "probation" => {
                        let got = db.update_unexpired(ip, IpState::Probate, &[1], exp, None);
                        assert_eq!(got.await?, Some(ip), "{what}");
                    }
                    _ => {
                        let got = db.update_ip(ip, IpState::Probate, None, exp);
                        assert!(got.await?.is_some(), "{what}");
                    }
                }
                if end != "release" {
                    let stored = write.stored(&db, ip).await?;
                    assert!(matches!(stored, Some(State::Probated(_))), "{what}: {stored:?}");
                    assert_eq!(lease_of(stored), (false, None, 60), "{what}");
                    continue;
                }
                // another client gets it
                let next = if write.is_pd() { Write::ClaimPd } else { Write::NextExpired };
                assert!(next.to(&db, ip, &[2], 60, lease).await?, "{what}");
                let got = lease_of(next.stored(&db, ip).await?);
                assert_eq!(got, (true, Some(vec![2]), 60), "{what}");
            }
        }
        Ok(())
    }

    /// The limit is for a new lease only: an offer leaves also these leases as they are.
    #[tokio::test]
    async fn offer_keeps_a_lease_that_lasts_for_years() -> TestResult {
        let db = $new.await?;
        for (write, ip) in writes(15) {
            for state in [Some(IpState::Reserve), None] {
                let ttl = 3360 * 24 * 60 * 60;
                let before = write.seed(&db, ip, &[1], ttl, IpState::Lease).await?;
                assert!(write.to(&db, ip, &[1], 60, state).await?, "{write:?} {state:?}");
                assert_eq!(write.stored(&db, ip).await?, before, "{write:?} {state:?}");
            }
        }
        Ok(())
    }

    #[tokio::test]
    async fn offer_does_not_take_a_lease_of_another_client() -> TestResult {
        let db = $new.await?;
        for (write, ip) in writes(4) {
            for state in [Some(IpState::Reserve), None] {
                let before = write.seed(&db, ip, &[2], 1000, IpState::Lease).await?;
                assert!(!write.to(&db, ip, &[1], 60, state).await?, "{write:?} {state:?}");
                assert_eq!(write.stored(&db, ip).await?, before, "{write:?} {state:?}");
            }
        }
        // nor one without an owner
        for (write, ip) in writes(4) {
            if let Write::ClaimPd = write {
                continue;
            }
            write.seed(&db, ip, &[1], 1000, IpState::Lease).await?;
            db.update_ip(ip, IpState::Lease, None, secs_from_now(1000)).await?;
            let before = write.stored(&db, ip).await?;
            assert!(!write.to(&db, ip, &[1], 60, Some(IpState::Reserve)).await?, "{write:?}");
            assert_eq!(write.stored(&db, ip).await?, before, "{write:?}");
        }
        Ok(())
    }

    /// Only an offer leaves the lease alone: a declined address is not one.
    #[tokio::test]
    async fn probation_replaces_a_live_lease() -> TestResult {
        let db = $new.await?;
        for (write, ip) in writes(5) {
            // which always stores an offer or a lease
            if let Write::NextExpired = write {
                continue;
            }
            write.seed(&db, ip, &[1], 1000, IpState::Lease).await?;
            assert!(write.to(&db, ip, &[1], 60, Some(IpState::Probate)).await?, "{write:?}");
            let stored = write.stored(&db, ip).await?;
            assert!(matches!(stored, Some(State::Probated(_))), "{write:?}: {stored:?}");
            assert_eq!(lease_of(stored), (false, Some(vec![1]), 60), "{write:?}");
        }
        Ok(())
    }

    /// Whichever of the two is written first, the client ends up with its lease.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn concurrent_offer_and_commit_keep_the_lease() -> TestResult {
        let db = std::sync::Arc::new($new.await?);
        for round in 0..20u8 {
            for (write, ip) in writes(100 + round) {
                match write {
                    Write::UpdateExpired => {
                        write.seed(&*db, ip, &[2], -10, IpState::Lease).await?;
                    }
                    Write::UpdateUnexpired => {
                        write.seed(&*db, ip, &[1], 20, IpState::Lease).await?;
                    }
                    Write::ClaimPd => {}
                    // skips the entry while the other one writes it
                    Write::NextExpired => continue,
                    Write::RenewPd => unreachable!("stores no offer"),
                }
                let barrier = std::sync::Arc::new(tokio::sync::Barrier::new(2));
                let mut tasks = Vec::new();
                for (ttl, state) in [(60, IpState::Reserve), (1000, IpState::Lease)] {
                    let (db, barrier) = (std::sync::Arc::clone(&db), std::sync::Arc::clone(&barrier));
                    tasks.push(tokio::spawn(async move {
                        barrier.wait().await;
                        write.to(&*db, ip, &[1], ttl, Some(state)).await.unwrap()
                    }));
                }
                for task in tasks {
                    assert!(task.await?, "{write:?} {round}");
                }
                let got = lease_of(write.stored(&*db, ip).await?);
                assert_eq!(got, (true, Some(vec![1]), 1000), "{write:?} {round}");
            }
        }
        Ok(())
    }

    /// In DHCPv4 the client can request the address as long as it is offered.
    #[tokio::test]
    async fn v4_offer_extends_a_lease_that_ends_before_it() -> TestResult {
        let db = $new.await?;
        for (write, ip) in writes(6) {
            for state in [Some(IpState::Reserve), None] {
                write.seed(&db, ip, &[1], 20, IpState::Lease).await?;
                assert!(write.to(&db, ip, &[1], 60, state).await?, "{write:?} {ip}");
                let stored = write.stored(&db, ip).await?;
                let network = stored.as_ref().map(|state| state.as_ref().network());
                assert_eq!(network, Some(ip), "{write:?} {ip}");
                let left = if ip.is_ipv4() { 60 } else { 20 };
                assert_eq!(lease_of(stored), (true, Some(vec![1]), left), "{write:?} {ip}");
            }
        }
        Ok(())
    }

    /// A lease only moves to another identifier of the client when it is committed.
    #[tokio::test]
    async fn v4_offer_keeps_the_owner_of_a_lease() -> TestResult {
        let db = $new.await?;
        let (ip, write) = (v4("10.16.7.1"), Write::UpdateUnexpired);
        let (lease, offer) = (IpState::Lease, IpState::Reserve);
        for (stored, state, ttl, expected) in [
            (lease, offer, 60, (true, Some(vec![1]), 1000)),
            // both end at the same time
            (lease, offer, 1000, (true, Some(vec![1]), 1000)),
            (lease, offer, 2000, (true, Some(vec![1]), 2000)),
            (offer, offer, 60, (false, Some(vec![2]), 60)),
            (lease, lease, 60, (true, Some(vec![2]), 1000)),
            (offer, lease, 60, (true, Some(vec![2]), 60)),
        ] {
            write.seed(&db, ip, &[1], 1000, stored).await?;
            let exp = secs_from_now(ttl);
            let got = db.update_unexpired(ip, state, &[1], exp, Some(&[2])).await?;
            assert_eq!(got, Some(ip), "{stored:?} {state:?}");
            assert_eq!(lease_of(db.get(ip).await?), expected, "{stored:?} {state:?}");
            // it is found under that one only
            for id in [1, 2] {
                let found = db.get_id(&[id]).await?;
                assert_eq!(found.is_some(), expected.1 == Some(vec![id]), "{stored:?} {state:?}");
            }
        }
        write.seed(&db, ip, &[1], 1000, lease).await?;
        db.update_unexpired(ip, IpState::Probate, &[1], secs_from_now(60), None).await?;
        let stored = db.get(ip).await?;
        assert!(matches!(stored, Some(State::Probated(_))), "{stored:?}");
        assert_eq!(lease_of(stored), (false, None, 60));
        Ok(())
    }

    /// `update_unexpired` stores what it is told in DHCPv6, in both backends: no
    /// DHCPv6 offer is written with it.
    #[tokio::test]
    async fn v6_update_unexpired_stores_any_state() -> TestResult {
        let db = $new.await?;
        let (ip, write) = (v6("2001:db8:8::"), Write::UpdateUnexpired);
        write.seed(&db, ip, &[1], 1000, IpState::Lease).await?;
        let exp = secs_from_now(60);
        let got = db.update_unexpired(ip, IpState::Reserve, &[1], exp, Some(&[2])).await?;
        assert_eq!(got, Some(ip));
        assert_eq!(lease_of(db.get(ip).await?), (false, Some(vec![2]), 60));
        Ok(())
    }

    /// An offer from a range can skip an entry that is being written, but it never
    /// undoes the commit.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn concurrent_offer_from_a_range_keeps_the_lease() -> TestResult {
        let db = std::sync::Arc::new($new.await?);
        for round in 0..20u8 {
            // an expired lease of another client, and one that is about to end
            for (owner, ttl) in [(2, -10), (1, 20)] {
                for ip in [v4("10.16.9.1"), v6("2001:db8:9::")] {
                    let what = format!("{ip} {owner} {round}");
                    Write::NextExpired.seed(&*db, ip, &[owner], ttl, IpState::Lease).await?;
                    let barrier = std::sync::Arc::new(tokio::sync::Barrier::new(2));
                    let offer = {
                        let (db, barrier) =
                            (std::sync::Arc::clone(&db), std::sync::Arc::clone(&barrier));
                        tokio::spawn(async move {
                            barrier.wait().await;
                            let offer = Some(IpState::Reserve);
                            Write::NextExpired.to(&*db, ip, &[1], 60, offer).await.map(drop)
                        })
                    };
                    barrier.wait().await;
                    let lease = Some(IpState::Lease);
                    let committed = Write::UpdateExpired.to(&*db, ip, &[1], 1000, lease).await?;
                    offer.await??;
                    assert!(committed, "{what}");
                    let got = lease_of(db.get(ip).await?);
                    assert_eq!(got, (true, Some(vec![1]), 1000), "{what}");
                }
            }
        }
        Ok(())
    }

    /// Concurrent DISCOVERs must never be handed the same address. Mirrors the
    /// two-step allocation of `IpManager::reserve_first`, retrying on a storage
    /// error.
    #[tokio::test]
    async fn concurrent_alloc_unique() -> TestResult {
        let db = std::sync::Arc::new($new.await?);
        let range = v4("10.9.0.1")..=v4("10.9.0.200");
        let net = v4("10.9.0.0");
        let exp = secs_from_now(60);
        let mut handles = Vec::new();
        for i in 0u16..16 {
            let (db, range) = (std::sync::Arc::clone(&db), range.clone());
            handles.push(tokio::spawn(async move {
                let id = i.to_be_bytes();
                let excl = HashSet::new();
                for attempt in 0..200u64 {
                    // the Box<dyn Error> is dropped before the await below (it is
                    // not Send)
                    if let Ok(ip) = alloc(&*db, &range, &excl, net, &id, exp).await {
                        return Some(ip);
                    }
                    tokio::time::sleep(Duration::from_millis(attempt.min(20))).await;
                }
                None
            }));
        }
        let mut seen = HashSet::new();
        for h in handles {
            let ip = h.await.unwrap().expect("allocation succeeded within retries");
            assert!(range.contains(&ip));
            assert!(seen.insert(ip), "duplicate allocation {ip}");
        }
        assert_eq!(seen.len(), 16);
        assert_eq!(db.count(IpState::Reserve).await?, 16);
        Ok(())
    }
        }
    };
}
