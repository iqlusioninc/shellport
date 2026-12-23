//! A second handshake to the same listener can displace an attached shell.
//! Keep one reservation per worker in this window, including the Jobs tab.
//! The same server at two different addresses still needs a user's judgment.

use anyhow::{Result, ensure};
use std::{
    collections::HashSet,
    net::SocketAddr,
    sync::{Arc, Mutex},
};

#[derive(Default)]
struct State {
    resolving: usize,
    active: HashSet<SocketAddr>,
}

impl State {
    // Decide and install under one lock. An occupied address is never
    // replaced, even if the old worker has been asked to stop.
    fn claim(&mut self, address: SocketAddr, inspection: bool) -> bool {
        crate::authority::reserve(self.active.contains(&address), inspection, self.resolving)
            && self.active.insert(address)
    }
}

#[derive(Clone, Default)]
pub(super) struct Routes(Arc<Mutex<State>>);

pub(super) struct Lookup(Routes);

pub(super) struct Reservation(Routes, SocketAddr);

// Keep the original socket address for transport. Flow labels never
// identify a listener and only link-local unicast needs an interface
// here. In particular, [::1%N] and [::1] reach the same loopback socket.
fn listener(address: SocketAddr) -> SocketAddr {
    if let SocketAddr::V6(mut v6) = address
        && v6.ip().is_unicast_link_local()
    {
        v6.set_flowinfo(0);
        SocketAddr::V6(v6)
    } else {
        SocketAddr::new(address.ip().to_canonical(), address.port())
    }
}

impl Routes {
    // Count the pending lookup before starting DNS so an inspection can
    // see every terminal, even one without a resolved destination.
    pub fn terminal(&self) -> Lookup {
        self.0.lock().unwrap().resolving += 1;
        Lookup(self.clone())
    }

    pub fn inspection(&self, address: SocketAddr) -> Result<Reservation> {
        let address = listener(address);
        let mut state = self.0.lock().unwrap();
        if !state.claim(address, true) {
            ensure!(
                state.resolving == 0,
                "Wait for terminal addresses to resolve"
            );
            anyhow::bail!("Choose a separate jobs listener. This address is already in use.");
        }
        Ok(Reservation(self.clone(), address))
    }
}

impl Lookup {
    pub fn resolve(self, address: SocketAddr) -> Result<Reservation> {
        let address = listener(address);
        let Self(routes) = &self;
        // Install the resolved address before dropping the pending count.
        // No lock is held during DNS or while the worker owns the socket.
        ensure!(
            routes.0.lock().unwrap().claim(address, false),
            "Another tab is already using this address."
        );
        Ok(Reservation(routes.clone(), address))
    }
}

impl Drop for Lookup {
    fn drop(&mut self) {
        let Self(routes) = self;
        routes.0.lock().unwrap().resolving -= 1;
    }
}

impl Drop for Reservation {
    fn drop(&mut self) {
        let Self(routes, address) = self;
        routes.0.lock().unwrap().active.remove(address);
    }
}

#[test]
fn reservations_distinguish_interfaces_only_for_link_local_ipv6() {
    let routes = Routes::default();
    let loopback = "[::1]:51821".parse().unwrap();
    let alias = "[::1%42]:51821".parse().unwrap();
    let shell = routes.terminal().resolve(loopback).unwrap();
    assert!(routes.inspection(alias).is_err());
    assert!(routes.terminal().resolve(alias).is_err());
    drop(shell);
    let _job = routes.inspection(alias).unwrap();
    assert!(routes.terminal().resolve(loopback).is_err());

    let _a = routes
        .inspection("[fe80::1%1]:51821".parse().unwrap())
        .unwrap();
    let _b = routes
        .terminal()
        .resolve("[fe80::1%2]:51821".parse().unwrap())
        .unwrap();
}

#[test]
fn reservations_cover_dns_active_and_retiring_workers() {
    let routes = Routes::default();
    let a = "127.0.0.1:51821".parse().unwrap();
    let b = "127.0.0.1:51822".parse().unwrap();
    let lookup = routes.terminal();
    assert!(routes.inspection(a).is_err());
    let first = lookup.resolve(a).unwrap();
    assert!(routes.terminal().resolve(a).is_err());
    assert!(routes.inspection(a).is_err());
    let job = routes.inspection(b).unwrap();
    assert!(routes.terminal().resolve(b).is_err());
    drop(job);
    let second = routes.terminal().resolve(b).unwrap();
    drop(first);
    assert!(routes.inspection(b).is_err());
    drop(routes.terminal());
    assert!(routes.inspection(a).is_ok());
    drop(second);
    assert!(routes.inspection(b).is_ok());
}
