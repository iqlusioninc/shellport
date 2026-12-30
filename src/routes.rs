//! A second handshake to the same listener can displace an attached shell.
//! Keep one reservation per worker in this window, including the Jobs tab.
//! The same server at two different addresses still needs a user's judgment.

use anyhow::{Context, Result, ensure};
use shellguard::tokio::Cancellation;
use std::{
    collections::HashSet,
    net::SocketAddr,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{
    sync::Notify,
    time::{Instant, timeout_at},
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

#[derive(Default)]
struct Registry {
    state: Mutex<State>,
    changed: Notify,
}

#[derive(Clone, Default)]
pub(super) struct Routes(Arc<Registry>);

pub(super) struct Lookup(Routes);

pub(super) struct Reservation {
    routes: Routes,
    address: SocketAddr,
    #[cfg(feature = "tailscale")]
    lease: Option<Lease>,
}

impl Reservation {
    fn new(routes: Routes, address: SocketAddr) -> Self {
        Self {
            routes,
            address,
            #[cfg(feature = "tailscale")]
            lease: None,
        }
    }

    #[cfg(feature = "tailscale")]
    pub(crate) fn with_lease(mut self, lease: Lease) -> Self {
        self.lease = Some(lease);
        self
    }
}

/// One independently revocable network per ephemeral attachment. The SDK
/// receives only the scoped network, never the authority to replace rules.
#[cfg(feature = "tailscale")]
pub(super) struct Lease(shellguard::tokio::Firewall);

#[cfg(feature = "tailscale")]
impl Lease {
    pub(crate) fn service(port: u16) -> Result<(Self, shellguard::tokio::Network)> {
        use shellguard::tokio::firewall::{Firewall, Flow, Location, NetworkId, Rule, Zone};
        ensure!(port != 0, "expected a nonzero UDP port");
        let local = Location {
            network: NetworkId(0),
            zone: Zone(0),
        };
        let peer = Location {
            network: NetworkId(1),
            zone: Zone(0),
        };
        let firewall = Firewall::new([
            Rule::allow(Flow::send(local, peer, port)),
            Rule::allow(Flow::receive(local, peer, port)),
        ]);
        let network = firewall.network(local, peer)?;
        Ok((Self(firewall), network))
    }
}

#[cfg(feature = "tailscale")]
impl Drop for Lease {
    fn drop(&mut self) {
        // Poisoning and revision exhaustion also deny all further access.
        let _ = self.0.replace([]);
    }
}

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
        self.0.state.lock().unwrap().resolving += 1;
        Lookup(self.clone())
    }

    // Wake both the ShellGuard driver and any worker still waiting for
    // terminal DNS. Each waiter checks its own cancellation token.
    pub fn cancel(&self, stop: &Cancellation) {
        stop.cancel();
        self.0.changed.notify_waiters();
    }

    // A paired launch starts the terminal and its jobs view together.
    // Wait on the jobs worker while the terminal resolves its address.
    // Always recheck the reservation under lock after waking, and never
    // wait for an occupied route to become available.
    pub async fn jobs(&self, address: SocketAddr, stop: &Cancellation) -> Result<Reservation> {
        self.jobs_within(address, stop, Duration::from_secs(10))
            .await
    }

    pub async fn jobs_within(
        &self,
        address: SocketAddr,
        stop: &Cancellation,
        wait: Duration,
    ) -> Result<Reservation> {
        let address = listener(address);
        let deadline = Instant::now() + wait;
        loop {
            // Register before checking either predicate. Completion or
            // cancellation between the check and await must wake us too.
            let mut changed = std::pin::pin!(self.0.changed.notified());
            changed.as_mut().enable();
            {
                let mut state = self.0.state.lock().unwrap();
                ensure!(!stop.is_cancelled(), "Cancelled");
                if state.claim(address, true) {
                    return Ok(Reservation::new(self.clone(), address));
                }
                ensure!(
                    state.resolving != 0 && !state.active.contains(&address),
                    "Choose a separate jobs listener. This address is already in use."
                );
            }
            tokio::select! {
                () = stop.cancelled() => anyhow::bail!("Cancelled"),
                result = timeout_at(deadline, changed) => {
                    result.context("Wait for terminal addresses to resolve")?;
                }
            }
        }
    }
}

impl Lookup {
    pub fn resolve(self, address: SocketAddr) -> Result<Reservation> {
        let address = listener(address);
        let Self(routes) = &self;
        // Install the resolved address before dropping the pending count.
        // No lock is held during DNS or while the worker owns the socket.
        ensure!(
            routes.0.state.lock().unwrap().claim(address, false),
            "Another tab is already using this address."
        );
        Ok(Reservation::new(routes.clone(), address))
    }
}

impl Drop for Lookup {
    fn drop(&mut self) {
        let Self(routes) = self;
        routes.0.state.lock().unwrap().resolving -= 1;
        // Even a non-final resolution can occupy a waiter's address.
        routes.0.changed.notify_waiters();
    }
}

impl Drop for Reservation {
    fn drop(&mut self) {
        // Retire the old SDK queues before another worker claims the address.
        // A datagram already accepted by the SDK cannot be recalled.
        #[cfg(feature = "tailscale")]
        drop(self.lease.take());
        self.routes
            .0
            .state
            .lock()
            .unwrap()
            .active
            .remove(&self.address);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::session::drive;
    use std::{
        pin::{Pin, pin},
        sync::atomic::{AtomicBool, Ordering},
        task::{Context, Wake},
    };

    // Check that the event itself wakes an already suspended reservation.
    // Merely polling it again could hide a missing notification.
    #[derive(Default)]
    struct Woken(AtomicBool);

    impl Wake for Woken {
        fn wake(self: Arc<Self>) {
            self.0.store(true, Ordering::Relaxed);
        }
    }

    fn wake_on<T>(waiter: Pin<&mut impl Future>, action: impl FnOnce() -> T) -> T {
        let seen = Arc::new(Woken::default());
        let waker = seen.clone().into();
        assert!(waiter.poll(&mut Context::from_waker(&waker)).is_pending());
        assert!(!seen.0.load(Ordering::Relaxed));
        let result = action();
        assert!(seen.0.load(Ordering::Relaxed));
        result
    }

    #[test]
    fn reservations_distinguish_interfaces_only_for_link_local_ipv6() -> Result<()> {
        drive(async {
            let routes = Routes::default();
            let stop = Cancellation::default();
            let loopback = "[::1]:51821".parse()?;
            let alias = "[::1%42]:51821".parse()?;
            let shell = routes.terminal().resolve(loopback)?;
            assert!(routes.jobs(alias, &stop).await.is_err());
            assert!(routes.terminal().resolve(alias).is_err());
            drop(shell);
            let _job = routes.jobs(alias, &stop).await?;
            assert!(routes.terminal().resolve(loopback).is_err());

            let _a = routes.jobs("[fe80::1%1]:51821".parse()?, &stop).await?;
            let _b = routes.terminal().resolve("[fe80::1%2]:51821".parse()?)?;
            Ok(())
        })
    }

    #[cfg(feature = "tailscale")]
    #[test]
    fn retiring_a_listener_revokes_only_its_own_service() -> Result<()> {
        let routes = Routes::default();
        let address: SocketAddr = "100.64.0.1:51821".parse()?;
        let (lease, network) = Lease::service(address.port())?;
        let first = routes.terminal().resolve(address)?.with_lease(lease);
        network.check_send(address.port())?;
        network.check_receive(address.port())?;
        assert!(network.check_send(51822).is_err());
        assert!(network.check_receive(51822).is_err());
        assert!(routes.terminal().resolve(address).is_err());
        let (lease, replacement) = Lease::service(address.port())?;
        drop(first);
        let _next = routes.terminal().resolve(address)?.with_lease(lease);
        assert!(network.check_send(address.port()).is_err());
        assert!(network.check_receive(address.port()).is_err());
        replacement.check_send(address.port())?;
        replacement.check_receive(address.port())?;
        Ok(())
    }

    #[test]
    fn cancellation_wakes_a_waiter_without_waiting_for_dns() -> Result<()> {
        drive(async {
            let routes = Routes::default();
            let stop = Cancellation::default();
            let address = "127.0.0.1:51821".parse()?;
            let _lookup = routes.terminal();
            let mut waiting = pin!(routes.jobs(address, &stop));
            // Also cover callers that only own the cancellation token.
            wake_on(waiting.as_mut(), || stop.cancel());
            assert_eq!(waiting.await.err().unwrap().to_string(), "Cancelled");
            assert!(routes.jobs(address, &stop).await.is_err());
            Ok(())
        })
    }

    #[test]
    fn reservations_cover_dns_active_and_retiring_workers() -> Result<()> {
        drive(async {
            let routes = Routes::default();
            let stop = Cancellation::default();
            let a = "127.0.0.1:51821".parse()?;
            let b = "127.0.0.1:51822".parse()?;
            let lookup = routes.terminal();
            let pending = routes.terminal();
            let mut conflict = pin!(routes.jobs(a, &stop));
            let mut distinct = pin!(routes.jobs(b, &stop));
            let first = wake_on(conflict.as_mut(), || lookup.resolve(a))?;
            // The first terminal owns a even while the second is resolving.
            assert!(conflict.await.is_err());
            assert!(routes.terminal().resolve(a).is_err());
            wake_on(distinct.as_mut(), || drop(pending));
            let job = distinct.await?;
            assert!(routes.terminal().resolve(b).is_err());
            drop(job);
            let second = routes.terminal().resolve(b)?;
            drop(first);
            assert!(routes.jobs(b, &stop).await.is_err());
            assert!(routes.jobs(a, &stop).await.is_ok());
            drop(second);
            assert!(routes.jobs(b, &stop).await.is_ok());
            Ok(())
        })
    }
}
