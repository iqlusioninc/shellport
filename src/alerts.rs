//! One silent notice per absence. Only a fresh incident bit crosses from
//! the inbox. No host, command, output, or click handler reaches the OS.

use rune::Waker;
use rune_notify::{Identity, Notification, Permission};
use shellport::recipes::Store;
use std::sync::mpsc::{self, Receiver};

const ID: &str = "shellport-activity";

#[derive(Default)]
pub(crate) struct Alerts {
    wake: Option<Waker>,
    store: Option<Store>,
    pending: Option<Receiver<Permission>>,
    saving: Option<Receiver<anyhow::Result<bool>>>,
    opted_in: bool,
    allowed: bool,
    error: Option<&'static str>,
    foreground_seen: bool,
    incident: bool,
    posted: bool,
}

impl Alerts {
    /// Only the ordinary interactive application calls setup. A saved
    /// choice still requires a non-prompting OS check on each launch.
    pub(crate) fn setup(&mut self, wake: Waker) {
        if rune_notify::is_headless() {
            return;
        }
        self.wake = Some(wake);
        self.store = Store::local().ok();
        match self.store.as_ref().and_then(|s| s.notifications().ok()) {
            Some(true) => {
                self.opted_in = true;
                self.check(false);
            }
            Some(false) => (),
            None => self.error = Some("Cannot read alert settings"),
        }
    }

    /// Never call post with undetermined permission. On macOS, even
    /// posting a silent notification could otherwise open a prompt.
    fn check(&mut self, ask: bool) {
        let Some(wake) = self.wake.clone() else {
            return;
        };
        let identity = Identity::new("io.iqlusion.Shellport", "Shellport");
        if rune_notify::register(&identity).is_err() {
            self.error = Some("Alerts unavailable");
            return;
        }
        let (tx, rx) = mpsc::channel();
        self.pending = Some(rx);
        let done = move |permission| {
            if tx.send(permission).is_ok() {
                wake();
            }
        };
        if ask {
            rune_notify::request_permission(done);
        } else {
            rune_notify::permission(done);
        }
    }

    pub(crate) fn control(&self) -> Option<(&'static str, Option<&'static str>)> {
        self.wake.as_ref()?;
        let title = if self.saving() {
            "Saving alert settings..."
        } else if self.pending.is_some() {
            "Cancel alerts"
        } else if self.opted_in {
            "Turn off alerts"
        } else {
            "Enable desktop alerts"
        };
        Some((title, self.error))
    }

    pub(crate) fn saving(&self) -> bool {
        self.saving.is_some()
    }

    pub(crate) fn toggle(&mut self) {
        if self.saving() {
            return;
        }
        self.error = None;
        if self.pending.take().is_some() || self.opted_in {
            // Invalidate the old receiver before changing the preference.
            // A delayed answer cannot enable a cancelled request.
            self.allowed = false;
            if self.opted_in {
                self.save(false);
            }
        } else {
            self.check(true);
        }
    }

    fn save(&mut self, value: bool) {
        // Revocation applies immediately. Grant only after the worker
        // confirms persistence, and never replay incidents from this gap.
        self.allowed = false;
        self.incident = false;
        let (Some(store), Some(wake)) = (self.store.clone(), self.wake.clone()) else {
            self.save_failed();
            return;
        };
        let (tx, rx) = mpsc::sync_channel(1);
        let worker = std::thread::Builder::new()
            .name("shellport-alerts".into())
            .spawn(move || {
                let result = store.set_notifications(value).map(|()| value);
                if tx.send(result).is_ok() {
                    wake();
                }
            });
        if worker.is_ok() {
            self.saving = Some(rx);
        } else {
            self.save_failed();
        }
    }

    fn save_failed(&mut self) {
        // Keep Turn off available to retry a failed revocation on disk.
        self.error = Some(if self.opted_in {
            "Off for now. Could not save setting."
        } else {
            "Alert setting not saved"
        });
    }

    pub(crate) fn focus(&mut self, active: bool) {
        self.incident = false;
        if active {
            self.foreground_seen = true;
            if std::mem::take(&mut self.posted) {
                rune_notify::remove(&[ID]);
            }
        }
    }

    pub(crate) fn incident(&mut self, active: bool) {
        self.incident |= !active && self.foreground_seen && self.opted_in && self.allowed;
    }

    fn take_notice(&mut self, active: bool, submitted: bool) -> bool {
        if submitted {
            self.incident(active);
        }
        std::mem::take(&mut self.incident) && !active && self.allowed && !self.posted
    }

    /// Consume incidents before permission and storage replies. An incident
    /// in the same batch as the grant predates its confirmation.
    pub(crate) fn poll(&mut self, active: bool, submitted: bool) -> bool {
        if self.take_notice(active, submitted) {
            let notice = Notification::new(ID, "Shellport").body("New activity to review.");
            self.posted = rune_notify::post(&notice);
            if !self.posted {
                self.allowed = false;
                self.error = Some("Alerts unavailable");
                return true;
            }
        }
        if let Some(rx) = &self.saving {
            match rx.try_recv() {
                Ok(Ok(value)) => {
                    self.opted_in = value;
                    self.allowed = value;
                }
                Ok(Err(_)) | Err(mpsc::TryRecvError::Disconnected) => self.save_failed(),
                Err(mpsc::TryRecvError::Empty) => return false,
            }
            self.saving = None;
            return true;
        }
        let Some(rx) = &self.pending else {
            return false;
        };
        let permission = match rx.try_recv() {
            Ok(p) => p,
            Err(mpsc::TryRecvError::Empty) => return false,
            Err(mpsc::TryRecvError::Disconnected) => Permission::Unavailable,
        };
        self.pending = None;
        if permission == Permission::Allowed {
            if self.opted_in {
                self.allowed = true;
            } else {
                self.save(true);
            }
        } else {
            self.allowed = false;
            self.error = Some(match permission {
                Permission::Denied => "Blocked in system settings",
                Permission::NotDetermined | Permission::Provisional => "Permission required",
                _ => "Alerts unavailable",
            });
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{sync::Arc, time::Duration};

    fn test_waker() -> (Waker, Receiver<()>) {
        let (tx, rx) = mpsc::channel();
        (Arc::new(move || tx.send(()).unwrap()), rx)
    }

    #[test]
    fn a_held_alert_choice_cannot_cross_visits() {
        use crate::{Tab, Window};
        use clap::Parser;
        let mut w = Window::new(shellport::Args::parse_from(["shellport"]));
        w.tab = Tab::Activity;
        w.active = true;
        // Cancelling a pending permission check exercises the same local
        // chooser without posting, asking the OS or saving preferences.
        let (_tx, rx) = mpsc::channel();
        w.alerts.wake = Some(std::sync::Arc::new(|| {}));
        w.alerts.pending = Some(rx);
        let display = crate::ui::pixels::Viewport(720, 480, 1);
        let mut rt = display.runtime(w);
        rt.hooks.on_focus = Some(crate::on_focus);
        rt.window_focus(true);
        rt.frame(0.);
        let (x, y) = rt.find("Cancel alerts").unwrap();
        rt.pointer_down(x, y);
        rt.frame(0.);
        rt.window_focus(false);
        rt.frame(0.);
        rt.window_focus(true);
        rt.frame(0.);
        rt.pointer_up(x, y);
        rt.frame(0.);
        assert!(rt.state.alerts.pending.is_some());
        display.held_resize(&mut rt, "Cancel alerts", |rt| {
            assert!(rt.find("Cancel alerts").is_none())
        });
        assert!(rt.state.alerts.pending.is_some());
        rt.click("Cancel alerts");
        assert!(rt.state.alerts.pending.is_none());
    }

    #[test]
    fn no_incident_replay_across_focus_or_consent() {
        let mut a = Alerts::default();
        assert!(a.control().is_none());
        assert!(!a.take_notice(false, true));
        a.opted_in = true;
        a.allowed = true;
        assert!(!a.take_notice(false, true)); // launching
        a.focus(true);
        a.incident(true);
        a.focus(false);
        assert!(!a.take_notice(false, false));
        a.incident(false);
        a.incident(false);
        assert!(a.take_notice(false, false));
        a.posted = true;
        assert!(!a.take_notice(false, true));
        a.posted = false; // avoid calling the OS in a unit test
        a.focus(true);
        a.focus(false);
        assert!(a.take_notice(false, true));
        a.incident(false);
        a.focus(true);
        assert!(!a.take_notice(false, false));
        a.allowed = false;
        a.incident(false);
        a.allowed = true;
        assert!(!a.take_notice(false, false));
    }

    #[test]
    fn late_or_denied_permission_never_enables_posting() {
        let (tx, rx) = mpsc::channel();
        let mut a = Alerts {
            pending: Some(rx),
            ..Alerts::default()
        };
        tx.send(Permission::Allowed).unwrap();
        a.toggle();
        assert!(!a.poll(false, false));
        assert!(!a.allowed);
        let (tx, rx) = mpsc::channel();
        a.pending = Some(rx);
        tx.send(Permission::Denied).unwrap();
        assert!(a.poll(false, false));
        assert!(!a.allowed);
        assert!(!a.opted_in);
        assert!(a.error.is_some());
    }

    #[test]
    fn successful_opt_in_is_persisted_and_explicitly_revocable() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let store = Store::at(dir.path().canonicalize()?.join("local"));
        let (wake, ready) = test_waker();
        let (tx, rx) = mpsc::channel();
        let mut a = Alerts {
            wake: Some(wake),
            store: Some(store.clone()),
            pending: Some(rx),
            ..Alerts::default()
        };
        a.focus(true);
        a.focus(false);
        assert!(!store.notifications()?);
        tx.send(Permission::Allowed)?;
        assert!(a.poll(false, true));
        assert!(a.saving());
        assert!(!a.take_notice(false, true));
        ready.recv_timeout(Duration::from_secs(5))?;
        assert!(a.poll(false, true));
        assert!(!a.saving());
        assert!(store.notifications()?);
        assert!(!a.take_notice(false, false));
        assert!(a.take_notice(false, true));
        a.incident(false);
        a.toggle();
        assert!(a.saving());
        assert!(!a.take_notice(false, true));
        ready.recv_timeout(Duration::from_secs(5))?;
        assert!(a.poll(false, false));
        assert!(!a.saving());
        assert!(!a.take_notice(false, true));
        assert!(!store.notifications()?);
        Ok(())
    }

    #[test]
    fn failed_saves_keep_alerts_off_and_allow_retry() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().canonicalize()?.join("local");
        std::fs::write(&path, b"not a directory")?;
        let (wake, ready) = test_waker();
        let mut a = Alerts {
            wake: Some(wake),
            store: Some(Store::at(path.clone())),
            ..Alerts::default()
        };
        a.save(true);
        ready.recv_timeout(Duration::from_secs(5))?;
        assert!(a.poll(false, false));
        assert!(!a.opted_in);
        assert!(!a.allowed);
        assert!(a.error.is_some());

        // Simulate a previously granted setting whose store became
        // unavailable before the user asked to withdraw consent.
        a.allowed = true;
        a.opted_in = true;
        a.toggle();
        assert!(!a.allowed);
        assert!(a.saving());
        ready.recv_timeout(Duration::from_secs(5))?;
        std::fs::remove_file(&path)?;
        a.toggle(); // The previous completion is still pending.
        assert!(a.poll(false, false));
        assert!(!a.allowed);
        assert!(a.error.is_some());
        assert_eq!(a.control().unwrap().0, "Turn off alerts");
        a.toggle();
        ready.recv_timeout(Duration::from_secs(5))?;
        assert!(a.poll(false, false));
        assert!(!a.opted_in);
        assert!(!a.allowed);
        assert!(a.error.is_none());
        Ok(())
    }
}
