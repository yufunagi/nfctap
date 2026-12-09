//! Pure, PC/SC-independent state machine for card touch, post-session RF grace, and removal.

use std::collections::{HashMap, HashSet};
use std::time::{Duration, Instant};

use crate::card::SessionState;

/// Polling interval while an `EMPTY` transition is held during an active transparent session.
pub(crate) const ACTIVE_SESSION_POLL_INTERVAL: Duration = Duration::from_millis(50);

/// Pending card-removal state for a reader whose `EMPTY` transition occurred during or
/// right after a transparent session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PendingRemoval {
    /// `EMPTY` observed while a transparent session is still active.
    DuringActiveSession,
    /// `EMPTY` observed after session end; waiting until the RF grace deadline.
    GraceDeadline(Instant),
}

/// Decision returned by [`WatcherStateMachine::on_present`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PresentDecision {
    /// Reader was not previously marked present and ATR is non-empty: attempt to connect.
    ShouldConnect,
    /// Already present, recovered from RF glitch, or empty transient ATR: no connect needed.
    Ignore,
}

/// Decision returned by [`WatcherStateMachine::on_empty`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum EmptyDecision {
    /// Physical removal outside any session grace window: emit `CardEvent::Removed` immediately.
    RemovedImmediately,
    /// Held pending session end or RF re-establishment grace window.
    Deferred,
    /// Reader was not marked present.
    Ignore,
}

/// Pure state machine tracking present cards and post-session removal grace periods.
#[derive(Debug, Default)]
pub(crate) struct WatcherStateMachine {
    present_readers: HashSet<String>,
    pending_removals: HashMap<String, PendingRemoval>,
}

impl WatcherStateMachine {
    /// Creates an empty state machine.
    pub(crate) fn new() -> Self {
        Self::default()
    }

    /// Computes the next `get_status_change` wait timeout given any pending removals.
    pub(crate) fn next_wait_timeout(&self, now: Instant) -> Duration {
        self.pending_removals
            .values()
            .map(|pending| match *pending {
                PendingRemoval::DuringActiveSession => ACTIVE_SESSION_POLL_INTERVAL,
                PendingRemoval::GraceDeadline(deadline) => deadline
                    .saturating_duration_since(now)
                    .max(Duration::from_millis(1)),
            })
            .min()
            .unwrap_or(Duration::from_secs(1))
    }

    /// Handles a `PRESENT` (non-`MUTE`) observation on `reader`.
    ///
    /// Returns `(decision, clear_ended_session)` where `clear_ended_session` is `true` if a
    /// pending post-session removal was cancelled by RF recovery.
    pub(crate) fn on_present(&mut self, reader: &str, has_atr: bool) -> (PresentDecision, bool) {
        let recovered = self.pending_removals.remove(reader).is_some();
        if !self.present_readers.contains(reader) && has_atr {
            (PresentDecision::ShouldConnect, recovered)
        } else {
            (PresentDecision::Ignore, recovered)
        }
    }

    /// Marks `reader` as having an active card (after successful connect or non-transient error).
    pub(crate) fn mark_present(&mut self, reader: String) {
        self.present_readers.insert(reader);
    }

    /// Handles an `EMPTY` observation on `reader` at timestamp `now`.
    pub(crate) fn on_empty(
        &mut self,
        reader: &str,
        session_state: Option<SessionState>,
        post_session_grace: Duration,
        now: Instant,
    ) -> EmptyDecision {
        if !self.present_readers.contains(reader) {
            return EmptyDecision::Ignore;
        }

        match session_state {
            Some(SessionState::Active) => {
                self.pending_removals
                    .entry(reader.to_string())
                    .or_insert(PendingRemoval::DuringActiveSession);
                EmptyDecision::Deferred
            }
            Some(SessionState::Ended(ended_at))
                if !post_session_grace.is_zero()
                    && now.saturating_duration_since(ended_at) <= post_session_grace =>
            {
                self.pending_removals
                    .entry(reader.to_string())
                    .or_insert(PendingRemoval::GraceDeadline(ended_at + post_session_grace));
                EmptyDecision::Deferred
            }
            _ => {
                self.pending_removals.remove(reader);
                self.present_readers.remove(reader);
                EmptyDecision::RemovedImmediately
            }
        }
    }

    /// Promotes any `DuringActiveSession` entries whose session has ended, and returns
    /// readers whose grace deadline has expired at `now`.
    pub(crate) fn poll_expired_removals<F>(
        &mut self,
        now: Instant,
        post_session_grace: Duration,
        mut lookup_session: F,
    ) -> Vec<String>
    where
        F: FnMut(&str) -> Option<SessionState>,
    {
        for (reader, pending) in &mut self.pending_removals {
            if matches!(pending, PendingRemoval::DuringActiveSession) {
                match lookup_session(reader) {
                    Some(SessionState::Active) => {}
                    Some(SessionState::Ended(ended_at)) => {
                        *pending = PendingRemoval::GraceDeadline(ended_at + post_session_grace);
                    }
                    None => {
                        *pending = PendingRemoval::GraceDeadline(now);
                    }
                }
            }
        }

        let expired: Vec<String> = self
            .pending_removals
            .iter()
            .filter(|(_, pending)| {
                matches!(pending, PendingRemoval::GraceDeadline(deadline) if now >= *deadline)
            })
            .map(|(reader, _)| reader.clone())
            .collect();

        let mut removed = Vec::new();
        for reader in expired {
            self.pending_removals.remove(&reader);
            if self.present_readers.remove(&reader) {
                removed.push(reader);
            }
        }
        removed
    }

    /// Removes all state for a physically unplugged reader; returns `true` if a card was present.
    pub(crate) fn on_reader_removed(&mut self, reader: &str) -> bool {
        self.pending_removals.remove(reader);
        self.present_readers.remove(reader)
    }

    /// Drains all present readers and clears pending removals (e.g. on PC/SC service stop).
    pub(crate) fn drain_all(&mut self) -> Vec<String> {
        self.pending_removals.clear();
        self.present_readers.drain().collect()
    }

    /// Returns `true` if `reader` is currently tracked as having a card present.
    #[cfg(test)]
    pub(crate) fn is_present(&self, reader: &str) -> bool {
        self.present_readers.contains(reader)
    }

    /// Returns the pending removal state for `reader`, if any.
    #[cfg(test)]
    pub(crate) fn pending_removal(&self, reader: &str) -> Option<PendingRemoval> {
        self.pending_removals.get(reader).copied()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normal_touch_and_immediate_removal_without_session() {
        let mut sm = WatcherStateMachine::new();
        let t0 = Instant::now();
        let grace = Duration::from_millis(500);

        // Empty ATR is ignored
        assert_eq!(
            sm.on_present("Reader 0", false),
            (PresentDecision::Ignore, false)
        );
        // Non-empty ATR triggers connect
        assert_eq!(
            sm.on_present("Reader 0", true),
            (PresentDecision::ShouldConnect, false)
        );
        sm.mark_present("Reader 0".into());

        // Duplicate PRESENT while present is ignored
        assert_eq!(
            sm.on_present("Reader 0", true),
            (PresentDecision::Ignore, false)
        );

        // Normal physical removal fires immediately (0ms)
        assert_eq!(
            sm.on_empty("Reader 0", None, grace, t0),
            EmptyDecision::RemovedImmediately
        );
        assert!(!sm.is_present("Reader 0"));
    }

    #[test]
    fn empty_during_active_session_promotes_and_expires_after_grace() {
        let mut sm = WatcherStateMachine::new();
        let t0 = Instant::now();
        let grace = Duration::from_millis(500);

        sm.mark_present("Reader 0".into());

        // EMPTY during active session is deferred
        assert_eq!(
            sm.on_empty("Reader 0", Some(SessionState::Active), grace, t0),
            EmptyDecision::Deferred
        );
        assert_eq!(
            sm.pending_removal("Reader 0"),
            Some(PendingRemoval::DuringActiveSession)
        );
        assert_eq!(sm.next_wait_timeout(t0), ACTIVE_SESSION_POLL_INTERVAL);

        // Still active -> does not expire
        assert!(
            sm.poll_expired_removals(t0 + Duration::from_millis(100), grace, |_| {
                Some(SessionState::Active)
            })
            .is_empty()
        );

        // Session ends at t1 -> promotes to GraceDeadline(t1 + 500ms)
        let t1 = t0 + Duration::from_millis(120);
        assert!(
            sm.poll_expired_removals(t1, grace, |_| Some(SessionState::Ended(t1)))
                .is_empty()
        );
        assert_eq!(
            sm.pending_removal("Reader 0"),
            Some(PendingRemoval::GraceDeadline(t1 + grace))
        );

        // After grace deadline -> confirms removal
        let t2 = t1 + grace + Duration::from_millis(1);
        let removed = sm.poll_expired_removals(t2, grace, |_| Some(SessionState::Ended(t1)));
        assert_eq!(removed, vec!["Reader 0".to_string()]);
        assert!(!sm.is_present("Reader 0"));
    }

    #[test]
    fn rf_recovery_within_grace_cancels_removal_without_reconnecting() {
        let mut sm = WatcherStateMachine::new();
        let t0 = Instant::now();
        let grace = Duration::from_millis(500);

        sm.mark_present("Reader 0".into());

        // EMPTY 100ms after session end -> deferred
        let t1 = t0 + Duration::from_millis(100);
        assert_eq!(
            sm.on_empty("Reader 0", Some(SessionState::Ended(t0)), grace, t1),
            EmptyDecision::Deferred
        );

        // Card returns before grace expires -> ignore reconnect, signal session cleanup
        assert_eq!(
            sm.on_present("Reader 0", true),
            (PresentDecision::Ignore, true)
        );
        assert!(sm.is_present("Reader 0"));
        assert_eq!(sm.pending_removal("Reader 0"), None);
    }

    #[test]
    fn empty_when_session_entry_missing_expires_immediately_on_poll() {
        let mut sm = WatcherStateMachine::new();
        let t0 = Instant::now();
        let grace = Duration::from_millis(500);

        sm.mark_present("Reader 0".into());
        assert_eq!(
            sm.on_empty("Reader 0", Some(SessionState::Active), grace, t0),
            EmptyDecision::Deferred
        );

        // SessionGuard dropped with started == false (entry removed) -> expires immediately
        let removed = sm.poll_expired_removals(t0 + Duration::from_millis(10), grace, |_| None);
        assert_eq!(removed, vec!["Reader 0".to_string()]);
    }
}
