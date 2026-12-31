//! Local admission and drain guards. Database route expiry is not evidence
//! that a local operation has stopped; the gate and all live guards must agree.
use std::sync::{Arc, Mutex};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Phase {
    Starting,
    Ready,
    Draining,
    Sealed,
    Faulted,
}

#[derive(Clone, Copy)]
pub(crate) enum Work {
    Connection = 0,
    Call = 1,
    Session = 2,
    Transfer = 3,
    Flow = 4,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Snapshot {
    pub(crate) phase: Phase,
    pub(crate) active: [usize; 5],
}

#[derive(Clone)]
pub(crate) struct Gate(Arc<Mutex<Snapshot>>);

// A guard is deliberately not Clone. Continuations must acquire a separate
// counted guard before handing work to another asynchronous task.
pub(crate) struct Guard {
    gate: Gate,
    work: Work,
}

impl Gate {
    pub(crate) fn new() -> Self {
        Self(Arc::new(Mutex::new(Snapshot {
            phase: Phase::Starting,
            active: [0; 5],
        })))
    }

    pub(crate) fn snapshot(&self) -> Snapshot {
        *self.0.lock().unwrap()
    }

    // A lease/broker failure does not release guards or terminate work. It
    // stops new admissions and continuations until a new incarnation is built.
    pub(crate) fn fault(&self) {
        self.0.lock().unwrap().phase = Phase::Faulted;
    }

    pub(crate) fn activate(&self) -> bool {
        self.transition(Phase::Starting, Phase::Ready)
    }

    pub(crate) fn begin_drain(&self) -> bool {
        self.transition(Phase::Ready, Phase::Draining)
    }

    // The caller must first verify database and broker health and cancel the
    // durable drain. A sealed gate cannot be reopened by this operation.
    pub(crate) fn cancel_drain(&self) -> bool {
        self.transition(Phase::Draining, Phase::Ready)
    }

    fn transition(&self, from: Phase, to: Phase) -> bool {
        let mut state = self.0.lock().unwrap();
        if state.phase != from {
            return false;
        }
        state.phase = to;
        true
    }

    // New unrelated work is admitted on ready nodes only. Check and count
    // are atomic with draining and sealing, so no late admission can race stop.
    pub(crate) fn admit(&self, work: Work) -> Option<Guard> {
        self.acquire(work, false)
    }

    // Only the Runtime's exact read-only result path may call this. It
    // cannot dispatch native work; counted guard prevents seal racing read.
    pub(crate) fn retained_read(&self) -> Option<Guard> {
        self.acquire(Work::Call, true)
    }
    pub(crate) fn continue_work(&self, parent: &Guard, work: Work) -> Option<Guard> {
        if !Arc::ptr_eq(&self.0, &parent.gate.0) {
            return None;
        }
        self.acquire(work, true)
    }

    fn acquire(&self, work: Work, continuation: bool) -> Option<Guard> {
        let mut state = self.0.lock().unwrap();
        if state.phase != Phase::Ready && !(continuation && state.phase == Phase::Draining) {
            return None;
        }
        let count = &mut state.active[work as usize];
        *count = count.checked_add(1)?;
        Some(Guard {
            gate: self.clone(),
            work,
        })
    }

    // A failed attempt has no effect: existing guards can finish naturally.
    // A successful seal is permanent for this process incarnation; the
    // orchestrator still must verify durable ownership and the peer readiness.
    pub(crate) fn try_seal(&self) -> bool {
        let mut state = self.0.lock().unwrap();
        if state.phase != Phase::Draining || state.active.iter().any(|&n| n != 0) {
            return false;
        }
        state.phase = Phase::Sealed;
        true
    }
}

impl Guard {
    // The live parent already holds a counted slot, proving local continuity.
    // The caller separately verifies that the operation belongs to the parent
    // and that authorization, generation and route fence are still valid.
    pub(crate) fn continue_with(&self, work: Work) -> Option<Guard> {
        self.gate.acquire(work, true)
    }
}

impl Drop for Guard {
    fn drop(&mut self) {
        let mut state = self.gate.0.lock().unwrap();
        state.active[self.work as usize] -= 1;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn draining_waits_for_every_local_guard_and_rejects_new_work() {
        let gate = Gate::new();
        assert!(gate.admit(Work::Connection).is_none());
        assert!(gate.activate());
        let connection = gate.admit(Work::Connection).unwrap();
        let call = gate.admit(Work::Call).unwrap();
        let session = gate.admit(Work::Session).unwrap();
        let flow = gate.admit(Work::Flow).unwrap();
        assert!(gate.begin_drain());
        assert!(gate.admit(Work::Call).is_none());
        let transfer = call.continue_with(Work::Transfer).unwrap();
        assert_eq!(gate.snapshot().active, [1; 5]);
        assert!(!gate.try_seal());
        drop((connection, call, session, flow));
        assert!(!gate.try_seal());
        drop(transfer);
        assert!(gate.try_seal());
        assert_eq!(gate.snapshot().phase, Phase::Sealed);
        assert!(!gate.cancel_drain());
        assert!(gate.admit(Work::Connection).is_none());
    }

    #[test]
    fn new_admission_cannot_race_successful_seal() {
        for _ in 0..64 {
            let gate = Gate::new();
            assert!(gate.activate());
            let peer = gate.clone();
            let barrier = Arc::new(std::sync::Barrier::new(2));
            let other = barrier.clone();
            let thread = std::thread::spawn(move || {
                let guard = peer.admit(Work::Call);
                other.wait();
                guard
            });
            assert!(gate.begin_drain());
            barrier.wait();
            let guard = thread.join().unwrap();
            if guard.is_some() {
                assert!(!gate.try_seal());
            }
            drop(guard);
            assert!(gate.try_seal());
            assert_eq!(gate.snapshot().active, [0; 5]);
        }
    }

    #[test]
    fn cancelled_drain_retains_existing_guards() {
        let gate = Gate::new();
        assert!(gate.activate());
        let guard = gate.admit(Work::Call).unwrap();
        assert!(gate.begin_drain());
        assert!(gate.cancel_drain());
        let second = gate.admit(Work::Call).unwrap();
        assert_eq!(gate.snapshot().active[Work::Call as usize], 2);
        drop((guard, second));
        assert_eq!(gate.snapshot().active, [0; 5]);
    }
}
