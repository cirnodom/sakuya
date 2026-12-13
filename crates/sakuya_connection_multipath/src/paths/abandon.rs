//! Delivery of PATH_ABANDON. The packet carrying a response can be lost
//! after the path it identifies has stopped sending.

use alloc::collections::BTreeMap;
use sakuya_var_int::VarIntField;
use sakuya_wire_multipath::{frame::path_abandon::PathAbandonFrame, path_id::PathId};
use sakuya_wire_v1::transport_error::TransportErrorCode;

use super::{PathAdmissions, Paths, budget::PathLimitPolicy};

#[derive(Clone, Copy, Debug)]
pub(super) enum Transmission {
    Pending(TransportErrorCode),
    InFlight(TransportErrorCode),
}

#[derive(Debug, Default)]
pub(super) struct Abandonments(BTreeMap<PathId, Transmission>);

impl Abandonments {
    pub(super) fn respond(&mut self, path: PathId) {
        // Keep the original reason if the application had already asked
        // to close this path but the frame has not been written yet.
        self.0
            .entry(path)
            .or_insert(Transmission::Pending(TransportErrorCode::NO_ERROR));
    }
}

impl<I: Ord + Copy, P: PathLimitPolicy> Paths<I, P> {
    /// Request an explicit abandonment of a live path. An earlier request
    /// or a peer's abandonment already supplies the required frame.
    pub fn request_abandon(&mut self, path: PathId, reason: TransportErrorCode) -> bool {
        if !self.state(path).is_some_and(|state| !state.abandoned()) {
            return false;
        }
        let alloc::collections::btree_map::Entry::Vacant(slot) = self.abandonments.0.entry(path)
        else {
            return false;
        };
        slot.insert(Transmission::Pending(reason));
        true
    }

    /// Frames awaiting their first transmission or a repeat after loss.
    pub fn pending_abandonments(&self) -> impl Iterator<Item = PathAbandonFrame> + '_ {
        self.abandonments.0.iter().filter_map(|(&path, state)| {
            let Transmission::Pending(reason) = state else {
                return None;
            };
            Some(PathAbandonFrame::new(
                VarIntField::shortest(path),
                VarIntField::shortest(*reason),
            ))
        })
    }

    pub(crate) fn awaiting_abandon(&self, frame: &PathAbandonFrame) -> bool {
        matches!(self.abandonments.0.get(&frame.path_id().get()),
            Some(Transmission::Pending(reason)) if *reason == frame.error_code().get())
    }

    /// After the write, return whether the driver must stop this path.
    /// Retransmission and responding to the peer never stop it twice.
    pub fn wrote_abandon(
        &mut self,
        admissions: &mut PathAdmissions,
        frame: &PathAbandonFrame,
    ) -> bool {
        let path = frame.path_id().get();
        let Some(state @ Transmission::Pending(_)) = self.abandonments.0.get_mut(&path) else {
            return false;
        };
        let reason = frame.error_code().get();
        if !matches!(*state, Transmission::Pending(original) if original == reason) {
            return false;
        }
        *state = Transmission::InFlight(reason);
        self.sent_abandon(admissions, path)
    }

    /// Repeat a lost abandonment with its original reason (RFC 10069 §4.2).
    pub fn lost_abandon(&mut self, path: PathId) {
        self.repeat_abandon(path);
    }

    pub(crate) fn repeat_abandon(&mut self, path: PathId) -> bool {
        if let Some(state) = self.abandonments.0.get_mut(&path)
            && let Transmission::InFlight(reason) = *state
        {
            *state = Transmission::Pending(reason);
            return true;
        }
        false
    }

    /// Delivery settles every copy. It is not the peer's PATH_ABANDON and
    /// does not start the retention timer.
    pub fn delivered_abandon(&mut self, path: PathId) {
        self.abandonments.0.remove(&path);
    }
}
