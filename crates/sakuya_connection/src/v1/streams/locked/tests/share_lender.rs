//! The entry to a layer of the tests: it lends a locked set, as the
//! connection's entry does while the layer has not ended.

use super::*;
use crate::v1::application_handles::layer_call::LayerLender;

/// Lends the set of the shared state it holds, until that has an end.
pub(in crate::v1::streams::locked) struct ShareLender<Lc, K, H, Rs: StreamResets, P, E>(
    pub(in crate::v1::streams::locked) Arc<StreamSetShare<Lc, K, H, Rs, P, E>>,
);

impl<Lc, K, H, Rs: StreamResets, P, E> Clone for ShareLender<Lc, K, H, Rs, P, E> {
    fn clone(&self) -> Self {
        Self(Arc::clone(&self.0))
    }
}

impl<Lc: Clone, K, H, Rs: StreamResets, P, E> ShareLender<Lc, K, H, Rs, P, E> {
    fn check_open(&self) -> Result<(), LayerEndedError<Lc>> {
        match self.0.panic_end().or(lock(&self.0.set).end.as_ref()) {
            Some(end) => Err(LayerEndedError::new(end.clone())),
            None => Ok(()),
        }
    }
}

impl<Lc: Clone, K, H: Clone, Rs: StreamResets, P, E> LayerLender
    for ShareLender<Lc, K, H, Rs, P, E>
{
    type Set = LockedStreamSet<Lc, K, H, Rs, P, E>;
    type Publisher = ();
    type CloseCause = Lc;

    /// The driver's side of the tests does not borrow the layer, so it may end
    /// it while `op` runs: looked for before and after.
    fn with<R>(
        &self,
        op: impl FnOnce(&mut Self::Set, &mut ()) -> R,
    ) -> Result<R, LayerEndedError<Lc>> {
        self.check_open()?;
        let mut set = LockedStreamSet {
            shared: Arc::clone(&self.0),
            intake: self.0.intake.clone(),
        };
        let result = op(&mut set, &mut ());
        self.check_open()?;
        Ok(result)
    }
}
