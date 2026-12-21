use std::{
    collections::{BTreeSet, HashMap},
    num::NonZeroUsize,
};

use time::UtcDateTime;

use super::{NewTokenId, ValidNewToken};

/// The NEW_TOKEN tokens an endpoint has accepted, so that it accepts each at
/// most once ([RFC 9000 §8.1.4]).
///
/// The record holds at most its capacity. A token is kept until it expires,
/// after which it would not validate again anyway; when the record is full,
/// the token that expires first is forgotten to make room, so such a token
/// could be accepted a second time. First and late Initials consult the
/// same record. The caller synchronizes access to it at admission.
///
/// Expiry uses the latest time observed by this record, even after it
/// becomes empty. An older sample cannot revive a token after cleanup.
/// If the wall clock moves backwards, this can temporarily reject more
/// tokens than the current clock alone would reject.
///
/// [RFC 9000 §8.1.4]: https://www.rfc-editor.org/rfc/rfc9000.html#section-8.1.4
#[derive(Debug)]
pub struct UsedNewTokens {
    capacity: NonZeroUsize,
    latest: UtcDateTime,
    expiry: HashMap<NewTokenId, UtcDateTime>,
    by_expiry: BTreeSet<(UtcDateTime, NewTokenId)>,
}

impl UsedNewTokens {
    /// An empty record of at most `capacity` tokens.
    #[must_use]
    pub fn new(capacity: NonZeroUsize) -> Self {
        Self {
            capacity,
            latest: UtcDateTime::MIN,
            expiry: HashMap::new(),
            by_expiry: BTreeSet::new(),
        }
    }

    /// Records `token` if still valid at the later of `now` and this
    /// record's latest observation. Returns `false` for an expired token
    /// or one whose earlier acceptance is still recorded.
    pub fn accept_once(&mut self, token: &ValidNewToken, now: UtcDateTime) -> bool {
        self.accept_if(token, now, || true)
    }

    pub(crate) fn available(&mut self, token: &ValidNewToken, now: UtcDateTime) -> bool {
        self.latest = self.latest.max(now);
        self.forget_expired();
        self.latest < token.expires_at && !self.expiry.contains_key(&token.id)
    }

    /// Run the publication step only while this token is available. A
    /// failed publication must not evict another token from a full record.
    pub(crate) fn accept_if(
        &mut self,
        token: &ValidNewToken,
        now: UtcDateTime,
        publish: impl FnOnce() -> bool,
    ) -> bool {
        if !self.available(token, now) || !publish() {
            return false;
        }
        if self.expiry.len() >= self.capacity.get()
            && let Some((expires_at, id)) = self.by_expiry.pop_first()
        {
            self.expiry.remove(&id);
            debug_assert!(
                expires_at > self.latest,
                "expired entries were forgotten above"
            );
        }
        self.expiry.insert(token.id, token.expires_at);
        self.by_expiry.insert((token.expires_at, token.id));
        true
    }

    /// The number of tokens recorded.
    #[must_use]
    pub fn len(&self) -> usize {
        self.expiry.len()
    }

    /// Whether no token is recorded.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.expiry.is_empty()
    }

    fn forget_expired(&mut self) {
        while let Some(&(expires_at, id)) = self.by_expiry.first()
            && expires_at <= self.latest
        {
            self.by_expiry.pop_first();
            self.expiry.remove(&id);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::{num::NonZeroUsize, time::Duration};

    use time::UtcDateTime;

    use super::UsedNewTokens;
    use crate::address_token::{NewTokenAddress, NewTokenId, ValidNewToken};

    fn start() -> UtcDateTime {
        UtcDateTime::from_unix_timestamp(1_800_000_000).unwrap()
    }

    fn token(id: u8, expires_in: u64) -> ValidNewToken {
        ValidNewToken {
            address: NewTokenAddress::Validated,
            id: NewTokenId([id; 16]),
            expires_at: start() + Duration::from_secs(expires_in),
        }
    }

    #[test]
    fn a_token_is_accepted_once() {
        let mut used = UsedNewTokens::new(NonZeroUsize::new(4).unwrap());
        assert!(used.accept_once(&token(1, 60), start()));
        assert!(!used.accept_once(&token(1, 60), start()));
        assert!(used.accept_once(&token(2, 60), start()));
        assert_eq!(used.len(), 2);
    }

    #[test]
    fn expired_tokens_are_forgotten() {
        let mut used = UsedNewTokens::new(NonZeroUsize::new(4).unwrap());
        assert!(used.accept_once(&token(1, 60), start()));
        let later = start() + Duration::from_secs(60);
        assert!(used.accept_once(&token(2, 120), later));
        assert_eq!(used.len(), 1);
    }

    #[test]
    fn expiry_between_inspection_and_acceptance_cannot_evict_a_live_token() {
        let mut used = UsedNewTokens::new(NonZeroUsize::MIN);
        let live = token(1, 120);
        let delayed = token(2, 60);
        assert!(used.accept_once(&live, start()));
        assert!(used.available(&delayed, start()));

        let deadline = delayed.expires_at;
        assert!(!used.accept_once(&delayed, deadline));
        assert!(!used.accept_once(&delayed, deadline + Duration::from_secs(1)));
        assert!(used.expiry.contains_key(&live.id));
        assert_eq!(used.len(), 1);
    }

    #[test]
    fn only_successful_publication_uses_or_evicts_a_token() {
        let mut used = UsedNewTokens::new(NonZeroUsize::MIN);
        let live = token(1, 120);
        let delayed = token(2, 60);
        let other = token(3, 120);
        assert!(used.accept_once(&live, start()));
        let now = delayed.expires_at;
        assert!(!used.accept_if(&delayed, now, || panic!("expired")));
        assert!(!used.accept_if(&live, now, || panic!("already used")));
        assert!(!used.accept_if(&other, now, || false));
        assert!(used.expiry.contains_key(&live.id));
        assert!(used.accept_if(&other, now, || true));
        assert!(used.expiry.contains_key(&other.id));
    }

    #[test]
    fn older_samples_cannot_publish_after_another_task_cleaned_the_record() {
        let mut used = UsedNewTokens::new(NonZeroUsize::MIN);
        let old = start();
        let shared = token(1, 60);
        let inspected = token(2, 60);
        let later = token(3, 120);
        assert!(used.available(&shared, old));
        assert!(used.available(&inspected, old));
        assert!(used.is_empty());

        // Another task wins, then a lookup at the deadline clears its entry.
        assert!(used.accept_once(&shared, old + Duration::from_secs(59)));
        assert!(used.available(&later, shared.expires_at));
        assert!(used.is_empty());
        for stale in [&shared, &inspected] {
            assert!(!used.accept_if(stale, old, || panic!("expired before publication")));
        }
        assert!(used.is_empty());
        assert!(used.accept_once(&later, old));
        assert!(used.expiry.contains_key(&later.id));
        assert!(!used.available(&shared, old));
    }

    #[test]
    fn a_full_record_forgets_the_token_that_expires_first() {
        let mut used = UsedNewTokens::new(NonZeroUsize::new(2).unwrap());
        assert!(used.accept_once(&token(1, 90), start()));
        assert!(used.accept_once(&token(2, 30), start()));
        assert!(used.accept_once(&token(3, 60), start()));
        assert_eq!(used.len(), 2);
        assert!(!used.accept_once(&token(1, 90), start()));
        assert!(!used.accept_once(&token(3, 60), start()));
        assert!(used.accept_once(&token(2, 30), start()));
    }
}
