//! Tests for the lower bounds that let `discard_expired` skip its pass and
//! `hand_back_oldest_ack_eliciting_content` start where it left off.
//!
//! `DequeSendJournals` keeps `expiry_lower_bound`, a time no later than the
//! `retain_until` of every `Lost` record, so `discard_expired` can return
//! without walking the records while `now` is still before it. The first
//! group checks that the bound never changes what is removed or kept; the
//! second checks that calls before the bound compare no record, and that a
//! drop panicking during cleanup leaves a bound no later than the deadlines
//! that remain.

use super::*;

/// Differential tests: one sequence of operations is applied to two journals,
/// one cleaned by the old way (a full `retain` on every `discard_expired`, a
/// walk from the oldest record on every hand-back) and one using the lower
/// bounds. After each step the
/// results, the remaining records and the next packet number must agree, and
/// the lower bound must not be later than the earliest `Lost` deadline.
mod differential {
    use super::*;
    use std::collections::BTreeMap;

    type Record = SentPacketRecord<Duration, &'static str, u8>;

    /// One operation on the journals, replayable on several journals.
    #[derive(Clone, Copy, Debug)]
    enum Step {
        Seal(u8, &'static str),
        Sent(PacketNumber, Duration),
        Unknown(PacketNumber, Duration),
        DeclareLost(PacketNumber, Duration),
        Ack(PacketNumber, PacketNumber),
        EndLink(u8),
        HandBack,
        Discard(Duration),
    }

    /// What a [`Step`] returned, so two journals can be compared step by step.
    #[derive(Debug, PartialEq, Eq)]
    enum Outcome {
        Sealed(PacketNumber),
        Sent(Record),
        Unknown(Record),
        DeclaredLost(Option<Record>),
        Acknowledged(Vec<Record>),
        EndedLink(Vec<Record>),
        HandedBack(Option<Record>),
        Discarded,
    }

    /// A journal plus the sealed packets not yet sent, so steps can refer to them.
    #[derive(Default)]
    struct Run {
        journals: Journals,
        sealed: BTreeMap<PacketNumber, DequeSealedPacket>,
    }

    impl Run {
        fn apply(
            &mut self,
            step: Step,
            discard: fn(&mut Journals, Duration),
            hand_back: fn(&mut Journals) -> Option<&Record>,
        ) -> Outcome {
            match step {
                Step::Seal(link, summary) => {
                    let sealed = seal(&mut self.journals, link, summary);
                    let number = sealed.number;
                    self.sealed.insert(number, sealed);
                    Outcome::Sealed(number)
                }
                Step::Sent(number, at) => {
                    let sealed = self.sealed.remove(&number).unwrap();
                    Outcome::Sent(self.journals.sent(sealed, at).clone())
                }
                Step::Unknown(number, until) => {
                    let sealed = self.sealed.remove(&number).unwrap();
                    Outcome::Unknown(self.journals.send_result_unknown(sealed, until).clone())
                }
                Step::DeclareLost(number, until) => {
                    Outcome::DeclaredLost(self.journals.declare_lost(number, until).cloned())
                }
                Step::Ack(first, last) => Outcome::Acknowledged(
                    self.journals.take_acknowledged(&(first..=last)).collect(),
                ),
                Step::EndLink(link) => {
                    let taken: Vec<_> = self.journals.take_link_path(&link).collect();
                    for record in &taken {
                        self.sealed.remove(&record.number);
                    }
                    Outcome::EndedLink(taken)
                }
                Step::HandBack => Outcome::HandedBack(hand_back(&mut self.journals).cloned()),
                Step::Discard(now) => {
                    discard(&mut self.journals, now);
                    Outcome::Discarded
                }
            }
        }
    }

    /// The old cleanup: a full pass that keeps everything not yet expired.
    fn discard_by_retaining(journals: &mut Journals, now: Duration) {
        journals.records.retain(|r| match r.state {
            SentPacketState::Lost { retain_until, .. } => retain_until > now,
            SentPacketState::Sealed | SentPacketState::Sent(_) => true,
        });
    }

    /// The old hand-back: a walk from the oldest record.
    fn hand_back_from_the_front(journals: &mut Journals) -> Option<&Record> {
        let record = journals.records.iter_mut().find(|record| {
            matches!(record.state, SentPacketState::Sent(_))
                && record.ack_eliciting
                && !record.content_handed_back
        })?;
        record.content_handed_back = true;
        Some(record)
    }

    /// Two runs fed the same steps: `actual` with the lower bound, `baseline`
    /// with the full pass.
    #[derive(Default)]
    struct Comparison {
        actual: Run,
        baseline: Run,
    }

    impl Comparison {
        /// Applies `step` to both runs and asserts that they still agree.
        #[track_caller]
        fn apply(&mut self, step: Step, scenario: &str, index: u64) -> Outcome {
            let actual = self.actual.apply(
                step,
                Journals::discard_expired,
                Journals::hand_back_oldest_ack_eliciting_content,
            );
            let expected =
                self.baseline
                    .apply(step, discard_by_retaining, hand_back_from_the_front);
            let journals = &self.actual.journals;
            let baseline = &self.baseline.journals;
            assert_eq!(
                actual, expected,
                "{scenario}, step {index}: {step:?}: result"
            );
            assert_eq!(
                journals.records, baseline.records,
                "{scenario}, step {index}: {step:?}: records"
            );
            assert_eq!(
                journals.next, baseline.next,
                "{scenario}, step {index}: {step:?}: next packet number"
            );

            let earliest = baseline
                .records
                .iter()
                .filter_map(|record| match record.state {
                    SentPacketState::Lost { retain_until, .. } => Some(retain_until),
                    SentPacketState::Sealed | SentPacketState::Sent(_) => None,
                })
                .min();
            if let Some(earliest) = earliest {
                let bound = journals.expiry_lower_bound;
                assert!(
                    bound.is_some_and(|bound| bound <= earliest),
                    "{scenario}, step {index}: {step:?}: lower bound {bound:?}, earliest {earliest:?}"
                );
            }
            actual
        }
    }

    /// A fixed sequence around deadline boundaries: equal to `now`, one before,
    /// zero deadlines, acknowledgment and link removal of `Lost` records.
    #[test]
    fn expiry_matches_eager_cleanup_at_boundaries() {
        use Step::*;

        let steps = [
            Discard(ms(0)),
            Seal(1, "zero deadline"),
            Unknown(pn(0), ms(0)),
            Discard(ms(0)),
            Seal(1, "waiting for link"),
            Seal(1, "handed back before loss"),
            Sent(pn(2), ms(0)),
            HandBack,
            HandBack,
            DeclareLost(pn(2), ms(30)),
            DeclareLost(pn(2), ms(90)),
            DeclareLost(pn(1), ms(0)),
            Ack(pn(1), pn(1)),
            Seal(2, "still sent"),
            Sent(pn(3), ms(1)),
            Seal(2, "unknown send, retained to 20"),
            Unknown(pn(4), ms(20)),
            Seal(2, "late acknowledgment"),
            Sent(pn(5), ms(1)),
            DeclareLost(pn(5), ms(10)),
            Discard(ms(3)),
            Ack(pn(5), pn(5)),
            Seal(1, "earlier than acknowledged deadline"),
            Unknown(pn(6), ms(5)),
            Discard(ms(4)),
            Discard(ms(5)),
            Seal(1, "declared lost, also retained to 20"),
            Sent(pn(7), ms(6)),
            DeclareLost(pn(7), ms(20)),
            Discard(ms(19)),
            Discard(ms(20)),
            Seal(1, "lost packet on ending link"),
            Unknown(pn(8), ms(21)),
            Seal(2, "lost packet on remaining link"),
            Unknown(pn(9), ms(25)),
            EndLink(1),
            Discard(ms(21)),
            Discard(ms(24)),
            Discard(ms(25)),
            EndLink(2),
            Discard(ms(25)),
        ];

        let mut comparison = Comparison::default();
        for (index, step) in steps.into_iter().enumerate() {
            comparison.apply(step, "boundaries", index as u64);
        }
        assert!(comparison.actual.journals.records.is_empty());
    }

    /// Removing the record that set the bound leaves a stale, earlier bound;
    /// it must stay conservative and never hide a later, earlier declaration.
    #[test]
    fn stale_deadline_after_removal_does_not_hide_an_earlier_declaration() {
        use Step::*;
        let mut comparison = Comparison::default();
        let steps = [
            Seal(1, "removed by late acknowledgment"),
            Unknown(pn(0), ms(40)),
            Seal(2, "kept across link removal"),
            Sent(pn(1), ms(0)),
            Seal(1, "on ending link"),
            Unknown(pn(2), ms(50)),
            Ack(pn(0), pn(0)),
            DeclareLost(pn(1), ms(30)),
            Discard(ms(29)),
            EndLink(1),
            Discard(ms(30)),
            Ack(pn(1), pn(1)),
            Seal(2, "single stale minimum"),
            Unknown(pn(3), ms(60)),
            Ack(pn(3), pn(3)),
            Seal(3, "later than the removed record"),
            Unknown(pn(4), ms(80)),
            Discard(ms(60)),
            Discard(ms(59)),
            Discard(ms(79)),
            Discard(ms(80)),
        ];
        for (index, step) in steps.into_iter().enumerate() {
            comparison.apply(step, "stale", index as u64);
        }
        assert!(comparison.actual.journals.records.is_empty());
        assert!(comparison.actual.journals.expiry_lower_bound.is_none());
    }

    /// Pseudo-random sequences (xorshift64, fixed seeds) over all operations;
    /// every kind of outcome must occur at least once.
    #[test]
    fn expiry_matches_eager_cleanup_in_mixed_sequences() {
        const SEEDS: [u64; 3] = [1, 0x6a09_e667_f3bc_c909, 0xbb67_ae85_84ca_a73b];
        const STEPS: u64 = 16_384;
        let mut samples = BTreeMap::from([
            ("seal", 0),
            ("sent", 0),
            ("unknown send", 0),
            ("declared lost", 0),
            ("declaration missed", 0),
            ("ack removed records", 0),
            ("ack kept records", 0),
            ("link end removed records", 0),
            ("link end kept records", 0),
            ("handed back", 0),
            ("nothing to hand back", 0),
            ("discard removed records", 0),
            ("discard kept records", 0),
        ]);

        for seed in SEEDS {
            let scenario = format!("seed {seed:#018x}");
            let mut comparison = Comparison::default();
            let mut bits = seed;
            for index in 0..STEPS {
                // xorshift64: all seeds are nonzero.
                bits ^= bits << 13;
                bits ^= bits >> 7;
                bits ^= bits << 17;

                let baseline = &comparison.baseline;
                let now = ms(index / 16);
                let until = now + ms((bits >> 32) % 12);
                let link = ((bits >> 48) % 3) as u8;
                let offset = ((bits >> 8) & 0xffff) as usize;
                let before = baseline.journals.records.len();
                let number = baseline
                    .journals
                    .records
                    .get(offset % before.max(1))
                    .map_or(baseline.journals.next, |record| record.number);
                let sealed = baseline
                    .sealed
                    .keys()
                    .nth(offset % baseline.sealed.len().max(1));
                let step = match (bits & 7, sealed.copied()) {
                    (1, Some(number)) => Step::Sent(number, now),
                    (2, Some(number)) => Step::Unknown(number, until),
                    (3, _) => Step::DeclareLost(number, until),
                    (4, _) => Step::Ack(number, number.checked_add((bits >> 24) % 4).unwrap()),
                    (5, _) => Step::EndLink(link),
                    (6, _) => Step::HandBack,
                    (7, _) => Step::Discard(now),
                    _ => Step::Seal(link, "mixed sequence"),
                };

                let outcome = comparison.apply(step, &scenario, index);
                let removed = comparison.baseline.journals.records.len() < before;
                let sample = match outcome {
                    Outcome::Sealed(_) => "seal",
                    Outcome::Sent(_) => "sent",
                    Outcome::Unknown(_) => "unknown send",
                    Outcome::DeclaredLost(Some(_)) => "declared lost",
                    Outcome::DeclaredLost(None) => "declaration missed",
                    Outcome::Acknowledged(_) if removed => "ack removed records",
                    Outcome::Acknowledged(_) => "ack kept records",
                    Outcome::EndedLink(_) if removed => "link end removed records",
                    Outcome::EndedLink(_) => "link end kept records",
                    Outcome::HandedBack(Some(_)) => "handed back",
                    Outcome::HandedBack(None) => "nothing to hand back",
                    Outcome::Discarded if removed => "discard removed records",
                    Outcome::Discarded => "discard kept records",
                };
                *samples.get_mut(sample).unwrap() += 1;
            }
        }

        let steps = STEPS * SEEDS.len() as u64;
        assert_eq!(samples.values().sum::<u64>(), steps);
        assert!(samples.values().all(|&count| count > 0), "{samples:?}");
    }
}

/// Cost and unwind tests for the lower bound.
mod cost {
    use super::*;
    use core::{cell::Cell, cmp::Ordering};

    thread_local! {
        /// Number of `Mark` comparisons on this thread.
        static COMPARISONS: Cell<usize> = const { Cell::new(0) };
    }

    /// A time whose comparisons are counted in `COMPARISONS`.
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    struct Mark(u32);

    impl Ord for Mark {
        fn cmp(&self, rhs: &Self) -> Ordering {
            COMPARISONS.set(COMPARISONS.get() + 1);
            self.0.cmp(&rhs.0)
        }
    }

    impl PartialOrd for Mark {
        fn partial_cmp(&self, rhs: &Self) -> Option<Ordering> {
            Some(self.cmp(rhs))
        }
    }

    /// While `now` is before the bound, `discard_expired` makes one comparison
    /// per call, where the full pass compared every `Lost` record.
    #[test]
    fn repeated_early_checks_do_not_compare_each_lost_record() {
        let mut j = DequeSendJournals::<Mark, (), u8>::new();
        for i in 0..4096 {
            let mut a = j.start_attempt(0);
            a.record_frame((), true, true);
            let packet = a.seal(1200, false, EcnMarking::NotEct).unwrap();
            j.send_result_unknown(packet, Mark(4096 - i));
        }
        let mut eager = j.records.clone();
        for _ in 0..1000 {
            eager.retain(|r| match r.state {
                SentPacketState::Lost { retain_until, .. } => retain_until > Mark(0),
                SentPacketState::Sealed | SentPacketState::Sent(_) => true,
            });
        }
        COMPARISONS.set(0);
        for _ in 0..1000 {
            j.discard_expired(Mark(0));
        }
        assert_eq!(COMPARISONS.get(), 1000);
        assert_eq!(eager, j.records);
        assert_eq!(j.records.len(), 4096);
        j.discard_expired(Mark(1));
        assert_eq!(j.records.len(), 4095);
        assert_eq!(j.expiry_lower_bound, Some(Mark(2)));
        j.discard_expired(Mark(4096));
        assert!(j.records.is_empty());
        assert_eq!(j.expiry_lower_bound, None);
        COMPARISONS.set(0);
        j.discard_expired(Mark(u32::MAX));
        assert_eq!(COMPARISONS.get(), 0);
    }

    /// Handing back every packet's content passes the records in front of
    /// them once: each call starts where the last one stopped.
    #[test]
    fn handing_back_starts_where_it_left_off() {
        let mut j = DequeSendJournals::<Duration, (), u8>::new();
        let mut late = None;
        for i in 0..100 {
            let mut a = j.start_attempt(0);
            // the first ninety only acknowledge
            a.record_frame((), i >= 90, i >= 90);
            let packet = a.seal(1200, false, EcnMarking::NotEct).unwrap();
            if i == 95 {
                late = Some(packet);
            } else {
                j.sent(packet, ms(0));
            }
        }
        for number in (90..100).filter(|number| *number != 95) {
            let record = j.hand_back_oldest_ack_eliciting_content().unwrap();
            assert_eq!(record.number, pn(number));
            assert_eq!(j.hand_back_from, pn(number));
        }
        assert!(j.hand_back_oldest_ack_eliciting_content().is_none());
        assert_eq!(j.hand_back_from, pn(100));
        // the records passed are not looked at again
        j.records[0].ack_eliciting = true;
        assert!(j.hand_back_oldest_ack_eliciting_content().is_none());
        // a packet the link accepts only now is found all the same
        j.sent(late.unwrap(), ms(1));
        let record = j.hand_back_oldest_ack_eliciting_content().unwrap();
        assert_eq!(record.number, pn(95));
    }

    /// A panic while dropping a removed record must leave the bound no later
    /// than the remaining deadlines, so no record is skipped afterwards.
    #[test]
    fn drop_unwind_preserves_a_conservative_bound() {
        use std::panic::{AssertUnwindSafe, catch_unwind};
        struct Frame(bool);
        impl Drop for Frame {
            fn drop(&mut self) {
                assert!(!self.0, "intentional test drop");
            }
        }
        let mut j = DequeSendJournals::<Duration, Frame, u8>::new();
        for d in [9, 1, 7] {
            let mut a = j.start_attempt(0);
            a.record_frame(Frame(d == 1), true, true);
            let packet = a.seal(1200, false, EcnMarking::NotEct).unwrap();
            j.send_result_unknown(packet, ms(d));
        }
        assert!(catch_unwind(AssertUnwindSafe(|| j.discard_expired(ms(1)))).is_err());
        let earliest = j
            .records
            .iter()
            .filter_map(|r| match r.state {
                SentPacketState::Lost { retain_until, .. } => Some(retain_until),
                SentPacketState::Sealed | SentPacketState::Sent(_) => None,
            })
            .min();
        assert!(earliest.is_none_or(|at| j.expiry_lower_bound.is_some_and(|b| b <= at)));
        // The bound is replaced only once the walk is done, so the panic
        // leaves the one from before the call.
        assert_eq!(j.expiry_lower_bound, Some(ms(1)));
        j.discard_expired(ms(7));
        assert_eq!(
            j.records.iter().map(|r| r.number).collect::<Vec<_>>(),
            [pn(0)]
        );
        assert_eq!(j.expiry_lower_bound, Some(ms(9)));
    }
}
