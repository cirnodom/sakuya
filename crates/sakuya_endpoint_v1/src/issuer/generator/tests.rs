use super::*;

#[derive(Clone)]
struct Candidates(&'static [u8]);

impl ConnectionIdGenerator for Candidates {
    type Config = Self;

    fn new(config: &Self) -> Self {
        config.clone()
    }

    fn generate(&mut self) -> (NonEmptyCid, StatelessResetToken) {
        let (&byte, rest) = self.0.split_first().expect("unexpected candidate request");
        self.0 = rest;
        let id = NonEmptyCid::try_from(&[byte][..]).unwrap();
        (
            id,
            StatelessResetToken::new([rest.len().try_into().unwrap(); 16]),
        )
    }

    fn stateless_reset_token(_: &Self, id: &NonEmptyCid) -> Option<StatelessResetToken> {
        Some(StatelessResetToken::new([id.as_bytes()[0]; 16]))
    }
}

fn limited(
    samples: &'static [u8],
    total: usize,
    attempts: usize,
) -> DeduplicatingConnectionIdGenerator<Candidates> {
    DeduplicatingConnectionIdGenerator::new(
        Candidates(samples),
        ConnectionIdLimits {
            total: NonZeroUsize::new(total).unwrap(),
            attempts: NonZeroUsize::new(attempts).unwrap(),
        },
    )
}

#[test]
fn only_distinct_ids_count_and_the_last_attempt_can_succeed() {
    let mut ids = limited(&[1, 1, 2, 1, 3], 3, 2).into_sequence();
    for (byte, remaining) in [(1, 4), (2, 2), (3, 0)] {
        let generated = ids.generate_unique().unwrap();
        assert_eq!(generated.id.as_bytes(), &[byte]);
        assert_eq!(generated.token, StatelessResetToken::new([remaining; 16]));
    }
    for _ in 0..2 {
        assert_eq!(
            ids.generate_unique().unwrap_err(),
            ConnectionIdGenerationError::Exhausted
        );
    }
}

#[test]
fn a_run_of_any_previously_used_values_stops_the_sequence() {
    let mut ids = limited(&[1, 2, 2, 1], 4, 2).into_sequence();
    ids.generate_unique().unwrap();
    ids.generate_unique().unwrap();
    for _ in 0..2 {
        assert_eq!(
            ids.generate_unique().unwrap_err(),
            ConnectionIdGenerationError::Repeated
        );
    }
}

#[test]
fn histories_are_per_connection_and_stateless_operations_are_independent() {
    let config = limited(&[7, 7], 2, 1);
    type Adapter = DeduplicatingConnectionIdGenerator<Candidates>;
    let make = || <Adapter as ConnectionIdGenerator>::new(&config);
    let mut stateless = make();
    let (id, _) = stateless.generate();
    assert_eq!(stateless.generate().0, id);
    assert_eq!(
        Adapter::stateless_reset_token(&config, &id),
        Some(StatelessResetToken::new([7; 16]))
    );
    for _ in 0..2 {
        let mut ids = make().into_sequence();
        assert_eq!(ids.generate_unique().unwrap().id, id);
        assert_eq!(
            ids.generate_unique().unwrap_err(),
            ConnectionIdGenerationError::Repeated
        );
    }
}
