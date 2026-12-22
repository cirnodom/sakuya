//! The error of the first reset survives repeated requests and cleanup.
use super::*;
use crate::send::test_support::DirectOptions;

#[test]
fn an_immediate_response_survives_a_duplicate_and_a_conflicting_cleanup() {
    let connection = new_connection(1000);
    let mut sender = default_sender(&connection, 1000);
    sender.on_stop_sending(CODE);
    sender.on_stop_sending(OTHER_CODE);
    assert!(matches!(
        sender.reset(OTHER_CODE),
        Err(ResetError::ErrorCodeConflict { .. })
    ));
    sender.reset(CODE).unwrap();
    let expected = StreamResetError::ForStopSending {
        reset_code: CODE,
        stop_sending_code: CODE,
    };
    assert_eq!(sender.flush(), Err(FlushError::Reset { source: expected }));
    assert_eq!(
        sender.close(),
        Err(CloseError::AlreadyReset { source: expected })
    );
}

#[test]
fn a_delayed_response_uses_the_first_request_even_after_a_close() {
    let connection = new_connection(1000);
    let mut sender = scripted_sender(&connection, 1000, |event, context| match event {
        SendTerminationEvent::WriterAbandoned => {
            assert_eq!(context.stop_sending, Some(CODE));
            TerminationAction::ResetForStopSending(LocalReset {
                error_code: OTHER_CODE,
                final_size: context.written_end,
            })
        }
        _ => TerminationAction::Keep,
    });
    sender.on_stop_sending(CODE);
    write_all(&mut sender, 10);
    sender.on_stop_sending(OTHER_CODE);
    sender.close().unwrap();
    sender.on_writer_abandoned();
    let mut input = source(10);
    let write = sender.write(&mut input, &options());
    let close = sender.close();
    let flush = sender.flush();
    assert_eq!(input.remaining(), 10);
    assert_eq!(sender.written_end(), v(10));
    drop(sender);
    let expected = StreamResetError::ForStopSending {
        reset_code: OTHER_CODE,
        stop_sending_code: CODE,
    };
    assert!(matches!(write, Err(WriteError::Reset { source }) if source == expected));
    assert_eq!(close, Err(CloseError::AlreadyReset { source: expected }));
    assert_eq!(flush, Err(FlushError::Reset { source: expected }));
}

#[test]
fn a_local_reset_on_the_stop_event_does_not_answer_it() {
    let connection = new_connection(1000);
    let mut sender = scripted_sender(&connection, 1000, |event, _| match event {
        SendTerminationEvent::StopSendingReceived { error_code } => {
            TerminationAction::Reset(LocalReset {
                error_code: *error_code,
                final_size: v(0),
            })
        }
        _ => TerminationAction::Keep,
    });
    sender.on_stop_sending(CODE);
    assert_eq!(
        sender.flush(),
        Err(FlushError::Reset {
            source: StreamResetError::Local {
                reset_code: CODE,
                initiated_by: EndSource::Policy
            },
        })
    );
}

#[test]
fn exhaustion_after_deferring_a_stop_can_be_a_local_reset() {
    let connection = new_connection(1000);
    let script = |event: &SendTerminationEvent, _: &SendTerminationContext| match event {
        SendTerminationEvent::DestinationExhausted { .. } => TerminationAction::Reset(LocalReset {
            error_code: CODE,
            final_size: v(0),
        }),
        _ => TerminationAction::Keep,
    };
    let mut sender = StreamSender::<_, _, TestCloseCause, LocalReset, Bytes, DirectOptions>::new(
        stream(),
        v(1000),
        SendComposition::new(
            OffsetMapStreamSendBuffer::<Bytes, Reservation, DirectOptions>::new(),
            FullCeilingAdmission::new(),
            ScriptedTermination::<_, LocalReset>::new(script),
        ),
        connection,
    );
    sender.on_stop_sending(CODE);
    assert_eq!(
        sender.write(&mut source(10), &direct()).unwrap(),
        written(10)
    );
    assert!(
        sender
            .on_unfulfilled(&DirectOnly, Unfulfilled::Ended)
            .contains(&DirectOnly)
    );
    assert_eq!(
        sender.flush(),
        Err(FlushError::Reset {
            source: StreamResetError::Local {
                reset_code: CODE,
                initiated_by: EndSource::Policy
            },
        })
    );
}
