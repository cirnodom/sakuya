//! ACK frames longer than their shortest encoding.

use sakuya_var_int::{VarIntField, VarIntWidth};
use sakuya_wire_v1::frame::ack::AckFrame;

/// `ack` with the same contents, at least `extra` bytes longer and at
/// most three more than that; as long as the widths allow when `extra` is
/// more than they give.
///
/// Every field but the Frame Type may be longer than its value needs (RFC
/// 9000 §16). Largest Acknowledged, ACK Delay, ACK Range Count and First
/// ACK Range, which every ACK frame has, are the ones that grow.
pub(super) fn lengthened(ack: &AckFrame, extra: usize) -> AckFrame {
    let mut widths = [
        ack.largest_acknowledged().width(),
        ack.ack_delay().width(),
        ack.ack_range_count_width(),
        ack.first_ack_range().width(),
    ];
    let mut left = extra;
    while left > 0 {
        // the next width doubles the length: the largest step within what
        // is left, and the smallest when none is
        let next = widths
            .iter_mut()
            .filter(|width| **width != VarIntWidth::Eight)
            .min_by_key(|width| {
                let step = width.encoded_len();
                (step > left, step.abs_diff(left))
            });
        let Some(width) = next else {
            break;
        };
        left = left.saturating_sub(width.encoded_len());
        *width = match *width {
            VarIntWidth::One => VarIntWidth::Two,
            VarIntWidth::Two => VarIntWidth::Four,
            VarIntWidth::Four | VarIntWidth::Eight => VarIntWidth::Eight,
        };
    }
    let [largest, delay, count, first] = widths;
    // invariant: no width is shorter than the one the frame had
    let holds = "a longer encoding holds the value";
    AckFrame::new(
        VarIntField::new(ack.largest_acknowledged().get(), largest).expect(holds),
        VarIntField::new(ack.ack_delay().get(), delay).expect(holds),
        count,
        VarIntField::new(ack.first_ack_range().get(), first).expect(holds),
        ack.ranges().clone(),
        ack.ecn_counts(),
    )
    .expect("the ranges are those of an ACK frame")
}

#[cfg(test)]
mod tests {
    use super::*;
    use sakuya_var_int::VarInt;
    use sakuya_wire_v1::packet_number::PacketNumber;

    #[test]
    fn a_longer_ack_frame_says_the_same() {
        let pn = |number| PacketNumber::new(number).unwrap();
        for (ranges, delay) in [
            (vec![pn(0)..=pn(0)], 0),
            (vec![pn(70_000)..=pn(70_100), pn(3)..=pn(9)], 100),
        ] {
            let delay = VarIntField::shortest(VarInt::from_u32(delay));
            let ack = AckFrame::from_packet_ranges(ranges, delay, None).unwrap();
            let shortest = ack.encoded_len();
            let fields = [
                ack.largest_acknowledged().encoded_len(),
                ack.ack_delay().encoded_len(),
                ack.ack_range_count_width().encoded_len(),
                ack.first_ack_range().encoded_len(),
            ];
            let most = shortest + 4 * VarInt::MAX_ENCODED_LEN - fields.iter().sum::<usize>();
            for extra in 0..40 {
                let longer = lengthened(&ack, extra);
                let len = longer.encoded_len();
                assert!(len >= (shortest + extra).min(most), "{extra}: {len}");
                assert!(len <= shortest + extra + 3, "{extra}: {len}");
                assert_eq!(longer.ack_delay().get(), ack.ack_delay().get());
                assert!(longer.packet_ranges().eq(ack.packet_ranges()));
            }
            assert_eq!(lengthened(&ack, 0), ack);
        }
    }
}
