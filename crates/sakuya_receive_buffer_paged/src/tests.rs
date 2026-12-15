use crate::{PagedReceiveBuffer, ReassemblyReceiveBuffer};
use bytes::{Buf, Bytes};
use nitori_buffer::reassembly::paged::PagedReassemblyBuffer;
use sakuya_stream_v1::receive_buffer::{StreamDataInput, StreamReceiveBuffer};
use sakuya_var_int::VarInt;

mod contract;
mod model;

fn v(value: u32) -> VarInt {
    VarInt::from_u32(value)
}

/// `len` bytes whose values are their stream offsets modulo 251.
fn data(offset: u32, len: u32) -> Bytes {
    (offset..offset + len)
        .map(|at| u8::try_from(at % 251).unwrap())
        .collect()
}

/// The fields of a frame and its payload, which an input borrows.
struct Frame {
    offset: u32,
    len: u32,
    fin: bool,
    payload: Bytes,
}

impl Frame {
    fn input(&self) -> StreamDataInput<'_> {
        let (offset, end) = (v(self.offset), v(self.offset + self.len));
        StreamDataInput::new(offset, end, self.fin, &self.payload).unwrap()
    }
}

fn frame(offset: u32, len: u32, fin: bool) -> Frame {
    Frame {
        offset,
        len,
        fin,
        payload: data(offset, len),
    }
}

fn read_all<const S: usize>(buffer: &mut PagedReceiveBuffer<S>, limit: VarInt) -> Vec<u8> {
    let mut out = Vec::new();
    while let Some(chunk) = buffer.read_chunk(limit) {
        assert!(chunk.has_remaining());
        out.extend_from_slice(&chunk);
    }
    out
}

/// Runs each contract test of [`contract`] with the default page size, a
/// small one and a tiny one.
macro_rules! contract_tests {
    ($($test:ident),* $(,)?) => {
        mod default_page {
            $(#[test] fn $test() { super::contract::$test::<16384>(); })*
        }
        mod page_64 {
            $(#[test] fn $test() { super::contract::$test::<64>(); })*
        }
        mod page_8 {
            $(#[test] fn $test() { super::contract::$test::<8>(); })*
        }
    };
}

contract_tests!(
    out_of_order_fin_then_fill,
    accounted_end_follows_highest_end,
    readable_end_differs_from_accounted_end,
    release_keeps_history_and_reset_extends_accounting,
    shorter_duplicate_does_not_replace_longer_data,
    overlapping_inputs_store_only_uncovered_pieces,
    delivered_data_is_not_stored_again,
    reads_stop_at_the_limit,
    read_into_spans_inputs,
    release_truncates_straddling_data,
    destroy_keeps_scalars_and_ignores_payload,
    first_final_size_is_kept,
    trimmed_payload_still_accounts_the_whole_frame,
);

/// Destroying drops the pages; the accounted end stays.
#[test]
fn destroy_releases_pages() {
    let mut buffer = PagedReceiveBuffer::<64>::new();
    buffer.receive_data(frame(0, 200, false).input());
    assert_eq!(buffer.held_page_count(), 4);
    buffer.destroy();
    assert_eq!(buffer.held_page_count(), 0);
    assert_eq!(buffer.accounted_end(), v(200));
}

/// The read position at destruction is still answered afterwards, also after
/// a second destroy, and later input does not move it.
#[test]
fn delivered_end_survives_destroy() {
    let mut buffer = PagedReceiveBuffer::<64>::new();
    buffer.receive_data(frame(0, 100, false).input());
    let mut out = [0u8; 30];
    assert_eq!(buffer.read_into(VarInt::MAX, &mut &mut out[..]), 30);
    assert_eq!(buffer.delivered_end(), v(30));
    buffer.destroy();
    assert_eq!(buffer.delivered_end(), v(30));
    buffer.destroy();
    buffer.receive_data(frame(30, 70, false).input());
    buffer.release_from(v(0));
    assert_eq!(buffer.delivered_end(), v(30));
    assert!(buffer.read_chunk(VarInt::MAX).is_none());
}

/// Releasing hands the data above the point back and leaves the accounting
/// alone; the released range can arrive again.
#[test]
fn release_leaves_accounting_and_range_can_arrive_again() {
    let mut buffer = PagedReceiveBuffer::<64>::new();
    buffer.receive_data(frame(0, 100, true).input());
    buffer.release_from(v(40));
    assert_eq!(buffer.accounted_end(), v(100));
    assert_eq!(buffer.final_size(), Some(v(100)));
    assert_eq!(read_all(&mut buffer, VarInt::MAX), data(0, 40));
    buffer.receive_data(frame(40, 60, false).input());
    assert_eq!(read_all(&mut buffer, VarInt::MAX), data(40, 60));
    assert_eq!(buffer.delivered_end(), v(100));
}

/// A buffer made from an empty storage with [`From`] is the one `new` makes.
#[test]
fn made_from_a_storage() {
    let storage = PagedReassemblyBuffer::<VarInt, 64>::new();
    let mut buffer = ReassemblyReceiveBuffer::from(storage);
    assert!(!buffer.is_destroyed());
    assert_eq!(buffer.delivered_end(), v(0));
    assert_eq!(buffer.accounted_end(), v(0));
    assert_eq!(buffer.final_size(), None);
    buffer.receive_data(frame(0, 10, false).input());
    assert_eq!(read_all(&mut buffer, VarInt::MAX), data(0, 10));
    buffer.destroy();
    assert!(buffer.is_destroyed());
}

/// An input that ends at the largest offset is taken by the storage: the
/// end of its payload is a `VarInt`, so the write cannot fail.
#[test]
fn data_at_the_largest_offsets() {
    let mut buffer = PagedReceiveBuffer::<64>::new();
    let start = VarInt::MAX.get() - 9;
    let input =
        StreamDataInput::new(VarInt::new(start).unwrap(), VarInt::MAX, true, &[7; 9]).unwrap();
    buffer.receive_data(input);
    assert_eq!(buffer.accounted_end(), VarInt::MAX);
    assert_eq!(buffer.final_size(), Some(VarInt::MAX));
    assert_eq!(buffer.held_page_count(), 1);
    assert!(buffer.read_chunk(VarInt::MAX).is_none());
    buffer.release_from(VarInt::new(start).unwrap());
    assert_eq!(buffer.held_page_count(), 0);
    assert_eq!(buffer.delivered_end(), v(0));
}
