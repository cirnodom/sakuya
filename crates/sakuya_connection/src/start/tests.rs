use nitori_hetero::list::{List, list};

use super::{FindPartStart, IntoDriverInputs, NodeStarts, PartStart, PartStarts, part_start};

#[derive(Debug, PartialEq)]
struct Value(u8);

struct Input<S>(S);

impl<S> IntoDriverInputs<S, ()> for Input<S> {
    fn into_driver_inputs(self) -> (S, ()) {
        (self.0, ())
    }
}

struct RootOnly;

impl<T, P> PartStart<T, P> for RootOnly {
    type Input = Input<Self::Start>;
    type DriverArgs = ();
    type Start = Value;
}

#[derive(nitori_driver::id::Numbered)]
struct Empty;

impl<T, P> PartStart<T, P> for Empty {}

struct OpenOnly;

struct OpenInput {
    policy: Value,
    budget: Value,
}

impl IntoDriverInputs<NodeStarts<(), Value, ()>, Value> for OpenInput {
    fn into_driver_inputs(self) -> (NodeStarts<(), Value, ()>, Value) {
        let starts = NodeStarts {
            root: (),
            open: self.policy,
            initial_path: (),
            initial_send_side: (),
            initial_link: (),
        };
        (starts, self.budget)
    }
}

impl<T, P> PartStart<T, P> for OpenOnly {
    type Input = OpenInput;
    type DriverArgs = Value;
    type Start = NodeStarts<(), Value, ()>;
    type RootStart = ();
    type OpenStart = Value;
}

#[derive(nitori_driver::id::Numbered)]
struct Split;

struct Start(Value, Value, Value, Value, Value);

impl<T, P> PartStart<T, P> for Split {
    type Input = Input<Self::Start>;
    type DriverArgs = ();
    type Start = Start;
    type RootStart = Value;
    type OpenStart = Value;
    type InitialPathStart = Value;
    type InitialSendSideStart = Value;
    type InitialLinkStart = Value;
}

impl From<Start> for NodeStarts<Value, Value, Value, Value, Value> {
    fn from(Start(root, open, initial_path, initial_send_side, initial_link): Start) -> Self {
        Self {
            root,
            open,
            initial_path,
            initial_send_side,
            initial_link,
        }
    }
}

#[test]
fn node_starts_preserve_part_positions_across_segments() {
    type Parts = List![Split, Empty, RootOnly, Empty, Empty, Empty, Empty, Split];
    let inputs = list![
        Input(Start(Value(1), Value(2), Value(3), Value(8), Value(9))),
        (),
        Input(Value(4)),
        (),
        (),
        (),
        (),
        Input(Start(Value(5), Value(6), Value(7), Value(10), Value(11))),
    ];

    let (starts, _) = <Parts as PartStarts<(), Parts>>::split_inputs(inputs);
    let nodes = <Parts as PartStarts<(), Parts>>::split_starts(starts);
    assert_eq!(
        nodes.root,
        list![Value(1), (), Value(4), (), (), (), (), Value(5)]
    );
    assert_eq!(
        nodes.open,
        list![Value(2), (), (), (), (), (), (), Value(6)]
    );
    assert_eq!(
        nodes.initial_path,
        list![Value(3), (), (), (), (), (), (), Value(7)]
    );
    assert_eq!(
        nodes.initial_send_side,
        list![Value(8), (), (), (), (), (), (), Value(10)]
    );
    assert_eq!(
        nodes.initial_link,
        list![Value(9), (), (), (), (), (), (), Value(11)]
    );
}

#[test]
fn a_part_can_give_only_the_open_node_a_start_and_keep_its_configuration() {
    type Parts = List![Empty, OpenOnly];
    let inputs = list![
        (),
        OpenInput {
            policy: Value(1),
            budget: Value(2)
        }
    ];
    let (starts, args) = <Parts as PartStarts<(), Parts>>::split_inputs(inputs);
    let nodes = <Parts as PartStarts<(), Parts>>::split_starts(starts);
    assert_eq!(args, list![(), Value(2)]);
    assert_eq!(nodes.root, list![(), ()]);
    assert_eq!(nodes.open, list![(), Value(1)]);
    assert_eq!(nodes.initial_path, list![(), ()]);
    assert_eq!(nodes.initial_send_side, list![(), ()]);
    assert_eq!(nodes.initial_link, list![(), ()]);
}

#[test]
fn a_part_can_borrow_its_start_before_and_after_distribution() {
    type Parts = List![Empty, Empty, Empty, Empty, Empty, Empty, Empty, Split];
    let mut starts = list![
        (),
        (),
        (),
        (),
        (),
        (),
        (),
        Start(Value(1), Value(2), Value(3), Value(4), Value(5))
    ];
    part_start::<Split, (), Parts>(&mut starts).0 = Value(6);
    let mut nodes = <Parts as PartStarts<(), Parts>>::split_starts(starts);
    assert_eq!(
        <Parts as FindPartStart<Split, (), Parts>>::root_start(&mut nodes.root),
        &Value(6)
    );
    assert_eq!(
        <Parts as FindPartStart<Split, (), Parts>>::open_start(&mut nodes.open),
        &Value(2)
    );
    assert_eq!(
        <Parts as FindPartStart<Split, (), Parts>>::initial_path_start(&mut nodes.initial_path),
        &Value(3)
    );
    assert_eq!(
        <Parts as FindPartStart<Split, (), Parts>>::initial_send_side_start(
            &mut nodes.initial_send_side
        ),
        &Value(4)
    );
    assert_eq!(
        <Parts as FindPartStart<Split, (), Parts>>::initial_link_start(&mut nodes.initial_link),
        &Value(5)
    );
}
