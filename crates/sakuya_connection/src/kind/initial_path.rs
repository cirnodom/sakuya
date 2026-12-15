//! Starting a connection's driver with its first logical path, active link
//! path and recovery layer, and finding a link path's entry from a loan.

use nitori_driver::{
    call::{ClockOf, Composition, PartsOf},
    component::ArgsOf,
    driver::{Driver, OperateError, ScopedOperation},
    need::{EmptyPos, Pos, Requests, View},
    request::NodeRequest,
    structure::{KeyAddress, KeyRoute, KindFor, NodeKind},
};
use sakuya_link::Link;

use super::{
    Connection, ConnectionPriority, ConnectionRequest, LinkEntry, LinkPath, LinkPathRequest,
    LinkPathStart, LogicalPath, PathEntry, RecoveryStart,
};
use crate::{
    clock::ConnectionChoices,
    role::LinkPathRole,
    share::{LogicalPathKeys, PathKey},
    start::PartStarts,
};

/// Requests to build the initial logical path, its active link and recovery.
#[doc(hidden)]
pub type StartInitialPath<T, P> = ::nitori_driver::nitori_hetero::List![
    Requests<NodeRequest<Connection<T, P>, Connection<T, P>>>,
    Requests<NodeRequest<Connection<T, P>, LinkPath<T, P>>>,
];

/// Build the driver and start its first active path in a single request batch.
///
/// If a root-start reaction already ended the connection, the ended driver is
/// returned as it is.
#[doc(hidden)]
pub fn driver_with_initial_path<Q, T, P, Scope>(
    clock: ClockOf<Q>,
    start: <Q::Root as NodeKind>::Start,
    args: ArgsOf<PartsOf<Q>>,
    path: PathKey<P>,
    link: T::Link,
) -> Driver<Q>
where
    Q: Composition<Root = Connection<T, P>, Priority = ConnectionPriority>,
    T: ConnectionChoices,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
    Connection<T, P>: KindFor<PartsOf<Q>>,
    Scope: for<'a> ScopedOperation<
            Q,
            Connection<T, P>,
            View<'a> = View<'a, StartInitialPath<T, P>, EmptyPos>,
        >,
{
    let mut driver = Driver::new(clock, start, args, ConnectionPriority::Normal);
    match driver.run_scoped::<Connection<T, P>, Scope, _>(&KeyAddress::here(), |requests| {
        start_initial_path::<T, P, EmptyPos>(requests, path, link);
    }) {
        Ok(Some(())) | Err(OperateError::Ended) => driver,
        // A panic in `Driver::new` unwinds out of it, so a fresh driver has not
        // panicked, and a driver that has not ended still has its root.
        Ok(None) | Err(OperateError::Panicked) => {
            unreachable!("a fresh driver that has not ended has its root")
        }
    }
}

/// Build the first path and recovery before the driver is first polled.
#[doc(hidden)]
pub fn start_initial_path<T, P, I: Pos>(
    ::nitori_driver::nitori_hetero::list_pat![root_requests, link_requests]: View<
        '_,
        StartInitialPath<T, P>,
        I,
    >,
    path: PathKey<P>,
    link: T::Link,
) where
    T: ConnectionChoices,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
{
    let id = link.id().clone();
    let root = KeyAddress::<Connection<T, P>, Connection<T, P>>::here();
    let active = LogicalPath::<T, P>::below(
        path.clone(),
        KeyAddress::<LogicalPath<T, P>, LogicalPath<T, P>>::child::<LinkPath<T, P>, _>(id.clone()),
    );
    root_requests.push(NodeRequest::new(
        root.clone(),
        ConnectionRequest::AddLogicalPath(path.clone()),
    ));
    root_requests.push(NodeRequest::new(
        root,
        ConnectionRequest::AddLinkPath {
            path,
            link: id,
            start: LinkPathStart {
                link,
                role: LinkPathRole::Active,
                peer_switched_local_id: false,
                amplification_prepayment: 0,
                validation: None,
                peer_address_may_change: false,
            },
        },
    ));
    link_requests.push(NodeRequest::new(
        active,
        LinkPathRequest::AddRecovery(RecoveryStart::default()),
    ));
}

/// Selects the entry kept under the link path's link key.
#[doc(hidden)]
pub fn link_entry_at<T, P>(
    from: &KeyRoute<Connection<T, P>>,
) -> KeyAddress<Connection<T, P>, LinkEntry<T, P>>
where
    T: ConnectionChoices,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
{
    use nitori_driver::driver::child_key_step;

    let entry = child_key_step::<Connection<T, P>, PathEntry<T, P>, _>(from)
        .expect("a link-entry loan must start below a path entry");
    let path = child_key_step::<PathEntry<T, P>, LogicalPath<T, P>, _>(entry.below)
        .expect("a link-entry loan must start below a logical path");
    let link = child_key_step::<LogicalPath<T, P>, LinkPath<T, P>, _>(path.below)
        .expect("a link-entry loan must start at or below a link path");
    KeyAddress::child::<LinkEntry<T, P>, _>(link.key.clone())
}
