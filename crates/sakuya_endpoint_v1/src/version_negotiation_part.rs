//! Compatible Version Negotiation ([RFC 9368]) as an endpoint root part.
//!
//! [RFC 9368]: https://www.rfc-editor.org/rfc/rfc9368.html

use core::{fmt, marker::PhantomData};

use nitori_hetero::{
    list::{At, NonEmpty},
    position::In,
};
use sakuya_connection::{
    protocol::{PacketVersionSpec, ProtocolList, VersionOf, VersionSpecOf},
    share::LogicalPathKeys,
    start::PartStart,
    v1::{
        self as connection, Side,
        common_choices::{ClientSideTypes, ServerSideTypes},
        connection_ids::DestinationConnectionIdConfigOf,
        recovery::RecoveryConfigOf,
    },
};
use sakuya_connection_version_negotiation::{
    OnlyV1, Part as VnPart, VersionSuite, VnConnectionArgs,
};
use sakuya_packet_protection_v1::version::VersionProtection;
use sakuya_recovery_v1::receive_journals::MaxAckRanges;
use sakuya_wire::version::Version;
use sakuya_wire_v1::header::{LongHeaderVersion as _, VERSION, VersionRecognizer as _};
use smallvec::SmallVec;

use crate::{
    choices::EndpointChoices,
    outgoing::Outgoing,
    part::{
        ConnectionFacts, ConnectionPartsOf, EndpointBasePart, EndpointMarker, EndpointPart,
        PartConfigs,
    },
    role::ConnectingClientRole,
    v1::{ConnectionConfig, build_v1_connection_args},
};

/// Endpoint root part for [`sakuya_connection_version_negotiation::Part<VS>`].
pub struct VersionNegotiationPart<VS>(PhantomData<fn() -> VS>);

impl<VS> Clone for VersionNegotiationPart<VS> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<VS> Copy for VersionNegotiationPart<VS> {}

impl<VS> Default for VersionNegotiationPart<VS> {
    fn default() -> Self {
        Self(PhantomData)
    }
}

impl<VS> fmt::Debug for VersionNegotiationPart<VS> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VersionNegotiationPart")
            .finish_non_exhaustive()
    }
}

impl<VS> PartialEq for VersionNegotiationPart<VS> {
    fn eq(&self, _: &Self) -> bool {
        true
    }
}

impl<VS> Eq for VersionNegotiationPart<VS> {}

impl<VS> EndpointMarker for VersionNegotiationPart<VS> {
    type Connection = VnPart<VS>;
}

/// Hook invoked during server connection construction with the binding's
/// effective `fully_deployed_versions`.
pub type ApplyFullyDeployedHook<VS> = fn(&mut <VS as VersionSuite>::ServerArgs, &[Version]);

/// Server-side endpoint configuration for [`VersionNegotiationPart<VS>`].
pub struct VersionNegotiationServerConfig<
    T: connection::Choices,
    L: LogicalPathKeys,
    VS: VersionSuite,
> {
    /// Base QUIC v1 connection configuration.
    pub connection: ConnectionConfig<T, L>,
    /// Per-connection server arguments for the [`VersionSuite`].
    pub server_args: VS::ServerArgs,
    /// Wire versions registered for local CID routes in addition to those
    /// inferred by the endpoint on acceptance.
    pub route_versions: SmallVec<[Version; 2]>,
    /// Optional hook invoked during connection construction with the binding's
    /// effective `fully_deployed_versions`.
    pub apply_fully_deployed: Option<ApplyFullyDeployedHook<VS>>,
}

impl<T: connection::Choices, L: LogicalPathKeys, VS: VersionSuite>
    VersionNegotiationServerConfig<T, L, VS>
{
    /// Creates a server configuration from `connection` and `server_args` with
    /// empty `route_versions` (inferred from the endpoint and binding on
    /// acceptance) and no `apply_fully_deployed` hook.
    pub fn new(connection: ConnectionConfig<T, L>, server_args: VS::ServerArgs) -> Self {
        Self {
            connection,
            server_args,
            route_versions: SmallVec::new(),
            apply_fully_deployed: None,
        }
    }

    /// Sets the `route_versions` registered for local connection IDs.
    pub fn with_route_versions(mut self, versions: impl IntoIterator<Item = Version>) -> Self {
        self.route_versions = versions.into_iter().collect();
        self
    }

    /// Sets the `apply_fully_deployed` hook invoked with the binding's
    /// effective `fully_deployed_versions`.
    pub fn with_apply_fully_deployed(mut self, hook: ApplyFullyDeployedHook<VS>) -> Self {
        self.apply_fully_deployed = Some(hook);
        self
    }
}

impl<T, L, VS> Clone for VersionNegotiationServerConfig<T, L, VS>
where
    T: connection::Choices,
    L: LogicalPathKeys,
    VS: VersionSuite,
    ConnectionConfig<T, L>: Clone,
    VS::ServerArgs: Clone,
{
    fn clone(&self) -> Self {
        Self {
            connection: self.connection.clone(),
            server_args: self.server_args.clone(),
            route_versions: self.route_versions.clone(),
            apply_fully_deployed: self.apply_fully_deployed,
        }
    }
}

impl<T, L, VS> Default for VersionNegotiationServerConfig<T, L, VS>
where
    T: connection::Choices,
    L: LogicalPathKeys,
    VS: VersionSuite,
    ConnectionConfig<T, L>: Default,
    VS::ServerArgs: Default,
{
    fn default() -> Self {
        Self::new(ConnectionConfig::default(), VS::ServerArgs::default())
    }
}

impl<T, L, VS> fmt::Debug for VersionNegotiationServerConfig<T, L, VS>
where
    T: connection::Choices,
    L: LogicalPathKeys,
    VS: VersionSuite,
    VS::ServerArgs: fmt::Debug,
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VersionNegotiationServerConfig")
            .field("connection", &self.connection)
            .field("server_args", &self.server_args)
            .field("route_versions", &self.route_versions)
            .field(
                "has_apply_fully_deployed",
                &self.apply_fully_deployed.is_some(),
            )
            .finish()
    }
}

/// Client-side endpoint configuration for [`VersionNegotiationPart<VS>`].
pub struct VersionNegotiationClientConfig<
    T: connection::Choices,
    L: LogicalPathKeys,
    VS: VersionSuite,
> {
    /// Base QUIC v1 connection configuration.
    pub connection: ConnectionConfig<T, L>,
    /// Per-connection client arguments for the [`VersionSuite`].
    pub client_args: VS::ClientArgs,
}

impl<T: connection::Choices, L: LogicalPathKeys, VS: VersionSuite>
    VersionNegotiationClientConfig<T, L, VS>
{
    /// Creates a client configuration from `connection` and `client_args`.
    pub fn new(connection: ConnectionConfig<T, L>, client_args: VS::ClientArgs) -> Self {
        Self {
            connection,
            client_args,
        }
    }
}

impl<T, L, VS> Clone for VersionNegotiationClientConfig<T, L, VS>
where
    T: connection::Choices,
    L: LogicalPathKeys,
    VS: VersionSuite,
    ConnectionConfig<T, L>: Clone,
    VS::ClientArgs: Clone,
{
    fn clone(&self) -> Self {
        Self {
            connection: self.connection.clone(),
            client_args: self.client_args.clone(),
        }
    }
}

impl<T, L, VS> Default for VersionNegotiationClientConfig<T, L, VS>
where
    T: connection::Choices,
    L: LogicalPathKeys,
    VS: VersionSuite,
    ConnectionConfig<T, L>: Default,
    VS::ClientArgs: Default,
{
    fn default() -> Self {
        Self::new(ConnectionConfig::default(), VS::ClientArgs::default())
    }
}

impl<T, L, VS> fmt::Debug for VersionNegotiationClientConfig<T, L, VS>
where
    T: connection::Choices,
    L: LogicalPathKeys,
    VS: VersionSuite,
    VS::ClientArgs: fmt::Debug,
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VersionNegotiationClientConfig")
            .field("connection", &self.connection)
            .field("client_args", &self.client_args)
            .finish()
    }
}

/// Side dispatch connecting [`VersionNegotiationPart<VS>`] to its server or
/// client configuration and connection argument builder.
pub trait VersionNegotiationSide<VS: VersionSuite>: Side {
    /// Configuration type for this side.
    type Config<T: connection::Choices, L: LogicalPathKeys>: Clone;

    /// Returns the original wire version for a connection configured with
    /// `config`.
    fn original_version<T: connection::Choices, L: LogicalPathKeys>(
        config: &Self::Config<T, L>,
    ) -> Version;

    /// Returns the wire versions registered for a connection configured with
    /// `config`.
    fn route_versions<T: connection::Choices, L: LogicalPathKeys>(
        config: &Self::Config<T, L>,
    ) -> SmallVec<[Version; 2]>;

    /// Returns `(max_ack_ranges, max_held_inputs, max_held_input_bytes)` from
    /// `config`.
    fn first_flight_limits<T: connection::Choices, L: LogicalPathKeys>(
        config: &Self::Config<T, L>,
    ) -> (MaxAckRanges, usize, usize);

    /// Builds [`VnConnectionArgs`] from `config` and `facts`.
    fn connection_args<T, L>(
        config: Self::Config<T, L>,
        facts: &mut ConnectionFacts<T, VS::Version>,
    ) -> VnConnectionArgs<T, L, VS>
    where
        T: connection::Choices<Side = Self>,
        L: LogicalPathKeys,
        VS::Version: VersionProtection<T::Crypto>;
}

impl<Tls, Ti, VS> VersionNegotiationSide<VS> for connection::Server<Tls, Ti>
where
    Self: Side + ServerSideTypes,
    Tls: 'static,
    Ti: 'static,
    VS: VersionSuite,
    VS::ServerArgs: Clone,
{
    type Config<T: connection::Choices, L: LogicalPathKeys> =
        VersionNegotiationServerConfig<T, L, VS>;

    fn original_version<T: connection::Choices, L: LogicalPathKeys>(
        config: &Self::Config<T, L>,
    ) -> Version {
        config.route_versions.first().copied().unwrap_or(VERSION)
    }

    fn route_versions<T: connection::Choices, L: LogicalPathKeys>(
        config: &Self::Config<T, L>,
    ) -> SmallVec<[Version; 2]> {
        config.route_versions.clone()
    }

    fn first_flight_limits<T: connection::Choices, L: LogicalPathKeys>(
        config: &Self::Config<T, L>,
    ) -> (MaxAckRanges, usize, usize) {
        (
            config.connection.max_ack_ranges,
            config.connection.max_held_inputs,
            config.connection.max_held_input_bytes,
        )
    }

    fn connection_args<T, L>(
        config: Self::Config<T, L>,
        facts: &mut ConnectionFacts<T, VS::Version>,
    ) -> VnConnectionArgs<T, L, VS>
    where
        T: connection::Choices<Side = Self>,
        L: LogicalPathKeys,
        VS::Version: VersionProtection<T::Crypto>,
    {
        // invariant: the root part takes the connection facts once.
        let core = facts
            .core
            .take()
            .expect("version negotiation takes the facts once");
        let original_wire = core.original_version.unwrap_or(VERSION);
        // invariant: incoming server connections admit only versions
        // recognized by `E::VersionRecognizer`; `AcceptingServerRole` enforces
        // `VS::Recognizer = E::VersionRecognizer`, so `original_wire` received
        // from the router is guaranteed to be recognized by `VS::Recognizer`.
        let original = VS::Recognizer::default()
            .recognize(original_wire)
            .expect("incoming original version is recognized by VersionSuite::Recognizer");
        let mut server_args = config.server_args;
        if let (Some(apply), Some(deployed)) = (
            config.apply_fully_deployed,
            core.fully_deployed_versions.as_deref(),
        ) {
            apply(&mut server_args, deployed);
        }
        let base = build_v1_connection_args(config.connection, core);
        VnConnectionArgs::server(base, original, server_args)
    }
}

impl<Tls, Si, Rp, Lc, VS> VersionNegotiationSide<VS> for connection::Client<Tls, Si, Rp, Lc>
where
    Self: Side + ClientSideTypes,
    Tls: 'static,
    Si: 'static,
    Rp: 'static,
    Lc: 'static,
    VS: VersionSuite,
    VS::ClientArgs: Clone,
{
    type Config<T: connection::Choices, L: LogicalPathKeys> =
        VersionNegotiationClientConfig<T, L, VS>;

    fn original_version<T: connection::Choices, L: LogicalPathKeys>(
        config: &Self::Config<T, L>,
    ) -> Version {
        VS::original_version(&config.client_args).version()
    }

    fn route_versions<T: connection::Choices, L: LogicalPathKeys>(
        config: &Self::Config<T, L>,
    ) -> SmallVec<[Version; 2]> {
        let original = VS::original_version(&config.client_args);
        VS::compatible_targets(original, &config.client_args)
            .into_iter()
            .map(|version| version.version())
            .collect()
    }

    fn first_flight_limits<T: connection::Choices, L: LogicalPathKeys>(
        config: &Self::Config<T, L>,
    ) -> (MaxAckRanges, usize, usize) {
        (
            config.connection.max_ack_ranges,
            config.connection.max_held_inputs,
            config.connection.max_held_input_bytes,
        )
    }

    fn connection_args<T, L>(
        config: Self::Config<T, L>,
        facts: &mut ConnectionFacts<T, VS::Version>,
    ) -> VnConnectionArgs<T, L, VS>
    where
        T: connection::Choices<Side = Self>,
        L: LogicalPathKeys,
        VS::Version: VersionProtection<T::Crypto>,
    {
        // invariant: the root part takes the connection facts once.
        let core = facts
            .core
            .take()
            .expect("version negotiation takes the facts once");
        let base = build_v1_connection_args(config.connection, core);
        VnConnectionArgs::client(base, config.client_args)
    }
}

impl<T, L, VS> EndpointPart<T, L> for VersionNegotiationPart<VS>
where
    T: connection::Choices,
    T::Side: VersionNegotiationSide<VS>,
    L: ProtocolList + LogicalPathKeys,
    VersionSpecOf<L>: PacketVersionSpec<Version = VS::Version>,
    VS: VersionSuite,
    VS::Version: VersionProtection<T::Crypto>,
    VnPart<VS>: PartStart<T, L, Input = VnConnectionArgs<T, L, VS>>,
    RecoveryConfigOf<T, L>: Clone,
    DestinationConnectionIdConfigOf<T>: Clone,
    <T::Side as VersionNegotiationSide<VS>>::Config<T, L>: Clone,
{
    type Config = <T::Side as VersionNegotiationSide<VS>>::Config<T, L>;

    fn connection_args(
        config: Self::Config,
        facts: &mut ConnectionFacts<T, VS::Version>,
    ) -> VnConnectionArgs<T, L, VS> {
        <T::Side as VersionNegotiationSide<VS>>::connection_args(config, facts)
    }
}

impl<T, L, VS> EndpointBasePart<T, L> for VersionNegotiationPart<VS>
where
    T: connection::Choices,
    T::Side: VersionNegotiationSide<VS>,
    L: ProtocolList + LogicalPathKeys,
    VersionSpecOf<L>: PacketVersionSpec<Version = VS::Version>,
    VS: VersionSuite,
    VS::Version: VersionProtection<T::Crypto>,
    VnPart<VS>: PartStart<T, L, Input = VnConnectionArgs<T, L, VS>>,
    RecoveryConfigOf<T, L>: Clone,
    DestinationConnectionIdConfigOf<T>: Clone,
    <T::Side as VersionNegotiationSide<VS>>::Config<T, L>: Clone,
{
    fn original_version(config: &Self::Config) -> Version {
        <T::Side as VersionNegotiationSide<VS>>::original_version::<T, L>(config)
    }

    fn route_versions(config: &Self::Config) -> SmallVec<[Version; 2]> {
        <T::Side as VersionNegotiationSide<VS>>::route_versions::<T, L>(config)
    }

    fn first_flight_limits(config: &Self::Config) -> (MaxAckRanges, usize, usize) {
        <T::Side as VersionNegotiationSide<VS>>::first_flight_limits::<T, L>(config)
    }
}

impl<E, C, VS> Outgoing<E, C>
where
    E: EndpointChoices,
    C: ConnectingClientRole<E>,
    VS: VersionSuite,
    VS::Version: VersionProtection<E::Crypto>,
    VS::ClientArgs: Clone,
    C::Parts: NonEmpty<Head = VersionNegotiationPart<VS>>,
    ConnectionPartsOf<C::Parts>: ProtocolList + LogicalPathKeys,
    VersionOf<ConnectionPartsOf<C::Parts>>: VersionProtection<E::Crypto>,
    <C::Parts as PartConfigs<C::Choices, ConnectionPartsOf<C::Parts>>>::Configs: At<
            In<0>,
            Item = VersionNegotiationClientConfig<C::Choices, ConnectionPartsOf<C::Parts>, VS>,
        >,
{
    /// Returns the client's version negotiation arguments.
    pub fn version_negotiation_args(&self) -> &VS::ClientArgs {
        &self.config().parts.at().client_args
    }

    /// Replaces the client's version negotiation arguments.
    pub fn set_client_version_args(&mut self, args: VS::ClientArgs) {
        self.config_mut().parts.at_mut().client_args = args;
    }

    /// Builder-style helper replacing the client's version negotiation arguments.
    pub fn with_version_negotiation_args(mut self, args: VS::ClientArgs) -> Self {
        self.set_client_version_args(args);
        self
    }
}

impl<E, C> Outgoing<E, C>
where
    E: EndpointChoices,
    C: ConnectingClientRole<E>,
    C::Parts: NonEmpty<Head = VersionNegotiationPart<OnlyV1>>,
    ConnectionPartsOf<C::Parts>: ProtocolList + LogicalPathKeys,
    VersionOf<ConnectionPartsOf<C::Parts>>: VersionProtection<E::Crypto>,
    <C::Parts as PartConfigs<C::Choices, ConnectionPartsOf<C::Parts>>>::Configs: At<
            In<0>,
            Item = VersionNegotiationClientConfig<C::Choices, ConnectionPartsOf<C::Parts>, OnlyV1>,
        >,
{
    /// Marks this connection attempt as reacting to an incompatible Version
    /// Negotiation packet carrying `previous_vn_versions` ([RFC 9368 §2.2]).
    pub fn react_to_version_negotiation(&mut self, previous_vn_versions: Vec<Version>) {
        let args = &mut self.config_mut().parts.at_mut().client_args;
        args.reacted_to_vn = true;
        args.previous_vn_versions = Some(previous_vn_versions);
    }

    /// Builder-style helper marking this attempt as reacting to an incompatible
    /// Version Negotiation packet carrying `previous_vn_versions`.
    pub fn with_reacted_to_version_negotiation(
        mut self,
        previous_vn_versions: Vec<Version>,
    ) -> Self {
        self.react_to_version_negotiation(previous_vn_versions);
        self
    }
}
