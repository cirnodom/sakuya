//! Compose a routing domain with the host's receiver.

use super::*;
use crate::{
    reflow::UnclaimedWorkPoster,
    role::{NoClient, NoServer},
    unmatched::{Inlet, RoutingConfig},
};

impl<E: EndpointChoices> Endpoint<E, NoServer, NoClient> {
    /// Create a routing domain and give each miss to `receiver`. Bindings
    /// added with [`add_accepting_binding`](Self::add_accepting_binding)
    /// may start receiving as soon as their driver runs. No connection
    /// composition or handshake engine is needed here.
    ///
    /// Use [`queued`](crate::unmatched::queue::queued) for independent
    /// queues of new attempts and Version Negotiation replies.
    ///
    /// # Errors
    ///
    /// An invalid set of offered or fully deployed versions.
    pub fn listen(
        config: EndpointConfig<E, NoServer, NoClient>,
        settings: RoutingConfig,
        receiver: E::Unmatched,
    ) -> Result<Self, InvalidEndpointConfigError> {
        let recognizer = E::VersionRecognizer::default();
        check_offered_versions(&recognizer, &settings.offered_versions)
            .context(OfferedVersionsSnafu)?;
        if let Some(versions) = &settings.fully_deployed_versions {
            check_fully_deployed_versions(versions).context(FullyDeployedVersionsSnafu)?;
        }
        let births = Arc::new(Births::new(
            receive_area_capacity(settings.receive_queue_byte_capacity),
            settings.incoming_byte_capacity,
            settings.unclaimed_byte_capacity,
            settings.offered_versions,
            settings.fully_deployed_versions,
        ));
        births.set_offering(true);
        let domain = Arc::new_cyclic(|origin| {
            let inlet = Arc::new(Inlet::new(origin.clone(), receiver));
            let zero_length = ZeroLengthLocalsOf::<E>::new();
            let reset_tokens = ResetTokensOf::<E>::new();
            let poster = UnclaimedWorkPoster::to_host(
                Arc::clone(&inlet),
                Arc::clone(births.accounts().unclaimed()),
            );
            let router = DatagramRouter::with_recognizer(
                RouteIndexOf::<E>::new(),
                ZeroLengthLocalRecognizer::new(config.recognizer, zero_length.clone()),
                recognizer,
            )
            .with_stateless_reset(PeerGroupedResetDetector::new(reset_tokens.clone()))
            .with_version_service(BindingVersionService::Direct)
            .with_initial_acceptance(InitialAcceptance::new(
                BirthFactory::new(Arc::clone(&births)),
                Arc::new(poster),
            ));
            let mut domain = Domain::new(
                router,
                births,
                DomainParts {
                    reset_tokens,
                    zero_length,
                    connection_ids: config.connection_ids,
                    crypto: config.crypto,
                    random: config.random,
                    clock: config.clock,
                    wall_clock: config.wall_clock,
                },
            );
            domain.inlet = Some(inlet);
            domain
        });
        Ok(Self {
            domain,
            server: (),
            client: (),
        })
    }
}
