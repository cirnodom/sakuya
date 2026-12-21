use super::*;

/// Start with the ClientHello already read, or read it from this connection.
/// Use the completed state for [`Tickets`] if the server issues tickets.
///
/// # Errors
///
/// Returns a TLS alert or the error from the failed QUIC operation.
#[nitori_call::call]
pub async fn handshake<E, W>(
    host: &mut impl LentAccess<Family = W>,
    engine: E,
    first: Option<FirstClientHello>,
    limits: MessageLimits,
) -> Result<E::ServerHandshakeCompletedState, Failure<E, W>>
where
    E: ServerHandshakeSteps,
    W: ServerConnection<E>,
{
    let transport = |source| HandshakeError::Transport { source };
    let first = match first {
        Some(first) => first,
        None => read_first_client_hello(host, limits)
            .await
            .map_err(|error| error.map(Into::into, W::convert_read_error))?,
    };
    let (hello, state) = match engine.write_server_hello(first, host).await? {
        ServerHelloWriteOutcome::ServerHello(hello, state) => (hello, state),
        ServerHelloWriteOutcome::HelloRetryRequest(_, state) => {
            let state = E::read_retried_client_hello(state, host).await?;
            E::write_retried_server_hello(state, host).await?
        }
    };
    let aead = hello.aead;
    host.with(|view| W::handshake_keys(view.into_pin(), hello))
        .map_err(transport)?;
    let (send, state) = E::write_server_finished(state, host).await?;
    host.with(|view| W::one_rtt_send(view.into_pin(), aead, send))
        .map_err(transport)?;
    let (completed, state) = E::read_client_finished(state, host).await?;
    host.with(|view| W::complete(view.into_pin(), completed))
        .map_err(transport)?;
    Ok(state)
}

/// The server can finish issuing tickets without ending the connection.
///
/// # Errors
///
/// Returns a TLS alert or a transport failure. A failure to issue an
/// individual ticket is reported to [`ServerConnection::ticket_failed`].
#[nitori_call::call]
pub async fn tickets<E, W>(
    host: &mut impl LentAccess<Family = W>,
    mut state: E::ServerHandshakeCompletedState,
) -> Result<(), Failure<E, W>>
where
    E: ServerHandshakeSteps,
    W: ServerConnection<E>,
{
    while let Some((outcome, next)) = E::write_next_ticket(state, host).await? {
        if let TicketWriteOutcome::Failed(error) = outcome {
            host.with(|view| W::ticket_failed(view.into_pin(), &error))
                .map_err(|source| HandshakeError::Transport { source })?;
        }
        state = next;
    }
    Ok(())
}
