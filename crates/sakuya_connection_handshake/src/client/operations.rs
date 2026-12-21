use super::*;

/// Complete the handshake. The returned state still needs to read the
/// server's post-handshake messages, even if no tickets are stored.
///
/// # Errors
///
/// Returns the engine's alert or the error from the failed QUIC operation.
#[nitori_call::call]
pub async fn handshake<E, W>(
    host: &mut impl LentAccess<Family = W>,
    engine: E,
) -> Result<E::ClientHandshakeCompletedState, Failure<E, W>>
where
    E: ClientHandshakeSteps,
    W: ClientConnection<E>,
{
    let transport = |source| HandshakeError::Transport { source };
    let (offered, state) = Box::pin(engine.write_client_hello(host)).await?;
    let mut sending_early = offered.is_some();
    host.with(|view| W::early_data(view.into_pin(), offered))
        .map_err(transport)?;

    let (hello, state) = match Box::pin(E::read_server_hello(state, host)).await? {
        ServerHelloReadOutcome::ServerHello(hello, state) => (hello, state),
        ServerHelloReadOutcome::HelloRetryRequest(_, state) => {
            // RFC 9001 §5.6. QUIC Retry does not take this branch.
            if sending_early {
                host.with(|view| W::stop_early_data(view.into_pin()))
                    .map_err(transport)?;
                sending_early = false;
            }
            let state = Box::pin(E::write_retry_client_hello(state, host)).await?;
            Box::pin(E::read_retried_server_hello(state, host)).await?
        }
    };
    let aead = hello.aead;
    host.with(|view| W::handshake_keys(view.into_pin(), hello))
        .map_err(transport)?;

    let (extensions, state) = Box::pin(E::read_encrypted_extensions(state, host)).await?;
    // The final outcome includes offers withdrawn on HelloRetryRequest.
    if sending_early && extensions.early_data == EarlyDataOutcome::Rejected {
        host.with(|view| W::stop_early_data(view.into_pin()))
            .map_err(transport)?;
    }
    let (finished, state) = Box::pin(E::read_server_finished(state, host)).await?;
    let state = Box::pin(E::write_client_finished(state, host)).await?;
    host.with(|view| W::complete(view.into_pin(), aead, extensions, finished))
        .map_err(transport)?;
    Ok(state)
}

/// Continue with the same decoder on each poll, borrowing the connection
/// again even if another task has taken over the work.
///
/// # Errors
///
/// Reports a post-handshake alert or a transport failure. Stop polling
/// when the connection closes.
#[nitori_call::call]
pub async fn tickets<E, W>(
    host: &mut impl LentAccess<Family = W>,
    state: E::ClientHandshakeCompletedState,
) -> Result<!, Failure<E, W>>
where
    E: ClientHandshakeSteps,
    W: ClientConnection<E>,
{
    E::read_tickets(state, host).await
}
