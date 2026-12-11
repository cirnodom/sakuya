//! qlog support for [`crate::Part<VS>`]: delegates QUIC v1 frames, events,
//! and transport parameters to [`sakuya_qlog_v1`] and formats
//! [`VersionInformation`] (`0x11`).

use core::{fmt, marker::PhantomData};

use sakuya_connection::v1::{self, events::SharedEventsPart};
use sakuya_qlog_v1::{
    CarriedData, QlogParameter, QlogPart,
    json::{ArrayWriter, ObjectWriter},
};
use sakuya_wire_v1::{
    frame::set::FrameSetPart,
    transport_parameters::{
        connection_id::{
            InitialSourceConnectionId, OriginalDestinationConnectionId, RetrySourceConnectionId,
        },
        disable_active_migration::DisableActiveMigration,
        integer::{
            AckDelayExponent, ActiveConnectionIdLimit, InitialMaxData,
            InitialMaxStreamDataBidiLocal, InitialMaxStreamDataBidiRemote, InitialMaxStreamDataUni,
            InitialMaxStreamsBidi, InitialMaxStreamsUni, MaxAckDelay, MaxIdleTimeout,
            MaxUdpPayloadSize,
        },
        preferred_address::PreferredAddress,
        stateless_reset_token::StatelessResetToken,
    },
};
use sakuya_wire_version_negotiation::VersionInformation;

use crate::suite::VersionSuite;

/// The qlog writer part standing for [`crate::Part<VS>`].
pub struct Part<VS>(PhantomData<fn() -> VS>);

impl<VS> Clone for Part<VS> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<VS> Copy for Part<VS> {}

impl<VS> Default for Part<VS> {
    fn default() -> Self {
        Self(PhantomData)
    }
}

impl<VS> fmt::Debug for Part<VS> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("qlog::Part").finish_non_exhaustive()
    }
}

impl<VS: VersionSuite> QlogPart for Part<VS> {
    type Connection = crate::Part<VS>;

    fn write_run(
        run: &<Self::Connection as FrameSetPart>::Run<&[u8]>,
        frames: &mut ArrayWriter<'_>,
    ) {
        <v1::Part as QlogPart>::write_run(run, frames);
    }

    fn carried_data(run: &<Self::Connection as FrameSetPart>::Run<&[u8]>) -> Option<CarriedData> {
        <v1::Part as QlogPart>::carried_data(run)
    }

    fn shared_event_name(
        event: &<Self::Connection as SharedEventsPart>::SharedEvent,
    ) -> &'static str {
        <v1::Part as QlogPart>::shared_event_name(event)
    }

    fn write_shared_event(
        event: &<Self::Connection as SharedEventsPart>::SharedEvent,
        data: &mut ObjectWriter<'_>,
    ) {
        <v1::Part as QlogPart>::write_shared_event(event, data);
    }
}

macro_rules! delegate_v1_parameter {
    ($($param:ty),+ $(,)?) => {
        $(
            impl<VS> QlogParameter<$param> for Part<VS> {
                fn write(parameter: &$param, data: &mut ObjectWriter<'_>) {
                    <v1::Part as QlogParameter<$param>>::write(parameter, data);
                }
            }
        )+
    };
}

delegate_v1_parameter!(
    OriginalDestinationConnectionId,
    MaxIdleTimeout,
    StatelessResetToken,
    MaxUdpPayloadSize,
    InitialMaxData,
    InitialMaxStreamDataBidiLocal,
    InitialMaxStreamDataBidiRemote,
    InitialMaxStreamDataUni,
    InitialMaxStreamsBidi,
    InitialMaxStreamsUni,
    AckDelayExponent,
    MaxAckDelay,
    DisableActiveMigration,
    PreferredAddress,
    ActiveConnectionIdLimit,
    InitialSourceConnectionId,
    RetrySourceConnectionId,
);

impl<VS> QlogParameter<VersionInformation> for Part<VS> {
    fn write(parameter: &VersionInformation, data: &mut ObjectWriter<'_>) {
        data.object("version_information", |vi| {
            vi.hex(
                "chosen_version",
                &parameter.chosen_version().get().to_be_bytes(),
            )
            .array("available_versions", |versions| {
                for &version in parameter.available_versions() {
                    versions.hex(&version.get().to_be_bytes());
                }
            });
        });
    }
}

#[cfg(test)]
mod tests {
    use sakuya_qlog_v1::{QlogParameterSlots, json::object};
    use sakuya_var_int::VarInt;
    use sakuya_wire::parts::List;
    use sakuya_wire::version::Version;
    use sakuya_wire_v1::transport_parameters::{TransportParameters, integer::MaxIdleTimeout};

    use super::*;
    use crate::OnlyV1;

    fn json_of(write: impl FnOnce(&mut ObjectWriter<'_>)) -> String {
        let mut buf = Vec::new();
        object(&mut buf, write);
        String::from_utf8(buf).unwrap()
    }

    #[test]
    fn writes_version_information_and_v1_parameters() {
        let mut params = TransportParameters::<Vec<u8>, List![crate::Part<OnlyV1>]>::new();
        params.set(MaxIdleTimeout::new(VarInt::from_u32(30_000)));
        params.set(
            VersionInformation::new(
                Version::new(0x6b33_43cf),
                vec![Version::new(0x6b33_43cf), Version::new(1)],
            )
            .unwrap(),
        );
        let text = json_of(|o| <List![Part<OnlyV1>]>::write_parameters(&params.known, o));
        assert_eq!(
            text,
            r#"{"max_idle_timeout":30000,"version_information":{"chosen_version":"6b3343cf","available_versions":["6b3343cf","00000001"]}}"#
        );
    }
}
