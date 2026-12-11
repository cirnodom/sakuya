//! Locate v1's flow-control parameters and stream intent in a protocol list.

use nitori_hetero::position::{In, Next};
use sakuya_wire_v1::transport_parameters::integer::{
    InitialMaxData, InitialMaxStreamDataBidiLocal, InitialMaxStreamDataBidiRemote,
    InitialMaxStreamDataUni, InitialMaxStreamsBidi, InitialMaxStreamsUni,
};

use crate::part::{BasePartIndex, BaseTransportParameterPosition};

/// The positions of v1's peer flow-control parameters and stream intent.
pub trait StreamSetPositions {
    /// The six flow-control slots in the combined transport parameters.
    type Peer: 'static;
    /// The stream intent's index in the combined send intents.
    type Intent: 'static;
}

type ParameterSlot<P, Param> = <P as BaseTransportParameterPosition<Param>>::Index;

impl<P> StreamSetPositions for P
where
    P: BaseTransportParameterPosition<InitialMaxData>
        + BaseTransportParameterPosition<InitialMaxStreamDataBidiLocal>
        + BaseTransportParameterPosition<InitialMaxStreamDataBidiRemote>
        + BaseTransportParameterPosition<InitialMaxStreamDataUni>
        + BaseTransportParameterPosition<InitialMaxStreamsBidi>
        + BaseTransportParameterPosition<InitialMaxStreamsUni>,
{
    type Peer = (
        ParameterSlot<P, InitialMaxData>,
        ParameterSlot<P, InitialMaxStreamDataBidiLocal>,
        ParameterSlot<P, InitialMaxStreamDataBidiRemote>,
        ParameterSlot<P, InitialMaxStreamDataUni>,
        ParameterSlot<P, InitialMaxStreamsBidi>,
        ParameterSlot<P, InitialMaxStreamsUni>,
    );
    type Intent = (BasePartIndex, Next<In<1>>);
}
