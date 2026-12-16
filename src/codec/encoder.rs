use codec_sv2::{MessageFrame, NoiseEncoder as InnerNoiseEncoder};
use parsers_sv2::AnyMessageOwned as InnerAnyMessage;

use std::{
    convert::TryInto,
    sync::{Arc, Mutex},
};

use crate::{
    codec::{error::Sv2CodecError, state::Sv2CodecState},
    messages::{sv2_message_to_inner, Sv2Message},
};

#[derive(uniffi::Object)]
pub struct Sv2Encoder {
    inner: Mutex<InnerNoiseEncoder>,
}

#[uniffi::export]
impl Sv2Encoder {
    #[uniffi::constructor]
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(InnerNoiseEncoder::new()),
        }
    }

    /// Encodes an Sv2 message into an encrypted transport frame.
    ///
    /// `codec_state` must have completed the Noise handshake.
    ///
    /// Returns the encrypted frame bytes to send over the wire.
    pub fn encode(
        &self,
        message: Sv2Message,
        codec_state: Arc<Sv2CodecState>,
    ) -> Result<Vec<u8>, Sv2CodecError> {
        let inner_message = sv2_message_to_inner(message)
            .map_err(|error| Sv2CodecError::Sv2MessagesError { error })?;

        let message_frame: MessageFrame<InnerAnyMessage> = inner_message
            .try_into()
            .map_err(|_| Sv2CodecError::FailedToConvertMessageToFrame)?;

        let mut inner_encoder = self.inner.lock().map_err(|_| Sv2CodecError::LockError)?;
        let mut encrypt_guard = codec_state
            .encrypt
            .lock()
            .map_err(|_| Sv2CodecError::LockError)?;
        let encrypt_state = encrypt_guard
            .as_mut()
            .ok_or(Sv2CodecError::FailedToConvertMessageToFrame)?;

        let frame = inner_encoder
            .encode_transport(message_frame, encrypt_state)
            .map_err(|_| Sv2CodecError::FailedToConvertMessageToFrame)?;

        let bytes: &[u8] = frame.as_ref();
        Ok(bytes.to_vec())
    }
}
