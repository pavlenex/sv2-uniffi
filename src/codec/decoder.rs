use codec_sv2::{Decrypted, NoiseDecoder as InnerNoiseDecoder};
use parsers_sv2::AnyMessage as InnerAnyMessage;

use std::{
    convert::TryInto,
    sync::{Arc, Mutex},
};

use crate::{
    codec::{error::Sv2CodecError, state::Sv2CodecState},
    messages::{inner_to_sv2_message, Sv2Message},
};

#[derive(uniffi::Object)]
pub struct Sv2Decoder {
    inner: Mutex<InnerNoiseDecoder>,
}

#[uniffi::export]
impl Sv2Decoder {
    #[uniffi::constructor]
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(InnerNoiseDecoder::new()),
        }
    }

    /// Returns the size of the buffer that needs to be filled with data from the TCP stream.
    pub fn buffer_size(&self) -> Result<u32, Sv2CodecError> {
        let inner_decoder = self.inner.lock().map_err(|_| Sv2CodecError::LockError)?;
        Ok(inner_decoder.read_len() as u32)
    }

    /// Attempts to decode the next frame after data has been written to the decoder.
    ///
    /// Pass exactly `buffer_size()` bytes read from the TCP stream.
    ///
    /// Returns:
    /// - `Ok(message)` if a complete frame was decoded
    /// - `Err(MissingBytes)` if more bytes are needed (call `buffer_size()` to see how many)
    /// - `Err(other)` for other decoding errors
    pub fn try_decode(
        &self,
        data: Vec<u8>,
        state: Arc<Sv2CodecState>,
    ) -> Result<Sv2Message, Sv2CodecError> {
        let mut inner_decoder = self.inner.lock().map_err(|_| Sv2CodecError::LockError)?;

        if !data.is_empty() {
            let expected = inner_decoder.read_len();
            if data.len() != expected {
                return Err(Sv2CodecError::InvalidDataSize {
                    expected: expected as u32,
                    actual: data.len() as u32,
                });
            }
            inner_decoder.read_buf()[..data.len()].copy_from_slice(&data);
            inner_decoder
                .advance(data.len())
                .map_err(|_| Sv2CodecError::FailedToDecodeFrame)?;
        }

        let decode_result = {
            let mut decrypt_guard = state.decrypt.lock().map_err(|_| Sv2CodecError::LockError)?;
            let decrypt_state = decrypt_guard
                .take()
                .ok_or(Sv2CodecError::FailedToDecodeFrame)?;
            match inner_decoder.next_transport_frame(decrypt_state) {
                Ok(Decrypted::Frame(frame, next_state)) => {
                    *decrypt_guard = Some(next_state);
                    Ok(Some(frame))
                }
                Ok(Decrypted::Incomplete(next_state)) => {
                    *decrypt_guard = Some(next_state);
                    Ok(None)
                }
                Err(e) => Err(e),
            }
        };

        match decode_result {
            Ok(Some(mut frame)) => {
                let header = frame.header();
                let mut payload = frame.payload().to_vec();
                let sv2_message: InnerAnyMessage<'_> = (header, payload.as_mut_slice())
                    .try_into()
                    .map_err(|_| Sv2CodecError::FailedToDecodeFrame)?;
                let owned = sv2_message.into_owned();
                Ok(inner_to_sv2_message(&owned))
            }
            Ok(None) => Err(Sv2CodecError::MissingBytes),
            Err(e) => {
                eprintln!("Failed to decode frame: {:?}", e);
                Err(Sv2CodecError::FailedToDecodeFrame)
            }
        }
    }
}
