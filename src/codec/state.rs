use codec_sv2::{Handshake, InitiatorSent, TransportDecryptState, TransportEncryptState};
use noise_sv2::{
    Initiator, Responder, ELLSWIFT_ENCODING_SIZE, INITIATOR_EXPECTED_HANDSHAKE_MESSAGE_SIZE,
};

use std::{convert::TryInto, sync::Mutex};

use crate::codec::error::Sv2CodecError;

enum HandshakePhase {
    Initiator(Handshake<Initiator>),
    InitiatorSent(Handshake<InitiatorSent>),
    Responder(Handshake<Responder>),
    Complete,
    Dead,
}

#[derive(uniffi::Object)]
pub struct Sv2CodecState {
    handshake: Mutex<HandshakePhase>,
    pub(crate) encrypt: Mutex<Option<TransportEncryptState>>,
    pub(crate) decrypt: Mutex<Option<TransportDecryptState>>,
}

#[uniffi::export]
impl Sv2CodecState {
    #[uniffi::constructor]
    pub fn new_initiator(authority_pub_key: Vec<u8>) -> Result<Self, Sv2CodecError> {
        let authority_pub_key: [u8; 32] = authority_pub_key
            .try_into()
            .map_err(|_| Sv2CodecError::BadKey)?;
        let initiator = Initiator::from_raw_k(authority_pub_key)
            .map_err(|_| Sv2CodecError::FailedToCreateInitiator)?;
        Ok(Self {
            handshake: Mutex::new(HandshakePhase::Initiator(Handshake::initiator(initiator))),
            encrypt: Mutex::new(None),
            decrypt: Mutex::new(None),
        })
    }

    #[uniffi::constructor]
    pub fn new_responder(
        authority_pub_key: Vec<u8>,
        authority_priv_key: Vec<u8>,
        cert_validity_secs: u64,
    ) -> Result<Self, Sv2CodecError> {
        let authority_pub_key: [u8; 32] = authority_pub_key
            .try_into()
            .map_err(|_| Sv2CodecError::BadKey)?;
        let authority_priv_key: [u8; 32] = authority_priv_key
            .try_into()
            .map_err(|_| Sv2CodecError::BadKey)?;
        let cert_validity_secs = std::time::Duration::from_secs(cert_validity_secs);
        let responder = Responder::from_authority_kp(
            &authority_pub_key,
            &authority_priv_key,
            cert_validity_secs,
        )
        .map_err(|_| Sv2CodecError::FailedToCreateResponder)?;
        Ok(Self {
            handshake: Mutex::new(HandshakePhase::Responder(Handshake::responder(responder))),
            encrypt: Mutex::new(None),
            decrypt: Mutex::new(None),
        })
    }

    pub fn step_0(&self) -> Result<Vec<u8>, Sv2CodecError> {
        let mut phase = self
            .handshake
            .lock()
            .map_err(|_| Sv2CodecError::LockError)?;
        match std::mem::replace(&mut *phase, HandshakePhase::Dead) {
            HandshakePhase::Initiator(handshake) => {
                let (frame, next) = handshake
                    .step_0()
                    .map_err(|_| Sv2CodecError::FailedHandshakeStep0)?;
                *phase = HandshakePhase::InitiatorSent(next);
                Ok(frame.payload().to_vec())
            }
            other => {
                *phase = other;
                Err(Sv2CodecError::FailedHandshakeStep0)
            }
        }
    }

    pub fn step_1(&self, initiator_frame: Vec<u8>) -> Result<Vec<u8>, Sv2CodecError> {
        let initiator_frame: [u8; ELLSWIFT_ENCODING_SIZE] = initiator_frame
            .try_into()
            .map_err(|_| Sv2CodecError::BadInitiatorFrame)?;
        let mut phase = self
            .handshake
            .lock()
            .map_err(|_| Sv2CodecError::LockError)?;
        match std::mem::replace(&mut *phase, HandshakePhase::Dead) {
            HandshakePhase::Responder(handshake) => {
                let (frame, transport) = handshake
                    .step_1(initiator_frame)
                    .map_err(|_| Sv2CodecError::FailedHandshakeStep1)?;
                let (enc, dec) = transport.split();
                *self.encrypt.lock().map_err(|_| Sv2CodecError::LockError)? = Some(enc);
                *self.decrypt.lock().map_err(|_| Sv2CodecError::LockError)? = Some(dec);
                *phase = HandshakePhase::Complete;
                Ok(frame.payload().to_vec())
            }
            other => {
                *phase = other;
                Err(Sv2CodecError::FailedHandshakeStep1)
            }
        }
    }

    pub fn step_2(&self, responder_frame: Vec<u8>) -> Result<(), Sv2CodecError> {
        let responder_frame: [u8; INITIATOR_EXPECTED_HANDSHAKE_MESSAGE_SIZE] = responder_frame
            .try_into()
            .map_err(|_| Sv2CodecError::BadResponderFrame)?;
        let mut phase = self
            .handshake
            .lock()
            .map_err(|_| Sv2CodecError::LockError)?;
        match std::mem::replace(&mut *phase, HandshakePhase::Dead) {
            HandshakePhase::InitiatorSent(handshake) => {
                let transport = handshake
                    .step_2(responder_frame)
                    .map_err(|_| Sv2CodecError::FailedHandshakeStep2)?;
                let (enc, dec) = transport.split();
                *self.encrypt.lock().map_err(|_| Sv2CodecError::LockError)? = Some(enc);
                *self.decrypt.lock().map_err(|_| Sv2CodecError::LockError)? = Some(dec);
                *phase = HandshakePhase::Complete;
                Ok(())
            }
            other => {
                *phase = other;
                Err(Sv2CodecError::FailedHandshakeStep2)
            }
        }
    }

    pub fn handshake_complete(&self) -> Result<bool, Sv2CodecError> {
        let phase = self
            .handshake
            .lock()
            .map_err(|_| Sv2CodecError::LockError)?;
        Ok(matches!(*phase, HandshakePhase::Complete))
    }
}
