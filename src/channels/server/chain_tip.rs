use channels_sv2::chain_tip::ChainTip;
use std::convert::{TryFrom, TryInto};

#[derive(uniffi::Record, Clone, Debug)]
pub struct Sv2ChainTip {
    pub prev_hash: Vec<u8>,
    pub nbits: u32,
    pub ntime_start: u32,
}

impl From<&ChainTip> for Sv2ChainTip {
    fn from(tip: &ChainTip) -> Self {
        Self {
            prev_hash: tip.prev_hash().as_ref().to_vec(),
            nbits: tip.nbits(),
            ntime_start: tip.ntime_start(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BadPrevHashLength;

impl TryFrom<Sv2ChainTip> for ChainTip {
    type Error = BadPrevHashLength;

    fn try_from(tip: Sv2ChainTip) -> Result<Self, Self::Error> {
        let prev_hash: [u8; 32] = tip.prev_hash.try_into().map_err(|_| BadPrevHashLength)?;
        Ok(ChainTip::new(prev_hash.into(), tip.nbits, tip.ntime_start))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn try_from_rejects_invalid_prev_hash_length() {
        let tip = Sv2ChainTip {
            prev_hash: vec![0u8; 16],
            nbits: 0x1d00ffff,
            ntime_start: 1_700_000_000,
        };
        assert_eq!(ChainTip::try_from(tip), Err(BadPrevHashLength));
    }

    #[test]
    fn try_from_accepts_32_byte_prev_hash() {
        let tip = Sv2ChainTip {
            prev_hash: vec![0xab; 32],
            nbits: 0x1d00ffff,
            ntime_start: 1_700_000_000,
        };
        let converted = ChainTip::try_from(tip).expect("32-byte prev_hash should succeed");
        assert_eq!(converted.nbits(), 0x1d00ffff);
        assert_eq!(converted.ntime_start(), 1_700_000_000);
        assert_eq!(converted.prev_hash().as_ref(), &[0xab; 32]);
    }
}
