use alloc::string::String;
use core::fmt;
use thiserror::Error;
use crate::ber::Tag;

/// Error definition for TLV data as defined in [ISO7816-4].
#[allow(clippy::module_name_repetitions)]
#[derive(PartialEq, Clone, Debug, Error)]
pub enum TlvError {
    /// Invalid input encountered
    #[error("Invalid Input for tag Encountered")]
    InvalidInputForTag,

    /// Invalid input encountered
    #[error("Invalid tag {0:x} encountered")]
    InvalidInput(usize),

    /// Read tag is reserved for future usage
    #[error("Tag {0:x} is reserved for future usage")]
    TagIsRFU(usize),

    /// conversion error
    #[error("Error parsing input {0} as int")]
    ParseIntError(String),

    /// End of input reached before expected tag or len
    #[error("End of input reached before expected tag")]
    EndOfInput,

    /// parsing error
    #[error("Error input too short, {0} declared, {1} available")]
    TruncatedInput(usize, usize),

    /// Inconsistant (tag, value) pair
    #[error("Inconsistant (tag {0:x}, value) pair")]
    Inconsistant(Tag),

    /// Read invalid length value
    #[error("Read invalid length value {0:x}")]
    InvalidLength(usize),
}

#[cfg(feature = "std")]
impl std::error::Error for TlvError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            _ => None,
        }
    }
}

/*
impl fmt::Display for TlvError {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            Self::InvalidInput(tag) => write!(f, "Invalid tag {} encountered", tag),
            Self::TagIsRFU(tag) => write!(f, "Tag {} is reserved for future usage", tag),
            Self::ParseIntError => write!(f, "Error parsing input as int"),
            Self::TruncatedInput => write!(f, "Error input too short"),
            Self::Inconsistant => write!(f, "Inconsistant (tag, value) pair"),
            Self::InvalidLength => write!(f, "Read invalid length value"),
        }
    }
}*/

/*
impl From<core::num::ParseIntError> for TlvError {
    fn from(_: core::num::ParseIntError) -> Self {
        Self::ParseIntError
    }
}

impl From<untrusted::EndOfInput> for TlvError {
    fn from(_: untrusted::EndOfInput) -> Self {
        Self::TruncatedInput
    }
}
*/