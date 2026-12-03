use thiserror::Error;

#[derive(Debug, Error)]
pub enum ArgonError {
    #[error("Invalid binary format: {0}")]
    InvalidFormat(String),

    #[error("Unexpected EOF at offset {offset} (needed {needed}, len {len})")]
    UnexpectedEof {
        offset: usize,
        needed: usize,
        len: usize,
    },

    #[error("Zip-Bomb / size limit exceeded: limit {limit} bytes")]
    SizeLimitExceeded { limit: usize },

    #[error("Decompression error: {0}")]
    Decompression(String),

    #[error("Security violation: {0}")]
    SecurityViolation(String),

    #[error("Out of bounds: {0}")]
    OutOfBounds(String),

    #[error("Unsupported feature: {0}")]
    Unsupported(String),
}

pub type Result<T> = std::result::Result<T, ArgonError>;
