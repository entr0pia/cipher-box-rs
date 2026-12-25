use thiserror::Error;

#[derive(Debug, Error)]
pub enum CipherError {
    #[error("invalid encoding")]
    InvalidEncoding,

    #[error("invalid key length: expected {expected} bytes, got {actual} bytes")]
    InvalidKeyLength { expected: usize, actual: usize },

    #[error("invalid IV/nonce length: expected {expected} bytes, got {actual} bytes")]
    InvalidIvLength { expected: usize, actual: usize },

    #[error("invalid padding")]
    InvalidPadding,

    #[error("authentication failed")]
    AuthenticationFailed,

    #[error("invalid key format")]
    InvalidKeyFormat,

    #[error("signature verification failed")]
    SignatureInvalid,

    #[error("context too long: max {max} bytes, got {actual} bytes")]
    ContextTooLong { max: usize, actual: usize },

    #[error("invalid ciphertext length: expected {expected} bytes, got {actual} bytes")]
    InvalidCiphertextLength { expected: usize, actual: usize },

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("algorithm error: {0}")]
    AlgorithmError(String),
}
