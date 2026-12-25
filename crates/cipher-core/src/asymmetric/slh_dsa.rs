use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use pkcs8::{DecodePrivateKey as _, EncodePrivateKey as _, LineEnding};
use signature::Keypair as _;
use slh_dsa::{
    ParameterSet, Sha2_128f, Sha2_128s, Sha2_192f, Sha2_192s, Sha2_256f, Sha2_256s, Shake128f,
    Shake128s, Shake192f, Shake192s, Shake256f, Shake256s, Signature, SigningKey, VerifyingKey,
};
use spki::{DecodePublicKey as _, EncodePublicKey as _};
use zeroize::Zeroizing;

use crate::asymmetric::keypair::{KeyPair, StandardKeyFormat};
use crate::asymmetric::pqc_types::{MAX_PQC_CONTEXT_LEN, SlhDsaParam};
use crate::error::CipherError;
use crate::format::SecretBytes;

fn strip_ascii_whitespace(text: &str) -> String {
    text.chars().filter(|c| !c.is_ascii_whitespace()).collect()
}

fn validate_context(context: &[u8]) -> Result<(), CipherError> {
    if context.len() > MAX_PQC_CONTEXT_LEN {
        return Err(CipherError::ContextTooLong {
            max: MAX_PQC_CONTEXT_LEN,
            actual: context.len(),
        });
    }
    Ok(())
}

fn encode_raw_key(bytes: &[u8], format: StandardKeyFormat) -> String {
    match format {
        StandardKeyFormat::Base64 => STANDARD.encode(bytes),
        StandardKeyFormat::Hex => hex::encode(bytes),
        StandardKeyFormat::Pem => unreachable!("PEM encoding handled directly by key type"),
    }
}

fn decode_raw_key_bytes(cleaned: &str, expected_len: usize) -> Result<Vec<u8>, CipherError> {
    // Check Hex before Base64 so mismatched-size Hex keys (e.g. 32-byte key as 64 hex chars)
    // are reported as InvalidKeyLength instead of being misinterpreted as 48-byte Base64.
    if let Ok(raw) = hex::decode(cleaned) {
        if raw.len() != expected_len {
            return Err(CipherError::InvalidKeyLength {
                expected: expected_len,
                actual: raw.len(),
            });
        }
        return Ok(raw);
    }

    let raw = STANDARD
        .decode(cleaned)
        .map_err(|_| CipherError::InvalidKeyFormat)?;
    if raw.len() != expected_len {
        return Err(CipherError::InvalidKeyLength {
            expected: expected_len,
            actual: raw.len(),
        });
    }
    Ok(raw)
}

fn parse_public_key<P: ParameterSet>(
    input: &str,
    expected_len: usize,
) -> Result<VerifyingKey<P>, CipherError> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err(CipherError::InvalidKeyFormat);
    }
    if trimmed.contains("-----BEGIN") {
        return VerifyingKey::<P>::from_public_key_pem(trimmed)
            .map_err(|_| CipherError::InvalidKeyFormat);
    }
    let cleaned = strip_ascii_whitespace(trimmed);
    let raw = decode_raw_key_bytes(&cleaned, expected_len)?;
    VerifyingKey::<P>::try_from(raw.as_slice()).map_err(|_| CipherError::InvalidKeyFormat)
}

fn parse_private_key<P: ParameterSet>(
    input: &str,
    expected_len: usize,
) -> Result<SigningKey<P>, CipherError> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err(CipherError::InvalidKeyFormat);
    }
    if trimmed.contains("-----BEGIN") {
        return SigningKey::<P>::from_pkcs8_pem(trimmed).map_err(|_| CipherError::InvalidKeyFormat);
    }
    let cleaned = Zeroizing::new(strip_ascii_whitespace(trimmed));
    let raw = Zeroizing::new(decode_raw_key_bytes(cleaned.as_str(), expected_len)?);
    SigningKey::<P>::try_from(raw.as_slice()).map_err(|_| CipherError::InvalidKeyFormat)
}

fn generate_keypair_impl<P: ParameterSet>(
    format: StandardKeyFormat,
) -> Result<KeyPair, CipherError> {
    let mut rng = rand::rng();
    let sk = SigningKey::<P>::new(&mut rng);
    let vk = sk.verifying_key();

    match format {
        StandardKeyFormat::Pem => {
            let pub_pem = vk
                .to_public_key_pem(LineEnding::LF)
                .map_err(|e| CipherError::AlgorithmError(e.to_string()))?;
            let priv_pem = sk
                .to_pkcs8_pem(LineEnding::LF)
                .map_err(|e| CipherError::AlgorithmError(e.to_string()))?;
            Ok(KeyPair::new(
                pub_pem,
                SecretBytes::new(priv_pem.as_bytes().to_vec()),
            ))
        }
        StandardKeyFormat::Base64 | StandardKeyFormat::Hex => {
            let pub_encoded = encode_raw_key(&vk.to_vec(), format);
            let sk_bytes = Zeroizing::new(sk.to_vec());
            let priv_encoded = Zeroizing::new(encode_raw_key(&sk_bytes, format));
            Ok(KeyPair::new(
                pub_encoded,
                SecretBytes::new(priv_encoded.as_bytes().to_vec()),
            ))
        }
    }
}

fn sign_impl<P: ParameterSet>(
    param: SlhDsaParam,
    private_key: &str,
    message: &[u8],
    context: &[u8],
) -> Result<Vec<u8>, CipherError> {
    validate_context(context)?;
    let sk = parse_private_key::<P>(private_key, param.private_key_len())?;
    let sig = sk
        .try_sign_with_context(message, context, None)
        .map_err(|_| CipherError::AlgorithmError("SLH-DSA signing failed".to_string()))?;
    Ok(sig.to_vec())
}

fn verify_impl<P: ParameterSet>(
    param: SlhDsaParam,
    public_key: &str,
    message: &[u8],
    signature: &[u8],
    context: &[u8],
) -> Result<bool, CipherError> {
    validate_context(context)?;
    let vk = parse_public_key::<P>(public_key, param.public_key_len())?;
    let Ok(sig) = Signature::<P>::try_from(signature) else {
        return Ok(false);
    };
    Ok(vk.try_verify_with_context(message, context, &sig).is_ok())
}

macro_rules! dispatch_slh_dsa {
    ($param:expr, |$p:ident| $body:expr) => {
        match $param {
            SlhDsaParam::Sha2_128s => {
                type $p = Sha2_128s;
                $body
            }
            SlhDsaParam::Sha2_128f => {
                type $p = Sha2_128f;
                $body
            }
            SlhDsaParam::Sha2_192s => {
                type $p = Sha2_192s;
                $body
            }
            SlhDsaParam::Sha2_192f => {
                type $p = Sha2_192f;
                $body
            }
            SlhDsaParam::Sha2_256s => {
                type $p = Sha2_256s;
                $body
            }
            SlhDsaParam::Sha2_256f => {
                type $p = Sha2_256f;
                $body
            }
            SlhDsaParam::Shake128s => {
                type $p = Shake128s;
                $body
            }
            SlhDsaParam::Shake128f => {
                type $p = Shake128f;
                $body
            }
            SlhDsaParam::Shake192s => {
                type $p = Shake192s;
                $body
            }
            SlhDsaParam::Shake192f => {
                type $p = Shake192f;
                $body
            }
            SlhDsaParam::Shake256s => {
                type $p = Shake256s;
                $body
            }
            SlhDsaParam::Shake256f => {
                type $p = Shake256f;
                $body
            }
        }
    };
}

pub fn slh_dsa_generate_keypair(
    param: SlhDsaParam,
    format: StandardKeyFormat,
) -> Result<KeyPair, CipherError> {
    dispatch_slh_dsa!(param, |P| generate_keypair_impl::<P>(format))
}

pub fn slh_dsa_sign(
    param: SlhDsaParam,
    private_key: &str,
    message: &[u8],
    context: &[u8],
) -> Result<Vec<u8>, CipherError> {
    dispatch_slh_dsa!(param, |P| sign_impl::<P>(
        param,
        private_key,
        message,
        context
    ))
}

pub fn slh_dsa_verify(
    param: SlhDsaParam,
    public_key: &str,
    message: &[u8],
    signature: &[u8],
    context: &[u8],
) -> Result<bool, CipherError> {
    dispatch_slh_dsa!(param, |P| verify_impl::<P>(
        param, public_key, message, signature, context
    ))
}
