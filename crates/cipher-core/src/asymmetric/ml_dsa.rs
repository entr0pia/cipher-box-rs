use ml_dsa::{
    EncodedVerifyingKey, ExpandedSigningKey, ExpandedSigningKeyBytes, Generate as _, Keypair as _,
    MlDsa44, MlDsa65, MlDsa87, MlDsaParams, Seed, Signature, SigningKey, VerifyingKey,
};
use pkcs8::{
    DecodePrivateKey as _, EncodePrivateKey as _, LineEnding, der::AnyRef,
    spki::AssociatedAlgorithmIdentifier,
};
use spki::{DecodePublicKey as _, EncodePublicKey as _};
use zeroize::Zeroizing;

use crate::asymmetric::keypair::{KeyPair, StandardKeyFormat};
use crate::asymmetric::pqc_types::{MAX_PQC_CONTEXT_LEN, MlDsaParam};
use crate::error::CipherError;
use crate::format::{BytesFormat, SecretBytes, decode_bytes, encode_bytes};

const PEM_BEGIN_MARKER: &str = "-----BEGIN";
const EXPANDED_SK_HEADER_LEN: usize = 32 + 32 + 64; // rho || K || tr

fn expanded_s_layout(param: MlDsaParam) -> (usize, usize, u8) {
    match param {
        MlDsaParam::MlDsa44 => (4 * 96, 4 * 96, 2),
        MlDsaParam::MlDsa65 => (5 * 128, 6 * 128, 4),
        MlDsaParam::MlDsa87 => (7 * 96, 8 * 96, 2),
    }
}

fn validate_expanded_s_slice(bytes: &[u8], eta: u8) -> bool {
    match eta {
        2 => {
            let (chunks, remainder) = bytes.as_chunks::<3>();
            if !remainder.is_empty() {
                return false;
            }
            for &[b0, b1, b2] in chunks {
                let mut packed = u32::from_le_bytes([b0, b1, b2, 0]);
                for _ in 0..8 {
                    if (packed & 0x07) > 4 {
                        return false;
                    }
                    packed >>= 3;
                }
            }
            true
        }
        4 => bytes.iter().all(|&b| (b & 0x0F) <= 8 && (b >> 4) <= 8),
        _ => false,
    }
}

fn validate_expanded_sk(param: MlDsaParam, bytes: &[u8]) -> Result<(), CipherError> {
    if bytes.len() != param.private_key_len() {
        return Err(CipherError::InvalidKeyLength {
            expected: param.private_key_len(),
            actual: bytes.len(),
        });
    }
    let (s1_len, s2_len, eta) = expanded_s_layout(param);
    let s1_start = EXPANDED_SK_HEADER_LEN;
    let s2_start = s1_start + s1_len;
    let s2_end = s2_start + s2_len;
    if !validate_expanded_s_slice(&bytes[s1_start..s2_start], eta)
        || !validate_expanded_s_slice(&bytes[s2_start..s2_end], eta)
    {
        return Err(CipherError::InvalidKeyFormat);
    }
    Ok(())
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

fn decode_raw_key(input: &str, valid_lens: &[usize]) -> Result<Zeroizing<Vec<u8>>, CipherError> {
    let hex_res = decode_bytes(input, BytesFormat::Hex).map(Zeroizing::new);
    if let Ok(ref bytes) = hex_res
        && valid_lens.contains(&bytes.len())
    {
        return hex_res;
    }

    let b64_res = decode_bytes(input, BytesFormat::Base64).map(Zeroizing::new);
    if let Ok(ref bytes) = b64_res
        && valid_lens.contains(&bytes.len())
    {
        return b64_res;
    }

    if let Ok(bytes) = hex_res {
        return Err(CipherError::InvalidKeyLength {
            expected: valid_lens[0],
            actual: bytes.len(),
        });
    }
    if let Ok(bytes) = b64_res {
        return Err(CipherError::InvalidKeyLength {
            expected: valid_lens[0],
            actual: bytes.len(),
        });
    }

    Err(CipherError::InvalidKeyFormat)
}

fn parse_verifying_key<P>(param: MlDsaParam, input: &str) -> Result<VerifyingKey<P>, CipherError>
where
    P: MlDsaParams + AssociatedAlgorithmIdentifier<Params = AnyRef<'static>>,
{
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err(CipherError::InvalidKeyFormat);
    }

    if trimmed.contains(PEM_BEGIN_MARKER) {
        return VerifyingKey::<P>::from_public_key_pem(trimmed)
            .map_err(|_| CipherError::InvalidKeyFormat);
    }

    let raw = decode_raw_key(trimmed, &[param.public_key_len()])?;
    let evk = EncodedVerifyingKey::<P>::try_from(raw.as_slice())
        .map_err(|_| CipherError::InvalidKeyFormat)?;
    Ok(VerifyingKey::<P>::decode(&evk))
}

fn parse_signing_key<P>(
    param: MlDsaParam,
    input: &str,
) -> Result<ExpandedSigningKey<P>, CipherError>
where
    P: MlDsaParams + AssociatedAlgorithmIdentifier<Params = AnyRef<'static>>,
{
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err(CipherError::InvalidKeyFormat);
    }

    if trimmed.contains(PEM_BEGIN_MARKER) {
        let sk =
            SigningKey::<P>::from_pkcs8_pem(trimmed).map_err(|_| CipherError::InvalidKeyFormat)?;
        return Ok(sk.expanded_key().clone());
    }

    let raw = decode_raw_key(trimmed, &[param.seed_len(), param.private_key_len()])?;
    if raw.len() == param.seed_len() {
        let seed = Seed::try_from(raw.as_slice()).map_err(|_| CipherError::InvalidKeyFormat)?;
        return Ok(ExpandedSigningKey::<P>::from_seed(&seed));
    }

    validate_expanded_sk(param, raw.as_slice())?;
    let expanded = ExpandedSigningKeyBytes::<P>::try_from(raw.as_slice())
        .map_err(|_| CipherError::InvalidKeyFormat)?;
    #[allow(deprecated)]
    Ok(ExpandedSigningKey::<P>::from_expanded(&expanded))
}

fn generate_for<P>(format: StandardKeyFormat) -> Result<KeyPair, CipherError>
where
    P: MlDsaParams + AssociatedAlgorithmIdentifier<Params = AnyRef<'static>>,
{
    let mut rng = rand::rng();
    let sk = SigningKey::<P>::generate_from_rng(&mut rng);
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
        StandardKeyFormat::Base64 => {
            let pub_b64 = encode_bytes(&vk.encode(), BytesFormat::Base64);
            let seed = Zeroizing::new(sk.to_seed());
            let priv_b64 = Zeroizing::new(encode_bytes(seed.as_slice(), BytesFormat::Base64));
            Ok(KeyPair::new(
                pub_b64,
                SecretBytes::new(priv_b64.as_bytes().to_vec()),
            ))
        }
        StandardKeyFormat::Hex => {
            let pub_hex = encode_bytes(&vk.encode(), BytesFormat::Hex);
            let seed = Zeroizing::new(sk.to_seed());
            let priv_hex = Zeroizing::new(encode_bytes(seed.as_slice(), BytesFormat::Hex));
            Ok(KeyPair::new(
                pub_hex,
                SecretBytes::new(priv_hex.as_bytes().to_vec()),
            ))
        }
    }
}

fn sign_for<P>(
    param: MlDsaParam,
    private_key: &str,
    message: &[u8],
    context: &[u8],
) -> Result<Vec<u8>, CipherError>
where
    P: MlDsaParams + AssociatedAlgorithmIdentifier<Params = AnyRef<'static>>,
{
    validate_context(context)?;
    let sk = parse_signing_key::<P>(param, private_key)?;
    let mut rng = rand::rng();
    let sig = sk
        .sign_randomized(message, context, &mut rng)
        .map_err(|_| CipherError::AlgorithmError("ML-DSA signing failed".into()))?;
    Ok(sig.encode().to_vec())
}

fn verify_for<P>(
    param: MlDsaParam,
    public_key: &str,
    message: &[u8],
    signature: &[u8],
    context: &[u8],
) -> Result<bool, CipherError>
where
    P: MlDsaParams + AssociatedAlgorithmIdentifier<Params = AnyRef<'static>>,
{
    validate_context(context)?;
    let vk = parse_verifying_key::<P>(param, public_key)?;
    let Ok(sig) = Signature::<P>::try_from(signature) else {
        return Ok(false);
    };
    Ok(vk.verify_with_context(message, context, &sig))
}

pub fn ml_dsa_generate_keypair(
    param: MlDsaParam,
    format: StandardKeyFormat,
) -> Result<KeyPair, CipherError> {
    match param {
        MlDsaParam::MlDsa44 => generate_for::<MlDsa44>(format),
        MlDsaParam::MlDsa65 => generate_for::<MlDsa65>(format),
        MlDsaParam::MlDsa87 => generate_for::<MlDsa87>(format),
    }
}

pub fn ml_dsa_sign(
    param: MlDsaParam,
    private_key: &str,
    message: &[u8],
    context: &[u8],
) -> Result<Vec<u8>, CipherError> {
    match param {
        MlDsaParam::MlDsa44 => sign_for::<MlDsa44>(param, private_key, message, context),
        MlDsaParam::MlDsa65 => sign_for::<MlDsa65>(param, private_key, message, context),
        MlDsaParam::MlDsa87 => sign_for::<MlDsa87>(param, private_key, message, context),
    }
}

pub fn ml_dsa_verify(
    param: MlDsaParam,
    public_key: &str,
    message: &[u8],
    signature: &[u8],
    context: &[u8],
) -> Result<bool, CipherError> {
    match param {
        MlDsaParam::MlDsa44 => {
            verify_for::<MlDsa44>(param, public_key, message, signature, context)
        }
        MlDsaParam::MlDsa65 => {
            verify_for::<MlDsa65>(param, public_key, message, signature, context)
        }
        MlDsaParam::MlDsa87 => {
            verify_for::<MlDsa87>(param, public_key, message, signature, context)
        }
    }
}
