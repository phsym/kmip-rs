use crypto_bigint::{CheckedSub, ConcatenatingMul, Gcd, NonZero, Resize};
use pkcs8::DecodePublicKey;
use rsa::{
    BoxedUint,
    pkcs1::{
        DecodeRsaPublicKey, EncodeRsaPrivateKey, EncodeRsaPublicKey, RsaPrivateKeyRef, Version,
        der::{Decode, asn1::Null},
    },
    pkcs8::{
        EncodePrivateKey, EncodePublicKey, PrivateKeyInfoRef,
        spki::{AlgorithmIdentifierRef, SubjectPublicKeyInfoRef},
    },
    traits::{PrivateKeyParts, PublicKeyParts},
};
use ttlv::BigInteger;

use crate::{
    enums::{CryptographicAlgorithm, KeyFormatType},
    interop::{KeyError, ToKeyMaterial},
    objects::{
        KeyMaterial, Object, PrivateKey, PublicKey, TransparentRSAPrivateKey,
        TransparentRSAPublicKey,
    },
};

use super::super::{FormatRsaPrivate, FormatRsaPublic, FromObject, bytes_to_bit_length};

/// Encodes a value as a minimal big-endian byte string, as KMIP canonically encodes big
/// integers. The output length, which is all this variable-time encoding depends on, is
/// part of the encoded key anyway.
fn to_bytes_be(v: &BoxedUint) -> Vec<u8> {
    v.to_be_bytes_trimmed_vartime().into_vec()
}

/// Strips the leading zero bytes of a public big-endian integer, such as the sign byte
/// KMIP prepends to keep a big integer positive.
///
/// This scans the value, so it must only be used on public values.
fn strip_leading_zeros(bytes: &[u8]) -> &[u8] {
    let start = bytes.iter().position(|b| *b != 0).unwrap_or(bytes.len());
    &bytes[start..]
}

/// Decodes a public value (modulus or public exponent), with a precision
/// matching its magnitude, as the `rsa` crate's own decoders do.
fn public_from_bytes_be(bytes: &[u8]) -> BoxedUint {
    BoxedUint::from_be_slice_vartime(strip_leading_zeros(bytes))
}

/// Decodes a secret value with a fixed precision, derived from the public modulus.
///
/// The decoded slice only depends on the precision and the input length, both public.
/// Any excess prefix, such as KMIP's sign byte, must be all zeros: it is checked as a
/// whole, without an early exit.
fn secret_from_bytes_be(
    bytes: &[u8],
    bits_precision: u32,
    parameter: &'static str,
) -> Result<BoxedUint, KeyError> {
    let invalid = || KeyError::InvalidRsaParameter { parameter };
    let width = usize::try_from(bits_precision.div_ceil(8)).map_err(|_| invalid())?;
    let (excess, value) = bytes.split_at(bytes.len().saturating_sub(width));
    if excess.iter().fold(0u8, |acc, b| acc | b) != 0 {
        return Err(invalid());
    }
    BoxedUint::from_be_slice(value, bits_precision).map_err(|_| invalid())
}

/// Converts a length in bytes into a precision in bits.
fn bytes_to_bits_precision(len: usize, parameter: &'static str) -> Result<u32, KeyError> {
    u32::try_from(len)
        .ok()
        .and_then(|len| len.checked_mul(8))
        .filter(|bits| *bits > 0)
        .ok_or(KeyError::InvalidRsaParameter { parameter })
}

/// Builds a private key from its big-endian encoded components.
///
/// Keys are built with modulus-width storage for their primes, as a fixed import policy
/// which does not depend on the key, so that valid keys with unbalanced prime factors
/// still import.
fn private_key_from_components(
    modulus: &[u8],
    public_exponent: &[u8],
    private_exponent: Option<&[u8]>,
    primes: Option<(&[u8], &[u8])>,
) -> Result<::rsa::PrivateKey, KeyError> {
    let e = public_from_bytes_be(public_exponent);
    match (private_exponent, primes) {
        (Some(d), primes) => {
            let bits = bytes_to_bits_precision(strip_leading_zeros(modulus).len(), "modulus")?;
            let primes = match primes {
                Some((p, q)) => vec![
                    secret_from_bytes_be(p, bits, "p")?,
                    secret_from_bytes_be(q, bits, "q")?,
                ],
                None => vec![],
            };
            Ok(::rsa::PrivateKey::from_components_with_wide_primes(
                public_from_bytes_be(modulus),
                e,
                secret_from_bytes_be(d, bits, "private_exponent")?,
                primes,
            )?)
        }
        (None, Some((p, q))) => {
            // The modulus may be omitted in this layout: fall back on the encoded
            // lengths of the primes, which are public.
            let modulus = strip_leading_zeros(modulus);
            let len = if modulus.is_empty() {
                p.len().saturating_add(q.len())
            } else {
                modulus.len()
            };
            let bits = bytes_to_bits_precision(len, "modulus")?;
            private_key_from_p_q(
                secret_from_bytes_be(p, bits, "p")?,
                secret_from_bytes_be(q, bits, "q")?,
                e,
            )
        }
        (None, None) => Err(KeyError::InvalidRsaParameter {
            parameter: "private_exponent or (p, q)",
        }),
    }
}

/// Decodes a PKCS#1 `RSAPrivateKey`, applying the same import policy as transparent keys.
fn private_key_from_pkcs1(key: RsaPrivateKeyRef<'_>) -> Result<::rsa::PrivateKey, KeyError> {
    // Multi-prime RSA keys are not supported, as in the `rsa` crate's own decoder.
    if key.version() != Version::TwoPrime {
        return Err(KeyError::conversion(::rsa::pkcs1::Error::Version));
    }
    private_key_from_components(
        key.modulus.as_bytes(),
        key.public_exponent.as_bytes(),
        Some(key.private_exponent.as_bytes()),
        Some((key.prime1.as_bytes(), key.prime2.as_bytes())),
    )
}

/// Checks that an RSA key's algorithm identifier is `rsaEncryption` with NULL parameters.
///
/// Keys identified as `id-RSASSA-PSS` are restricted to RSASSA-PSS ([RFC 4055 section 1.2]).
/// `rsa::PrivateKey` and `rsa::PublicKey` cannot hold that restriction, and would export
/// such a key as `rsaEncryption`, silently broadening its declared use: they are rejected.
///
/// [RFC 4055 section 1.2]: https://www.rfc-editor.org/rfc/rfc4055#section-1.2
fn check_rsa_encryption_algorithm(algorithm: &AlgorithmIdentifierRef<'_>) -> Result<(), KeyError> {
    use ::rsa::pkcs8::spki::Error as SpkiError;

    if algorithm.oid != ::rsa::pkcs1::ALGORITHM_OID {
        return Err(KeyError::conversion(SpkiError::OidUnknown {
            oid: algorithm.oid,
        }));
    }
    if algorithm.parameters_any().map_err(KeyError::conversion)? != Null.into() {
        return Err(KeyError::conversion(SpkiError::KeyMalformed));
    }
    Ok(())
}

/// Decodes a PKCS#8 `PrivateKeyInfo` holding an `rsaEncryption` key.
fn private_key_from_pkcs8(der: &[u8]) -> Result<::rsa::PrivateKey, KeyError> {
    let info = PrivateKeyInfoRef::from_der(der).map_err(KeyError::conversion)?;
    check_rsa_encryption_algorithm(&info.algorithm)?;
    private_key_from_pkcs1(
        RsaPrivateKeyRef::try_from(info.private_key).map_err(KeyError::conversion)?,
    )
}

/// Decodes an X.509 `SubjectPublicKeyInfo` holding an `rsaEncryption` key.
fn public_key_from_spki(der: &[u8]) -> Result<::rsa::PublicKey, KeyError> {
    let spki = SubjectPublicKeyInfoRef::from_der(der).map_err(KeyError::conversion)?;
    check_rsa_encryption_algorithm(&spki.algorithm)?;
    Ok(::rsa::PublicKey::from_public_key_der(der)?)
}

/// Builds a key from its primes, computing the private exponent from the Carmichael function
/// (NIST SP 800-56B section 6.2.1), like `rsa::PrivateKey::from_p_q` does, but without its
/// half-modulus-width limit on each prime.
fn private_key_from_p_q(
    p: BoxedUint,
    q: BoxedUint,
    e: BoxedUint,
) -> Result<::rsa::PrivateKey, KeyError> {
    let invalid = || KeyError::InvalidRsaParameter {
        parameter: "p or q",
    };
    let one = BoxedUint::one();
    let p1 = p.checked_sub(&one).into_option().ok_or_else(invalid)?;
    let q1 = q.checked_sub(&one).into_option().ok_or_else(invalid)?;
    let gcd = NonZero::new(p1.gcd(&q1))
        .into_option()
        .ok_or_else(invalid)?;
    let lcm = NonZero::new((p1 / gcd).concatenating_mul(&q1))
        .into_option()
        .ok_or_else(invalid)?;
    let d = (&e)
        .resize_unchecked(lcm.bits_precision())
        .invert_mod(&lcm)
        .into_option()
        .ok_or_else(invalid)?;
    let n = p.concatenating_mul(&q);
    Ok(::rsa::PrivateKey::from_components_with_wide_primes(
        n,
        e,
        d,
        vec![p, q],
    )?)
}

impl From<&::rsa::PrivateKey> for TransparentRSAPrivateKey {
    fn from(value: &::rsa::PrivateKey) -> Self {
        Self {
            modulus: BigInteger::unsigned(to_bytes_be(value.n())),
            private_exponent: Some(BigInteger::unsigned(to_bytes_be(value.d()))),
            public_exponent: Some(BigInteger::unsigned(to_bytes_be(value.e()))),
            p: value
                .primes()
                .first()
                .map(|v| BigInteger::unsigned(to_bytes_be(v))),
            q: value
                .primes()
                .get(1)
                .map(|v| BigInteger::unsigned(to_bytes_be(v))),
            prime_exponent_p: value.dp().map(|v| BigInteger::unsigned(to_bytes_be(v))),
            prime_exponent_q: value.dq().map(|v| BigInteger::unsigned(to_bytes_be(v))),
            crt_coefficient: value
                .crt_coefficient()
                .map(|v| BigInteger::unsigned(to_bytes_be(&v))),
        }
    }
}

impl TryFrom<&TransparentRSAPrivateKey> for ::rsa::PrivateKey {
    type Error = KeyError;
    fn try_from(value: &TransparentRSAPrivateKey) -> Result<Self, Self::Error> {
        let e = value
            .public_exponent
            .as_ref()
            .ok_or(KeyError::InvalidRsaParameter {
                parameter: "public_exponent",
            })?;
        let primes = match (&value.p, &value.q) {
            (Some(p), Some(q)) => Some((p.as_slice(), q.as_slice())),
            _ => None,
        };
        private_key_from_components(
            &value.modulus,
            e,
            value.private_exponent.as_deref().map(Vec::as_slice),
            primes,
        )
    }
}

impl From<&::rsa::PublicKey> for TransparentRSAPublicKey {
    fn from(value: &::rsa::PublicKey) -> Self {
        Self {
            modulus: BigInteger::unsigned(to_bytes_be(value.n())),
            public_exponent: BigInteger::unsigned(to_bytes_be(value.e())),
        }
    }
}

impl TryFrom<&TransparentRSAPublicKey> for ::rsa::PublicKey {
    type Error = KeyError;
    fn try_from(value: &TransparentRSAPublicKey) -> Result<Self, Self::Error> {
        Ok(Self::new(
            public_from_bytes_be(&value.modulus),
            public_from_bytes_be(&value.public_exponent),
        )?)
    }
}

impl ToKeyMaterial<PublicKey> for ::rsa::PublicKey {
    const ALGORITHM: CryptographicAlgorithm = CryptographicAlgorithm::RSA;
    type Format = FormatRsaPublic;

    fn to_material(&self, format: Self::Format) -> Result<KeyMaterial, KeyError> {
        Ok(match format {
            FormatRsaPublic::Transparent => KeyMaterial::TransparentRSAPublicKey(self.into()),
            FormatRsaPublic::PKCS1 => KeyMaterial::Bytes(self.to_pkcs1_der()?.into_vec()),
            FormatRsaPublic::X509 => KeyMaterial::Bytes(self.to_public_key_der()?.into_vec()),
        })
    }

    fn cryptographic_length(&self) -> Result<i32, KeyError> {
        bytes_to_bit_length(self.size())
    }
}

impl TryFrom<PublicKey> for ::rsa::PublicKey {
    type Error = KeyError;
    fn try_from(pkey: PublicKey) -> Result<Self, Self::Error> {
        let kb = pkey.key_block;
        match kb.cryptographic_algorithm {
            None | Some(CryptographicAlgorithm::RSA) => {}
            got => {
                return Err(KeyError::InvalidAlgorithm {
                    expected: "RSA",
                    got,
                });
            }
        }

        let mat = kb.as_plain_material().ok_or(KeyError::InvalidKeyMaterial)?;
        match mat {
            KeyMaterial::TransparentRSAPublicKey(pkey) => Ok(pkey.try_into()?),
            KeyMaterial::Bytes(bytes) => match kb.key_format_type {
                KeyFormatType::PKCS1 => Ok(::rsa::PublicKey::from_pkcs1_der(bytes)?),
                KeyFormatType::X509 => public_key_from_spki(bytes),
                other => Err(KeyError::UnsupportedKeyFormat(other)),
            },
            _ => Err(KeyError::InvalidKeyValue),
        }
    }
}

impl TryFrom<PrivateKey> for ::rsa::PrivateKey {
    type Error = KeyError;
    fn try_from(pkey: PrivateKey) -> Result<Self, Self::Error> {
        let kb = pkey.key_block;

        match kb.cryptographic_algorithm {
            None | Some(CryptographicAlgorithm::RSA) => {}
            got => {
                return Err(KeyError::InvalidAlgorithm {
                    expected: "RSA",
                    got,
                });
            }
        }

        let mat = kb.as_plain_material().ok_or(KeyError::InvalidKeyMaterial)?;
        match mat {
            KeyMaterial::TransparentRSAPrivateKey(pkey) => Ok(pkey.try_into()?),
            KeyMaterial::Bytes(bytes) => match kb.key_format_type {
                KeyFormatType::PKCS1 => private_key_from_pkcs1(
                    RsaPrivateKeyRef::from_der(bytes).map_err(KeyError::conversion)?,
                ),
                KeyFormatType::PKCS8 => private_key_from_pkcs8(bytes),
                other => Err(KeyError::UnsupportedKeyFormat(other)),
            },
            _ => Err(KeyError::InvalidKeyValue),
        }
    }
}

impl ToKeyMaterial<PrivateKey> for ::rsa::PrivateKey {
    const ALGORITHM: CryptographicAlgorithm = CryptographicAlgorithm::RSA;
    type Format = FormatRsaPrivate;

    fn to_material(&self, format: Self::Format) -> Result<KeyMaterial, KeyError> {
        Ok(match format {
            FormatRsaPrivate::Transparent => KeyMaterial::TransparentRSAPrivateKey(self.into()),
            FormatRsaPrivate::PKCS1 => {
                KeyMaterial::Bytes(self.to_pkcs1_der()?.as_bytes().to_vec())
                //TODO: Accept Zeroizing
            }
            FormatRsaPrivate::PKCS8 => {
                KeyMaterial::Bytes(self.to_pkcs8_der()?.as_bytes().to_vec())
                //TODO: Accept Zeroizing
            }
        })
    }

    fn cryptographic_length(&self) -> Result<i32, KeyError> {
        bytes_to_bit_length(self.size())
    }
}

impl FromObject<PrivateKey> for ::rsa::PrivateKey {
    fn from_kmip_object(object: Object) -> Result<Self, KeyError> {
        let pkey = PrivateKey::try_from(object)?;
        pkey.try_into()
    }
}

impl FromObject<PublicKey> for ::rsa::PublicKey {
    fn from_kmip_object(object: Object) -> Result<Self, KeyError> {
        let pkey = PublicKey::try_from(object)?;
        pkey.try_into()
    }
}

#[cfg(test)]
mod tests {
    use std::hash::{BuildHasher, RandomState};

    use ::rsa::traits::{PrivateKeyParts, PublicKeyParts};

    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    /// A valid 2048-bit key whose prime factors are 1025 and 1023 bits long.
    const UNBALANCED_N: &str = concat!(
        "c1edee3d924a42af6a685fdd3133655f5af6b8ccc4152eae19c3f38e9917c217",
        "ffc071c2ffac7b29e7c34e173bf10de52377c4950e6274acbf347df17011daba",
        "83b04efbd7d7d794da200ab78e654ed78e3868ada5e67c68b0f4123696407f63",
        "213941f5b30ef821fb7f7e5b4f9bd2646ba5ef2930865a37dd1e07bd98e9c265",
        "cc195651dfa007ac3b5c1e723a0df315518a987483847ff6fb2ef1cd732c84ea",
        "9535c5e1671b8b38b345f38bc3b3cfd2f08bec763cd152c9028edd70ab10f211",
        "1cff80ac09da68da0f315b714b979d2910be823dc9605777a7885cdc1a325876",
        "5202493e9af62eaf5147981409433a766d0ef8ed7af2f2b053ed443fb8ade0e3",
    );
    const UNBALANCED_D: &str = concat!(
        "39f35fbe06792a7440d7efcda9663264cc49edef42a911c9f4e9195f0360961f",
        "95cd6c315935b198542988ac68bd1fe9d92f710f19bd52204d02e29fc35d927f",
        "29db05bf3c40c3ab37835bb07e5cc7b2a24d38faab18b51493cc5ba4f44151cf",
        "cd9dce981d69dbbc4beb4d56fbf3146bedbf2838a6c77f2e326546eae146f94f",
        "cbbd0ee1999994003faae07a31e42e615bf7a3314eec34ee032457473c64d6f1",
        "40f6bfd2faf0dac470ca8124daea6895edd2e5dab8cbff379fd8d1c1157f094f",
        "d3d6786edd838ec4971cdfe4ae512fded9193323592a2f05afd00cb4792915d3",
        "6a3b7bd092001627704580dc80e6c9f7bafdd8f0e7018d63eccce21ecffa41",
    );
    const UNBALANCED_P: &str = concat!(
        "01bd8cfaec77a607846089eb53686106484e3bf435a210ece7637c7f2b04a301",
        "90bc53e9dcda6057aa6fde67fcafa5194579fb4e83ab33058b9c5e600227d6e8",
        "1effcc69b6efc8474d5edfe18bc112e79d67df135257ca9db1737d02d49b2fff",
        "be8e5ef49628b28aa3dd1315d107157cac08cd7f88165836d636945d5db6d7f0",
        "41",
    );
    const UNBALANCED_Q: &str = concat!(
        "6f6d0e072d7a3dba00bdb378ee8f38dbefbd157cf87d903557e01d91714eb2bf",
        "999d3f723682dd8695322fc0122f4b7694fc480492c912a162a0c8631fab69f5",
        "ea80bbb2b933da54fa569d0379150bec96924e565e2a88a0273610596808d7ed",
        "4e51aeda763abff8f6f6cb702974b5dcbb66062bab0e56222366edd750260823",
    );
    /// A 768-bit RSA modulus.
    const SMALL_N: &str = concat!(
        "eb7f7bf6e1d65e7cc9d27a05b63fd7ac3e811348b4cf92eb00dabbaa4d517b05",
        "1448acb3c9177dc90b5a00e845a58ed47affd2ad76d3ab72ac2f53997527aa98",
        "1c519ac621f65b7dd29415c50236a52d4b7a1aa8d791ebc3e5b71f5ed1a22d69",
    );

    fn new_key() -> ::rsa::PrivateKey {
        ::rsa::PrivateKey::new(&mut getrandom::SysRng, 1024).unwrap()
    }

    #[test]
    fn transparent_public_key_round_trip_preserves_eq_and_hash() {
        let state = RandomState::new();
        for _ in 0..4 {
            let key = new_key().to_public_key();
            let transparent = TransparentRSAPublicKey::from(&key);
            let imported = ::rsa::PublicKey::try_from(&transparent).unwrap();
            assert_eq!(imported, key);
            assert_eq!(state.hash_one(&imported), state.hash_one(&key));
        }
    }

    #[test]
    fn transparent_public_key_accepts_sign_padding() {
        let key = new_key().to_public_key();
        let mut transparent = TransparentRSAPublicKey::from(&key);
        let mut modulus = vec![0, 0];
        modulus.extend_from_slice(&transparent.modulus);
        transparent.modulus = BigInteger::signed(modulus);
        let imported = ::rsa::PublicKey::try_from(&transparent).unwrap();
        let state = RandomState::new();
        assert_eq!(imported, key);
        assert_eq!(state.hash_one(&imported), state.hash_one(&key));
    }

    fn assert_signs_for(key: &::rsa::PrivateKey, public: &::rsa::PublicKey) {
        let padding = || ::rsa::Pss::<::rsa::sha2::Sha256>::new();
        let digest = <::rsa::sha2::Sha256 as ::rsa::sha2::Digest>::digest(b"kmip");
        let sig = key
            .sign_with_rng(&mut getrandom::SysRng, padding(), &digest)
            .unwrap();
        public.verify(padding(), &digest, &sig).unwrap();
    }

    fn ttlv_bytes(key: &TransparentRSAPrivateKey) -> Vec<u8> {
        use ttlv::{Encoder, TtlvEncoder};
        let mut enc = TtlvEncoder::new();
        enc.encode(key).unwrap();
        enc.into_inner()
    }

    fn unbalanced_key() -> TransparentRSAPrivateKey {
        TransparentRSAPrivateKey {
            modulus: BigInteger::unsigned(hex(UNBALANCED_N)),
            private_exponent: Some(BigInteger::unsigned(hex(UNBALANCED_D))),
            public_exponent: Some(BigInteger::unsigned(vec![0x01, 0x00, 0x01])),
            p: Some(BigInteger::unsigned(hex(UNBALANCED_P))),
            q: Some(BigInteger::unsigned(hex(UNBALANCED_Q))),
            prime_exponent_p: None,
            prime_exponent_q: None,
            crt_coefficient: None,
        }
    }

    #[test]
    fn transparent_private_key_round_trip_all_layouts() {
        let state = RandomState::new();
        let key = new_key();
        let full = TransparentRSAPrivateKey::from(&key);

        let imported = ::rsa::PrivateKey::try_from(&full).unwrap();
        assert_eq!(imported, key);
        assert_eq!(state.hash_one(&imported), state.hash_one(&key));

        let d_only = TransparentRSAPrivateKey {
            p: None,
            q: None,
            ..full.clone()
        };
        let imported = ::rsa::PrivateKey::try_from(&d_only).unwrap();
        assert_eq!(imported.as_public_key(), key.as_public_key());
        assert_eq!(imported.d(), key.d());
        // Primes recovered from the private exponent may come in another order.
        let mut primes = imported.primes().to_vec();
        primes.sort();
        let mut expected = key.primes().to_vec();
        expected.sort();
        assert_eq!(primes, expected);

        // The private exponent is recomputed from the Carmichael function, so it may differ
        // from the original one while still being valid.
        let p_q_only = TransparentRSAPrivateKey {
            private_exponent: None,
            ..full.clone()
        };
        let imported = ::rsa::PrivateKey::try_from(&p_q_only).unwrap();
        assert_eq!(imported.as_public_key(), key.as_public_key());
        assert_eq!(imported.primes(), key.primes());
        assert_signs_for(&imported, key.as_public_key());
    }

    #[test]
    fn transparent_private_key_round_trip_preserves_ttlv_encoding() {
        let key = new_key();
        let exported = TransparentRSAPrivateKey::from(&key);
        let reexported =
            TransparentRSAPrivateKey::from(&::rsa::PrivateKey::try_from(&exported).unwrap());
        assert_eq!(ttlv_bytes(&reexported), ttlv_bytes(&exported));

        let exported = TransparentRSAPrivateKey::from(
            &::rsa::PrivateKey::try_from(&unbalanced_key()).unwrap(),
        );
        let reexported =
            TransparentRSAPrivateKey::from(&::rsa::PrivateKey::try_from(&exported).unwrap());
        assert_eq!(ttlv_bytes(&reexported), ttlv_bytes(&exported));
    }

    #[test]
    fn transparent_private_key_accepts_unbalanced_primes() {
        let full = unbalanced_key();
        let from_full = ::rsa::PrivateKey::try_from(&full).unwrap();
        assert_eq!(from_full.n().bit_width(), 2048);

        let p_q_only = TransparentRSAPrivateKey {
            private_exponent: None,
            ..full.clone()
        };
        let from_p_q = ::rsa::PrivateKey::try_from(&p_q_only).unwrap();
        assert_eq!(from_p_q.n(), from_full.n());

        // Both keys must be usable, and agree with each other.
        assert_signs_for(&from_p_q, from_full.as_public_key());
        assert_signs_for(&from_full, from_p_q.as_public_key());
    }

    #[test]
    fn der_private_key_accepts_unbalanced_primes() {
        use crate::{
            interop::{FromObject, ToObject},
            types::ProtocolVersion,
        };

        let key = ::rsa::PrivateKey::try_from(&unbalanced_key()).unwrap();
        for format in [FormatRsaPrivate::PKCS1, FormatRsaPrivate::PKCS8] {
            let obj: PrivateKey = key.to_kmip_object(format, ProtocolVersion::V1_4).unwrap();
            let imported = ::rsa::PrivateKey::from_kmip_object(obj.into()).unwrap();
            assert_eq!(imported, key);
        }
    }

    #[test]
    fn secret_components_accept_zero_padding_only() {
        let key = new_key();
        let mut full = TransparentRSAPrivateKey::from(&key);
        let pad = |v: &BigInteger, prefix: &[u8]| {
            let mut bytes = prefix.to_vec();
            bytes.extend_from_slice(v);
            BigInteger::signed(bytes)
        };

        // Zero padding up to the modulus width, and beyond it, is accepted.
        let d = full.private_exponent.clone().unwrap();
        full.private_exponent = Some(pad(&d, &[0; 16]));
        assert_eq!(::rsa::PrivateKey::try_from(&full).unwrap(), key);

        // A nonzero byte beyond the modulus width is rejected.
        let width = full.modulus.len();
        let mut too_large = vec![0u8; width.saturating_sub(d.len())];
        too_large.insert(0, 1);
        full.private_exponent = Some(pad(&d, &too_large));
        assert!(matches!(
            ::rsa::PrivateKey::try_from(&full),
            Err(KeyError::InvalidRsaParameter {
                parameter: "private_exponent"
            })
        ));
    }

    const ID_RSASSA_PSS: ::rsa::pkcs8::ObjectIdentifier =
        ::rsa::pkcs8::ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.10");

    fn with_bytes<O: Into<crate::objects::Object>>(
        obj: O,
        bytes: Vec<u8>,
    ) -> crate::objects::Object {
        let mut obj: crate::objects::Object = obj.into();
        let kb = match &mut obj {
            crate::objects::Object::PrivateKey(k) => &mut k.key_block,
            crate::objects::Object::PublicKey(k) => &mut k.key_block,
            _ => unreachable!(),
        };
        match kb.key_value.as_mut().unwrap() {
            crate::objects::KeyValue::Plain(v) => v.key_material = KeyMaterial::Bytes(bytes),
            crate::objects::KeyValue::Wrapped(_) => unreachable!(),
        }
        obj
    }

    #[test]
    fn pkcs8_private_key_rejects_rsassa_pss() {
        use crate::{
            interop::{FromObject, ToObject},
            types::ProtocolVersion,
        };
        use ::rsa::pkcs1::der::{Encode, asn1::OctetStringRef};

        let key = new_key();
        let pkcs1 = key.to_pkcs1_der().unwrap();
        let pss = PrivateKeyInfoRef::new(
            AlgorithmIdentifierRef {
                oid: ID_RSASSA_PSS,
                parameters: None,
            },
            OctetStringRef::new(pkcs1.as_bytes()).unwrap(),
        )
        .to_der()
        .unwrap();

        let obj: PrivateKey = key
            .to_kmip_object(FormatRsaPrivate::PKCS8, ProtocolVersion::V1_4)
            .unwrap();
        // The same key, identified as `rsaEncryption`, imports.
        assert_eq!(
            ::rsa::PrivateKey::from_kmip_object(obj.clone().into()).unwrap(),
            key
        );
        assert!(::rsa::PrivateKey::from_kmip_object(with_bytes(obj, pss)).is_err());
    }

    #[test]
    fn x509_public_key_rejects_rsassa_pss() {
        use crate::{
            interop::{FromObject, ToObject},
            types::ProtocolVersion,
        };
        use ::rsa::pkcs1::der::{Encode, asn1::BitStringRef};

        let key = new_key().to_public_key();
        let pkcs1 = key.to_pkcs1_der().unwrap();
        let pss = SubjectPublicKeyInfoRef {
            algorithm: AlgorithmIdentifierRef {
                oid: ID_RSASSA_PSS,
                parameters: None,
            },
            subject_public_key: BitStringRef::from_bytes(pkcs1.as_bytes()).unwrap(),
        }
        .to_der()
        .unwrap();

        let obj: PublicKey = key
            .to_kmip_object(FormatRsaPublic::X509, ProtocolVersion::V1_4)
            .unwrap();
        // The same key, identified as `rsaEncryption`, imports.
        assert_eq!(
            ::rsa::PublicKey::from_kmip_object(obj.clone().into()).unwrap(),
            key
        );
        assert!(::rsa::PublicKey::from_kmip_object(with_bytes(obj, pss)).is_err());
    }

    #[test]
    fn public_key_below_1024_bits_is_rejected() {
        let transparent = TransparentRSAPublicKey {
            modulus: BigInteger::unsigned(hex(SMALL_N)),
            public_exponent: BigInteger::unsigned(vec![0x01, 0x00, 0x01]),
        };
        assert!(::rsa::PublicKey::try_from(&transparent).is_err());
    }
}
