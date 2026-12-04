use pkcs8::{DecodePrivateKey, DecodePublicKey};
use rsa::{
    BoxedUint,
    pkcs1::{DecodeRsaPrivateKey, DecodeRsaPublicKey, EncodeRsaPrivateKey, EncodeRsaPublicKey},
    pkcs8::{EncodePrivateKey, EncodePublicKey},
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

fn to_bytes_be(v: &BoxedUint) -> Vec<u8> {
    v.to_be_bytes_trimmed_vartime().into_vec()
}

fn from_bytes_be(bytes: &[u8]) -> BoxedUint {
    BoxedUint::from_be_slice_vartime(bytes)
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
        match value {
            TransparentRSAPrivateKey {
                modulus,
                private_exponent: Some(d),
                public_exponent: Some(e),
                p,
                q,
                ..
            } => {
                let primes = if let (Some(p), Some(q)) = (p, q) {
                    vec![from_bytes_be(p), from_bytes_be(q)]
                } else {
                    vec![]
                };
                Ok(::rsa::PrivateKey::from_components(
                    from_bytes_be(modulus),
                    from_bytes_be(e),
                    from_bytes_be(d),
                    primes,
                )?)
            }
            TransparentRSAPrivateKey {
                modulus: _,
                private_exponent: _,
                public_exponent: Some(e),
                p: Some(p),
                q: Some(q),
                ..
            } => Ok(::rsa::PrivateKey::from_p_q(
                from_bytes_be(p),
                from_bytes_be(q),
                from_bytes_be(e),
            )?),
            _ => Err(KeyError::InvalidRsaParameter {
                parameter: "private_exponent or (p, q)",
            }),
        }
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
            from_bytes_be(&value.modulus),
            from_bytes_be(&value.public_exponent),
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
                KeyFormatType::X509 => Ok(::rsa::PublicKey::from_public_key_der(bytes)?),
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
                KeyFormatType::PKCS1 => Ok(::rsa::PrivateKey::from_pkcs1_der(bytes)?),
                KeyFormatType::PKCS8 => Ok(::rsa::PrivateKey::from_pkcs8_der(bytes)?),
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
