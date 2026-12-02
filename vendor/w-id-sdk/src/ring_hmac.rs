//! Process-wide JWT provider for HMAC-only consumers. TLS already depends on ring.
use jsonwebtoken::{
    crypto::{CryptoProvider, JwtSigner, JwtVerifier, KeyUtils},
    errors::{ErrorKind, Result},
    Algorithm,
};
use ring::hmac;

struct Key(Algorithm, hmac::Key);

impl Key {
    fn new(algorithm: Algorithm, secret: &[u8]) -> Result<Self> {
        let mac = match algorithm {
            Algorithm::HS256 => hmac::HMAC_SHA256,
            Algorithm::HS384 => hmac::HMAC_SHA384,
            Algorithm::HS512 => hmac::HMAC_SHA512,
            _ => return Err(ErrorKind::InvalidAlgorithm.into()),
        };
        Ok(Self(algorithm, hmac::Key::new(mac, secret)))
    }
}
impl signature::Signer<Vec<u8>> for Key {
    fn try_sign(&self, message: &[u8]) -> signature::Result<Vec<u8>> {
        Ok(hmac::sign(&self.1, message).as_ref().to_vec())
    }
}
impl JwtSigner for Key {
    fn algorithm(&self) -> Algorithm {
        self.0
    }
}
impl signature::Verifier<Vec<u8>> for Key {
    fn verify(&self, message: &[u8], signature: &Vec<u8>) -> signature::Result<()> {
        hmac::verify(&self.1, message, signature).map_err(|_| signature::Error::new())
    }
}
impl JwtVerifier for Key {
    fn algorithm(&self) -> Algorithm {
        self.0
    }
}
static PROVIDER: CryptoProvider = CryptoProvider {
    signer_factory: |alg, key| Ok(Box::new(Key::new(*alg, key.as_bytes())?)),
    verifier_factory: |alg, key| Ok(Box::new(Key::new(*alg, key.try_get_as_bytes()?)?)),
    key_utils: KeyUtils {
        rsa_pub_components_from_private_key: |_| Err(ErrorKind::InvalidAlgorithm.into()),
        rsa_pub_components_from_public_key: |_| Err(ErrorKind::InvalidAlgorithm.into()),
        ec_pub_components_from_private_key: |_, _| Err(ErrorKind::InvalidAlgorithm.into()),
        ed_pub_components_from_private_key: |_, _| Err(ErrorKind::InvalidAlgorithm.into()),
        compute_digest: |_, _| Err(ErrorKind::InvalidAlgorithm.into()),
    },
};
pub(crate) fn install() {
    // Another explicitly installed provider retains ownership.
    let _ = PROVIDER.install_default();
}
