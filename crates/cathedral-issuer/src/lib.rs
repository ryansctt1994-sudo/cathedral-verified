//! Cathedral Issuer: the only holder of the authorization signing key (CAT-I01, CAT-I02).
//! It signs scoped, expiring, prior-root-bound SET grants and revocations. It never touches protected state.
use cathedral_types::*;

pub struct Issuer { secret: [u8; 32] }

impl Issuer {
    pub fn generate() -> Self { Issuer { secret: new_secret() } }
    pub fn from_secret(secret: [u8; 32]) -> Self { Issuer { secret } }
    pub fn public(&self) -> H32 { public_key(&self.secret) }

    /// Authorize exactly `key = value`, valid only against `prior_root`, until `not_after` (unix seconds).
    pub fn issue_set(&self, prior_root: H32, key: &str, value: &[u8], not_after: u64) -> SignedGrant {
        let grant = Grant { version: 1, grant_id: new_id16(), issuer: self.public(), key: key.to_string(),
                            value_hash: value_hash(value), prior_root, not_after };
        let sig = sign(&self.secret, &SignedGrant::signing_message(&grant));
        SignedGrant { grant, sig }
    }

    pub fn revoke(&self, grant_id: [u8; 16]) -> Revocation {
        let issuer = self.public();
        Revocation { grant_id, issuer, sig: sign(&self.secret, &Revocation::signing_message(&grant_id, &issuer)) }
    }
}
