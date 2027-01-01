//! Cathedral Issuer: the only holder of the authorization signing key (CAT-I01, CAT-I02).
//! It signs scoped, expiring, prior-root-bound SET grants and revocations. It never touches protected state.
//! v2 grants also bind the policy digest and authority epoch they were issued under: a policy change (new epoch)
//! invalidates every outstanding grant.
use cathedral_types::*;

pub struct Issuer { secret: [u8; 32] }

/// The authority state a grant is issued under. Read from the core (`Core::authority`), never assumed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AuthorityContext { pub policy_digest: H32, pub authority_epoch: u64 }

impl Issuer {
    pub fn generate() -> Self { Issuer { secret: new_secret() } }
    pub fn from_secret(secret: [u8; 32]) -> Self { Issuer { secret } }
    pub fn public(&self) -> H32 { public_key(&self.secret) }

    /// Authorize exactly `key = value`, valid only against `prior_root` under `ctx`, until `not_after` (unix seconds).
    pub fn issue_set(&self, prior_root: H32, key: &str, value: &[u8], not_after: u64, ctx: &AuthorityContext) -> SignedGrant {
        let grant = Grant { version: GRANT_VERSION, grant_id: new_id16(), issuer: self.public(), key: key.to_string(),
                            value_hash: value_hash(value), prior_root, not_after,
                            policy_digest: ctx.policy_digest, authority_epoch: ctx.authority_epoch };
        let sig = sign(&self.secret, &SignedGrant::signing_message(&grant));
        SignedGrant { grant, sig }
    }

    pub fn revoke(&self, grant_id: [u8; 16]) -> SignedControl { SignedControl::new(&self.secret, ControlBody::Revoke { grant_id }) }
}
