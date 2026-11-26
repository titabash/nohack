//! 離散対数の等価性（DLEQ）の非対話証明と、Schnorr の知識証明。
//!
//! 「`a1 = x·g1` と `a2 = x·g2` が同じ `x` で作られた」ことを `x` を明かさずに示す。
//! 暗号文の正当性と、各端末が出す復号シェアの正当性の両方に使う。

use curve25519_dalek::ristretto::RistrettoPoint;
use curve25519_dalek::scalar::Scalar;
use rand_core::{CryptoRng, RngCore};
use sha2::{Digest, Sha512};

/// 長さ接頭辞つきで項目を連結したハッシュからスカラーを作る。`domain` で用途を分離する。
pub(crate) fn hash_to_scalar(domain: &str, items: &[&[u8]]) -> Scalar {
    let mut h = Sha512::new();
    for item in std::iter::once(domain.as_bytes()).chain(items.iter().copied()) {
        h.update((item.len() as u64).to_le_bytes());
        h.update(item);
    }
    Scalar::from_hash(h)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DleqProof {
    pub c: Scalar,
    pub z: Scalar,
}

#[allow(clippy::too_many_arguments)]
fn challenge(
    domain: &str,
    context: &[u8],
    g1: &RistrettoPoint,
    a1: &RistrettoPoint,
    g2: &RistrettoPoint,
    a2: &RistrettoPoint,
    t1: &RistrettoPoint,
    t2: &RistrettoPoint,
) -> Scalar {
    hash_to_scalar(
        domain,
        &[
            context,
            g1.compress().as_bytes(),
            a1.compress().as_bytes(),
            g2.compress().as_bytes(),
            a2.compress().as_bytes(),
            t1.compress().as_bytes(),
            t2.compress().as_bytes(),
        ],
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn prove(
    domain: &str,
    context: &[u8],
    g1: &RistrettoPoint,
    a1: &RistrettoPoint,
    g2: &RistrettoPoint,
    a2: &RistrettoPoint,
    x: &Scalar,
    rng: &mut (impl RngCore + CryptoRng),
) -> DleqProof {
    let k = Scalar::random(rng);
    let c = challenge(domain, context, g1, a1, g2, a2, &(k * g1), &(k * g2));
    DleqProof { c, z: k + c * x }
}

pub(crate) fn verify(
    domain: &str,
    context: &[u8],
    g1: &RistrettoPoint,
    a1: &RistrettoPoint,
    g2: &RistrettoPoint,
    a2: &RistrettoPoint,
    proof: &DleqProof,
) -> bool {
    let t1 = proof.z * g1 - proof.c * a1;
    let t2 = proof.z * g2 - proof.c * a2;
    challenge(domain, context, g1, a1, g2, a2, &t1, &t2) == proof.c
}

/// `public = x·G` の `x` を知っていることの Schnorr 証明。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SchnorrProof {
    pub c: Scalar,
    pub z: Scalar,
}

fn schnorr_challenge(domain: &str, context: &[u8], public: &RistrettoPoint, t: &RistrettoPoint) -> Scalar {
    hash_to_scalar(domain, &[context, public.compress().as_bytes(), t.compress().as_bytes()])
}

pub(crate) fn schnorr_prove(
    domain: &str,
    context: &[u8],
    public: &RistrettoPoint,
    x: &Scalar,
    rng: &mut (impl RngCore + CryptoRng),
) -> SchnorrProof {
    let k = Scalar::random(rng);
    let c = schnorr_challenge(domain, context, public, &RistrettoPoint::mul_base(&k));
    SchnorrProof { c, z: k + c * x }
}

pub(crate) fn schnorr_verify(domain: &str, context: &[u8], public: &RistrettoPoint, proof: &SchnorrProof) -> bool {
    let t = RistrettoPoint::mul_base(&proof.z) - proof.c * public;
    schnorr_challenge(domain, context, public, &t) == proof.c
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand_core::OsRng;

    #[test]
    fn dleq_accepts_equal_logs_and_rejects_others() {
        let g1 = RistrettoPoint::random(&mut OsRng);
        let g2 = RistrettoPoint::random(&mut OsRng);
        let x = Scalar::random(&mut OsRng);
        let (a1, a2) = (x * g1, x * g2);
        let proof = prove("t", b"ctx", &g1, &a1, &g2, &a2, &x, &mut OsRng);
        assert!(verify("t", b"ctx", &g1, &a1, &g2, &a2, &proof));
        assert!(!verify("t", b"other", &g1, &a1, &g2, &a2, &proof));
        assert!(!verify("u", b"ctx", &g1, &a1, &g2, &a2, &proof));

        let y = Scalar::random(&mut OsRng);
        let bad = y * g2;
        let forged = prove("t", b"ctx", &g1, &a1, &g2, &bad, &x, &mut OsRng);
        assert!(!verify("t", b"ctx", &g1, &a1, &g2, &bad, &forged));
    }

    #[test]
    fn schnorr_round_trip() {
        let x = Scalar::random(&mut OsRng);
        let public = RistrettoPoint::mul_base(&x);
        let proof = schnorr_prove("t", b"ctx", &public, &x, &mut OsRng);
        assert!(schnorr_verify("t", b"ctx", &public, &proof));
        assert!(!schnorr_verify("t", b"ctx2", &public, &proof));
    }
}
