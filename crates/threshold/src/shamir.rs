//! スカラー体上の多項式とラグランジュ補間。

use curve25519_dalek::scalar::Scalar;
use rand_core::{CryptoRng, RngCore};
use zeroize::Zeroize;

use crate::{ParticipantId, ThresholdError};

/// 秘密の多項式。定数項が秘密。Drop 時に係数を消す。
pub struct Polynomial {
    coeffs: Vec<Scalar>,
}

impl Polynomial {
    /// 定数項 `secret`、次数 `threshold - 1` の乱数多項式。
    pub fn random(secret: Scalar, threshold: usize, rng: &mut (impl RngCore + CryptoRng)) -> Self {
        let mut coeffs = Vec::with_capacity(threshold);
        coeffs.push(secret);
        for _ in 1..threshold {
            coeffs.push(Scalar::random(rng));
        }
        Self { coeffs }
    }

    pub fn coeffs(&self) -> &[Scalar] {
        &self.coeffs
    }

    pub fn eval_at(&self, id: ParticipantId) -> Scalar {
        self.eval(id.scalar())
    }

    pub fn eval(&self, x: Scalar) -> Scalar {
        // ホーナー法
        self.coeffs.iter().rev().fold(Scalar::ZERO, |acc, c| acc * x + c)
    }
}

impl Drop for Polynomial {
    fn drop(&mut self) {
        for c in &mut self.coeffs {
            c.zeroize();
        }
    }
}

/// `ids` の点で補間したとき、`i` の値に掛かる x=0 でのラグランジュ係数。
pub fn lagrange_at_zero(ids: &[ParticipantId], i: ParticipantId) -> Result<Scalar, ThresholdError> {
    let xi = i.scalar();
    let mut num = Scalar::ONE;
    let mut den = Scalar::ONE;
    let mut found = false;
    for &j in ids {
        if j == i {
            if found {
                return Err(ThresholdError::InvalidParameters("duplicate participant"));
            }
            found = true;
            continue;
        }
        let xj = j.scalar();
        num *= xj;
        den *= xj - xi;
    }
    if !found {
        return Err(ThresholdError::InvalidParameters("participant not in set"));
    }
    if den == Scalar::ZERO {
        return Err(ThresholdError::InvalidParameters("duplicate participant"));
    }
    Ok(num * den.invert())
}

/// `(id, 値)` の組から定数項を復元する。組の数が次数+1 に満たないと無関係な値になる。
pub fn interpolate_at_zero(points: &[(ParticipantId, Scalar)]) -> Result<Scalar, ThresholdError> {
    let ids: Vec<ParticipantId> = points.iter().map(|(id, _)| *id).collect();
    let mut acc = Scalar::ZERO;
    for (id, value) in points {
        acc += lagrange_at_zero(&ids, *id)? * value;
    }
    Ok(acc)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand_core::OsRng;

    fn id(n: u16) -> ParticipantId {
        ParticipantId::new(n).unwrap()
    }

    #[test]
    fn any_threshold_subset_recovers_the_secret() {
        let secret = Scalar::random(&mut OsRng);
        let poly = Polynomial::random(secret, 2, &mut OsRng);
        let share = |n| (id(n), poly.eval(id(n).scalar()));
        for pair in [[1, 2], [1, 3], [2, 3]] {
            let points = [share(pair[0]), share(pair[1])];
            assert_eq!(interpolate_at_zero(&points).unwrap(), secret);
        }
    }

    #[test]
    fn fewer_than_threshold_does_not_recover() {
        let secret = Scalar::random(&mut OsRng);
        let poly = Polynomial::random(secret, 2, &mut OsRng);
        let one = [(id(1), poly.eval(id(1).scalar()))];
        assert_ne!(interpolate_at_zero(&one).unwrap(), secret);
    }

    #[test]
    fn duplicates_are_rejected() {
        let points = [(id(1), Scalar::ONE), (id(1), Scalar::ONE)];
        assert!(interpolate_at_zero(&points).is_err());
    }
}
