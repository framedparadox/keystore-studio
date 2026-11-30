//! Local checks for RSA public keys that can be factored: ROCA (CVE-2017-15361), primes close
//! enough for Fermat's method, and small prime factors. Each needs only the public key; nothing is
//! looked up online and no blocklist is shipped.
//!
//! A key that passes is not thereby good: these are three known failures of key generators.

use crate::keys;
use num_bigint_dig::BigUint;
use rsa::traits::PublicKeyParts;
use serde::Serialize;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Weakness {
    pub id: &'static str,
    pub title: &'static str,
    pub detail: String,
}

/// Steps of Fermat's method, as badkeys uses: random primes never come this close.
const FERMAT_STEPS: u32 = 100;
/// Trial division bound.
const SMALL_PRIME_BOUND: u32 = 10_000;
/// The primes of the ROCA fingerprint: every prime from 3 to 167.
const ROCA_PRIMES: [u32; 38] = [3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53, 59, 61, 67, 71, 73, 79, 83, 89, 97, 101, 103, 107, 109, 113, 127, 131, 137, 139, 149, 151, 157, 163, 167];

fn rem(n: &BigUint, p: u32) -> u32 {
    n.to_bytes_be().iter().fold(0u64, |acc, b| (acc * 256 + u64::from(*b)) % u64::from(p)) as u32
}

/// The ROCA fingerprint: the flawed Infineon library makes primes of the form
/// k*M + (65537^a mod M), so the modulus modulo every small prime lies in the subgroup that 65537
/// generates. A random modulus does so with negligible probability.
fn roca(n: &BigUint) -> bool {
    ROCA_PRIMES.iter().all(|&p| {
        let target = rem(n, p);
        let mut power = 1u32;
        loop {
            if power == target {
                return true;
            }
            power = (u64::from(power) * 65537 % u64::from(p)) as u32;
            if power == 1 {
                return false;
            }
        }
    })
}

/// The integer square root, by Newton's method.
fn isqrt(n: &BigUint) -> BigUint {
    if n.bits() == 0 {
        return n.clone();
    }
    // Starts above the root and falls to it.
    let mut x = BigUint::from(1u8) << n.bits().div_ceil(2);
    loop {
        let next = (&x + n / &x) >> 1usize;
        if next >= x {
            return x;
        }
        x = next;
    }
}

/// The smaller factor when `n` is `a² - b²` for an `a` within [`FERMAT_STEPS`] of the root of `n`.
fn fermat(n: &BigUint) -> Option<(BigUint, u32)> {
    let one = BigUint::from(1u8);
    let mut a = isqrt(n);
    if &a * &a < *n {
        a += &one;
    }
    let mut b2 = &a * &a - n;
    for step in 1..=FERMAT_STEPS {
        // A square is 0, 1, 4 or 9 modulo 16: skips most roots.
        if matches!(b2.to_bytes_be().last().copied().unwrap_or(0) & 15, 0 | 1 | 4 | 9) {
            let b = isqrt(&b2);
            if &b * &b == b2 && a > &b + &one {
                return Some((&a - b, step));
            }
        }
        b2 += (&a << 1usize) + &one;
        a += &one;
    }
    None
}

fn small_factor(n: &BigUint) -> Option<u32> {
    // Composite candidates are harmless here: a smaller prime divides first.
    std::iter::once(2).chain((3..SMALL_PRIME_BOUND).step_by(2)).find(|&p| rem(n, p) == 0 && *n != BigUint::from(p))
}

/// Checks an RSA modulus.
pub fn check_modulus(n: &BigUint) -> Vec<Weakness> {
    let mut found = Vec::new();
    // Below this size the modulus is breakable whatever its shape, which is reported elsewhere.
    if n.bits() < 128 {
        return found;
    }
    if let Some(p) = small_factor(n) {
        found.push(Weakness { id: "rsa_small_factor", title: "RSA modulus has a small prime factor", detail: format!("The modulus is divisible by {p}: the key can be broken. Replace it.") });
        return found;
    }
    if let Some((_, steps)) = fermat(n) {
        found.push(Weakness {
            id: "rsa_fermat",
            title: "RSA primes are too close (Fermat)",
            detail: format!("The modulus was factored by Fermat's method in {steps} step(s), so anyone with the public key can compute the private key. Replace it."),
        });
    }
    if roca(n) {
        found.push(Weakness {
            id: "rsa_roca",
            title: "ROCA vulnerable key (CVE-2017-15361)",
            detail: "The modulus has the fingerprint of the flawed Infineon key generator (TPMs, smart cards, tokens), whose private keys can be recovered from the public key. Replace it.".into(),
        });
    }
    found
}

/// Checks a `SubjectPublicKeyInfo`. Keys other than RSA, and unreadable ones, give nothing.
pub fn check_spki(spki: &[u8]) -> Vec<Weakness> {
    keys::rsa_public_from_spki(spki).map(|k| check_modulus(k.n())).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn square_roots_are_exact() {
        for v in 0u64..2000 {
            let r = isqrt(&BigUint::from(v));
            let r: u64 = r.to_str_radix(10).parse().unwrap();
            assert!(r * r <= v && (r + 1) * (r + 1) > v, "{v} -> {r}");
        }
    }
}
