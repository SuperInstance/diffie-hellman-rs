//! Parameter validation utilities.

use crate::group::{is_prime, mod_exp};

/// Verify DH parameters are valid for key exchange.
///
/// Checks:
/// 1. Prime p is actually prime
/// 2. Generator g is in range (1, p)
/// 3. g^(p-1) ≡ 1 (mod p)
pub fn verify_parameters(prime: u64, generator: u64) -> bool {
    if !is_prime(prime) {
        return false;
    }
    if generator <= 1 || generator >= prime {
        return false;
    }
    // g^(p-1) ≡ 1 (mod p)
    mod_exp(generator, prime - 1, prime) == 1
}

/// Verify a public key is valid (in range [1, p-1]).
pub fn verify_public_key(public_key: u64, prime: u64) -> bool {
    public_key >= 1 && public_key < prime
}

/// Verify two shared secrets match.
pub fn verify_shared_secrets(secret_a: u64, secret_b: u64) -> bool {
    secret_a == secret_b && secret_a > 1
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verify_valid_params() {
        // p=23 (prime), g=5 (generator of Z*_23)
        assert!(verify_parameters(23, 5));
    }

    #[test]
    fn verify_non_prime_fails() {
        assert!(!verify_parameters(22, 5)); // 22 is not prime
    }

    #[test]
    fn verify_bad_generator_range() {
        assert!(!verify_parameters(23, 1));
        assert!(!verify_parameters(23, 23));
    }

    #[test]
    fn verify_public_key_valid() {
        assert!(verify_public_key(5, 23));
    }

    #[test]
    fn verify_public_key_zero_fails() {
        assert!(!verify_public_key(0, 23));
    }

    #[test]
    fn verify_public_key_equals_prime_fails() {
        assert!(!verify_public_key(23, 23));
    }

    #[test]
    fn verify_secrets_match() {
        assert!(verify_shared_secrets(42, 42));
    }

    #[test]
    fn verify_secrets_differ() {
        assert!(!verify_shared_secrets(42, 43));
    }

    #[test]
    fn verify_secrets_trivial() {
        assert!(!verify_shared_secrets(1, 1));
    }

    #[test]
    fn verify_medium_params() {
        assert!(verify_parameters(100003, 2));
    }
}
