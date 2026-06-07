//! DH key exchange implementation.

use crate::group::mod_exp;
use crate::parameters::DhParameters;

/// A Diffie-Hellman exchange participant.
///
/// Each participant has a private key and computes a public key
/// to share with the other party.
#[derive(Debug, Clone)]
pub struct DhExchange {
    prime: u64,
    generator: u64,
    private_key: u64,
    public_key: Option<u64>,
}

impl DhExchange {
    /// Create a new exchange with the given parameters.
    ///
    /// The private key is initialized to 0; call [`generate_private_key`](Self::generate_private_key)
    /// or [`set_private_key`](Self::set_private_key) before computing public keys.
    pub fn new(params: &DhParameters) -> Self {
        Self {
            prime: params.prime(),
            generator: params.generator(),
            private_key: 0,
            public_key: None,
        }
    }

    /// Generate a deterministic private key from a seed value.
    ///
    /// In production, this should use a CSPRNG. For this library's
    /// deterministic model, we use a simple hash-like transformation.
    pub fn generate_private_key(&mut self) {
        // Use a simple LCG-based derivation for reproducibility
        // In real code, use OsRng or similar
        let seed = self.private_key.wrapping_add(1);
        self.set_private_key(seed);
    }

    /// Set the private key directly.
    pub fn set_private_key(&mut self, key: u64) {
        self.private_key = key % (self.prime - 1);
        if self.private_key == 0 {
            self.private_key = 1;
        }
        self.public_key = None; // invalidate cached public key
    }

    /// Set a private key from a seed using a simple deterministic derivation.
    pub fn set_private_key_from_seed(&mut self, seed: u64) {
        // Simple deterministic derivation
        let key = (seed.wrapping_mul(6364136223846793005).wrapping_add(1)) % (self.prime - 2) + 1;
        self.set_private_key(key);
    }

    /// Compute the public key: g^private mod p.
    pub fn compute_public_key(&mut self) -> u64 {
        let pk = mod_exp(self.generator, self.private_key, self.prime);
        self.public_key = Some(pk);
        pk
    }

    /// Get the public key if computed.
    pub fn public_key(&self) -> Option<u64> {
        self.public_key
    }

    /// Get the private key.
    pub fn private_key(&self) -> u64 {
        self.private_key
    }

    /// Compute the shared secret given the other party's public key.
    ///
    /// Returns `shared_secret = other_public^private mod p`.
    pub fn compute_shared_secret(&self, other_public: &u64) -> u64 {
        mod_exp(*other_public, self.private_key, self.prime)
    }

    /// Get the prime modulus.
    pub fn prime(&self) -> u64 {
        self.prime
    }

    /// Get the generator.
    pub fn generator(&self) -> u64 {
        self.generator
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parameters::DhParameters;

    fn demo_params() -> DhParameters {
        DhParameters::small_demo()
    }

    #[test]
    fn new_exchange() {
        let params = demo_params();
        let dh = DhExchange::new(&params);
        assert_eq!(dh.private_key(), 0);
        assert_eq!(dh.prime(), 23);
        assert_eq!(dh.generator(), 5);
    }

    #[test]
    fn set_private_key() {
        let params = demo_params();
        let mut dh = DhExchange::new(&params);
        dh.set_private_key(6);
        assert_eq!(dh.private_key(), 6);
    }

    #[test]
    fn set_private_key_clamped() {
        let params = demo_params(); // prime = 23
        let mut dh = DhExchange::new(&params);
        dh.set_private_key(100);
        assert_eq!(dh.private_key(), 100 % 22); // 12
    }

    #[test]
    fn set_private_key_zero_becomes_one() {
        let params = demo_params();
        let mut dh = DhExchange::new(&params);
        dh.set_private_key(0);
        assert_eq!(dh.private_key(), 1);
    }

    #[test]
    fn compute_public_key() {
        let params = demo_params(); // p=23, g=5
        let mut dh = DhExchange::new(&params);
        dh.set_private_key(6);
        let pub_key = dh.compute_public_key();
        assert_eq!(pub_key, mod_exp(5, 6, 23));
    }

    #[test]
    fn public_key_cached() {
        let params = demo_params();
        let mut dh = DhExchange::new(&params);
        dh.set_private_key(3);
        dh.compute_public_key();
        assert!(dh.public_key().is_some());
    }

    #[test]
    fn shared_secret_agreement() {
        let params = demo_params();
        let mut alice = DhExchange::new(&params);
        let mut bob = DhExchange::new(&params);

        alice.set_private_key(6);
        bob.set_private_key(15);

        let alice_pub = alice.compute_public_key();
        let bob_pub = bob.compute_public_key();

        let alice_secret = alice.compute_shared_secret(&bob_pub);
        let bob_secret = bob.compute_shared_secret(&alice_pub);

        assert_eq!(alice_secret, bob_secret);
    }

    #[test]
    fn different_keys_different_public() {
        let params = demo_params();
        let mut alice = DhExchange::new(&params);
        let mut bob = DhExchange::new(&params);

        alice.set_private_key(3);
        bob.set_private_key(7);

        let alice_pub = alice.compute_public_key();
        let bob_pub = bob.compute_public_key();

        assert_ne!(alice_pub, bob_pub);
    }

    #[test]
    fn shared_secret_with_medium_params() {
        let params = DhParameters::medium_demo();
        let mut alice = DhExchange::new(&params);
        let mut bob = DhExchange::new(&params);

        alice.set_private_key(12345);
        bob.set_private_key(67890);

        let alice_pub = alice.compute_public_key();
        let bob_pub = bob.compute_public_key();

        let alice_secret = alice.compute_shared_secret(&bob_pub);
        let bob_secret = bob.compute_shared_secret(&alice_pub);

        assert_eq!(alice_secret, bob_secret);
    }

    #[test]
    fn seed_based_key_derivation() {
        let params = demo_params();
        let mut dh1 = DhExchange::new(&params);
        let mut dh2 = DhExchange::new(&params);

        dh1.set_private_key_from_seed(42);
        dh2.set_private_key_from_seed(42);

        assert_eq!(dh1.private_key(), dh2.private_key());
    }

    #[test]
    fn different_seeds_different_keys() {
        let params = demo_params();
        let mut dh1 = DhExchange::new(&params);
        let mut dh2 = DhExchange::new(&params);

        dh1.set_private_key_from_seed(1);
        dh2.set_private_key_from_seed(2);

        assert_ne!(dh1.private_key(), dh2.private_key());
    }

    #[test]
    fn generate_private_key_increments() {
        let params = demo_params();
        let mut dh = DhExchange::new(&params);
        dh.generate_private_key();
        assert!(dh.private_key() > 0);
    }

    #[test]
    fn full_exchange_cycle() {
        let params = DhParameters::medium_demo();

        // Alice
        let mut alice = DhExchange::new(&params);
        alice.set_private_key_from_seed(0xDEAD);
        let alice_pub = alice.compute_public_key();

        // Bob
        let mut bob = DhExchange::new(&params);
        bob.set_private_key_from_seed(0xBEEF);
        let bob_pub = bob.compute_public_key();

        // Shared secrets match
        let s1 = alice.compute_shared_secret(&bob_pub);
        let s2 = bob.compute_shared_secret(&alice_pub);
        assert_eq!(s1, s2);
        assert!(s1 > 0);
    }
}
