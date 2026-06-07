//! Shared secret representation and utilities.

/// A computed shared secret from a Diffie-Hellman exchange.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SharedSecret {
    /// The raw shared secret value.
    pub value: u64,
    /// The prime modulus used.
    pub prime: u64,
}

impl SharedSecret {
    /// Create a new shared secret.
    pub fn new(value: u64, prime: u64) -> Self {
        Self { value, prime }
    }

    /// Get the raw value.
    pub fn value(&self) -> u64 {
        self.value
    }

    /// Get the prime modulus.
    pub fn prime(&self) -> u64 {
        self.prime
    }

    /// Check if the shared secret is non-trivial (not 0 or 1).
    pub fn is_nontrivial(&self) -> bool {
        self.value > 1
    }

    /// Derive a byte representation of the shared secret.
    pub fn to_bytes(&self) -> [u8; 8] {
        self.value.to_be_bytes()
    }

    /// XOR-combine with another shared secret for additional hardening.
    pub fn xor(&self, other: &SharedSecret) -> SharedSecret {
        SharedSecret {
            value: self.value ^ other.value,
            prime: self.prime,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn new_shared_secret() {
        let ss = SharedSecret::new(42, 23);
        assert_eq!(ss.value(), 42);
        assert_eq!(ss.prime(), 23);
    }

    #[test]
    fn is_nontrivial() {
        assert!(SharedSecret::new(5, 23).is_nontrivial());
        assert!(!SharedSecret::new(1, 23).is_nontrivial());
        assert!(!SharedSecret::new(0, 23).is_nontrivial());
    }

    #[test]
    fn to_bytes() {
        let ss = SharedSecret::new(1, 23);
        assert_eq!(ss.to_bytes(), 1u64.to_be_bytes());
    }

    #[test]
    fn xor_combine() {
        let a = SharedSecret::new(0b1010, 23);
        let b = SharedSecret::new(0b1100, 23);
        let c = a.xor(&b);
        assert_eq!(c.value(), 0b0110);
    }

    #[test]
    fn equality() {
        let a = SharedSecret::new(42, 23);
        let b = SharedSecret::new(42, 23);
        assert_eq!(a, b);
    }

    #[test]
    fn inequality() {
        let a = SharedSecret::new(42, 23);
        let b = SharedSecret::new(43, 23);
        assert_ne!(a, b);
    }
}
