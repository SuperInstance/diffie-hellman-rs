//! Finite field group operations for Diffie-Hellman.
//!
//! Provides modular exponentiation and group parameter generation.

/// A multiplicative group Z*_p with generator g.
#[derive(Debug, Clone)]
pub struct DhGroup {
    /// Prime modulus p.
    pub prime: u64,
    /// Generator g.
    pub generator: u64,
}

impl DhGroup {
    /// Create a new DH group with the given prime and generator.
    pub fn new(prime: u64, generator: u64) -> Self {
        Self { prime, generator }
    }

    /// Compute g^x mod p using square-and-multiply.
    pub fn mod_exp(&self, base: u64, exponent: u64) -> u64 {
        mod_exp(base, exponent, self.prime)
    }

    /// Compute the generator raised to a power: g^x mod p.
    pub fn generator_pow(&self, exponent: u64) -> u64 {
        self.mod_exp(self.generator, exponent)
    }

    /// Validate that the generator is in the group (1 < g < p).
    pub fn validate_generator(&self) -> bool {
        self.generator > 1 && self.generator < self.prime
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

/// Modular exponentiation: base^exp mod modulus using square-and-multiply.
///
/// Uses u128 intermediate results to avoid overflow.
pub fn mod_exp(base: u64, exp: u64, modulus: u64) -> u64 {
    if modulus == 1 {
        return 0;
    }
    let mut result: u128 = 1;
    let mut base: u128 = (base as u128) % (modulus as u128);
    let modulus = modulus as u128;
    let mut exp = exp;

    while exp > 0 {
        if exp % 2 == 1 {
            result = (result * base) % modulus;
        }
        exp >>= 1;
        base = (base * base) % modulus;
    }

    result as u64
}

/// Simple primality test using trial division.
///
/// Suitable for small primes (up to ~2^32). For larger primes,
/// use Miller-Rabin in production code.
pub fn is_prime(n: u64) -> bool {
    if n < 2 {
        return false;
    }
    if n < 4 {
        return true;
    }
    if n.is_multiple_of(2) || n.is_multiple_of(3) {
        return false;
    }
    let mut i = 5u64;
    while i * i <= n {
        if n.is_multiple_of(i) || n.is_multiple_of(i + 2) {
            return false;
        }
        i += 6;
    }
    true
}

/// Find the next prime >= n.
pub fn next_prime(mut n: u64) -> u64 {
    if n <= 2 {
        return 2;
    }
    if n.is_multiple_of(2) {
        n += 1;
    }
    while !is_prime(n) {
        n += 2;
    }
    n
}

/// Find a generator for Z*_p.
///
/// For a safe prime p = 2q + 1, the generator can be found by testing
/// small candidates. This is a simplified version that finds any generator.
pub fn find_generator(prime: u64) -> u64 {
    if prime == 2 {
        return 1;
    }
    // For safe primes, try small candidates
    for g in 2..prime {
        // Check g^((prime-1)/2) != 1 (mod p) and g^(prime-1) == 1 (mod p)
        let order = prime - 1;
        if mod_exp(g, order, prime) == 1 && mod_exp(g, order / 2, prime) != 1 {
            return g;
        }
    }
    2 // fallback
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mod_exp_simple() {
        assert_eq!(mod_exp(2, 10, 1000), 24);
    }

    #[test]
    fn mod_exp_identity() {
        assert_eq!(mod_exp(5, 0, 7), 1);
    }

    #[test]
    fn mod_exp_base_zero() {
        assert_eq!(mod_exp(0, 5, 7), 0);
    }

    #[test]
    fn mod_exp_large() {
        // 2^10 = 1024, 1024 % 13 = 1024 - 78*13 = 1024 - 1014 = 10
        assert_eq!(mod_exp(2, 10, 13), 10);
    }

    #[test]
    fn mod_exp_fermat() {
        // Fermat's little theorem: a^(p-1) ≡ 1 (mod p) for prime p
        assert_eq!(mod_exp(3, 10, 11), 1);
    }

    #[test]
    fn is_prime_small() {
        assert!(is_prime(2));
        assert!(is_prime(3));
        assert!(is_prime(5));
        assert!(is_prime(7));
        assert!(is_prime(11));
        assert!(!is_prime(4));
        assert!(!is_prime(9));
        assert!(!is_prime(15));
    }

    #[test]
    fn is_prime_edge_cases() {
        assert!(!is_prime(0));
        assert!(!is_prime(1));
        assert!(is_prime(2));
    }

    #[test]
    fn next_prime_from_2() {
        assert_eq!(next_prime(2), 2);
    }

    #[test]
    fn next_prime_from_4() {
        assert_eq!(next_prime(4), 5);
    }

    #[test]
    fn next_prime_from_10() {
        assert_eq!(next_prime(10), 11);
    }

    #[test]
    fn find_generator_works() {
        let p = 23u64; // safe prime: 23 = 2*11 + 1
        let g = find_generator(p);
        assert!(g > 1);
        assert!(g < p);
        // g should be a generator: g^(p-1) ≡ 1 (mod p)
        assert_eq!(mod_exp(g, p - 1, p), 1);
    }

    #[test]
    fn dh_group_creation() {
        let group = DhGroup::new(23, 5);
        assert_eq!(group.prime(), 23);
        assert_eq!(group.generator(), 5);
    }

    #[test]
    fn dh_group_generator_pow() {
        let group = DhGroup::new(23, 5);
        assert_eq!(group.generator_pow(1), 5);
    }

    #[test]
    fn validate_generator_valid() {
        let group = DhGroup::new(23, 5);
        assert!(group.validate_generator());
    }

    #[test]
    fn validate_generator_invalid() {
        let group = DhGroup::new(23, 1);
        assert!(!group.validate_generator());
    }

    #[test]
    fn mod_exp_modulus_one() {
        assert_eq!(mod_exp(5, 3, 1), 0);
    }
}
