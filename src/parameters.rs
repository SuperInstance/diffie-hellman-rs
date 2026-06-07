//! Well-known DH group parameters.

use crate::group::DhGroup;

/// Parameters for a Diffie-Hellman exchange.
#[derive(Debug, Clone)]
pub struct DhParameters {
    group: DhGroup,
    name: &'static str,
    bits: usize,
}

impl DhParameters {
    /// Create parameters from a group.
    pub fn new(group: DhGroup, name: &'static str, bits: usize) -> Self {
        Self { group, name, bits }
    }

    /// Small demo parameters for testing (NOT secure for production).
    ///
    /// p = 23, g = 5
    pub fn small_demo() -> Self {
        Self {
            group: DhGroup::new(23, 5),
            name: "demo-23",
            bits: 5,
        }
    }

    /// Medium demo parameters for testing.
    ///
    /// p = 100003 (prime), g = 2
    pub fn medium_demo() -> Self {
        Self {
            group: DhGroup::new(100003, 2),
            name: "demo-100003",
            bits: 17,
        }
    }

    /// A slightly larger demo group.
    ///
    /// p = 999983 (prime), g = 2
    pub fn large_demo() -> Self {
        Self {
            group: DhGroup::new(999983, 2),
            name: "demo-999983",
            bits: 20,
        }
    }

    /// Get the group.
    pub fn group(&self) -> &DhGroup {
        &self.group
    }

    /// Get the prime modulus.
    pub fn prime(&self) -> u64 {
        self.group.prime
    }

    /// Get the generator.
    pub fn generator(&self) -> u64 {
        self.group.generator
    }

    /// Get the parameter set name.
    pub fn name(&self) -> &str {
        self.name
    }

    /// Get the bit size.
    pub fn bits(&self) -> usize {
        self.bits
    }

    /// Validate parameters: prime should be prime, generator valid.
    pub fn validate(&self) -> bool {
        self.group.validate_generator()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::group::is_prime;

    #[test]
    fn small_demo_params() {
        let p = DhParameters::small_demo();
        assert_eq!(p.prime(), 23);
        assert_eq!(p.generator(), 5);
        assert_eq!(p.name(), "demo-23");
    }

    #[test]
    fn medium_demo_params() {
        let p = DhParameters::medium_demo();
        assert_eq!(p.prime(), 100003);
        assert!(is_prime(p.prime()));
    }

    #[test]
    fn large_demo_params() {
        let p = DhParameters::large_demo();
        assert_eq!(p.prime(), 999983);
        assert!(is_prime(p.prime()));
    }

    #[test]
    fn validate_small_demo() {
        assert!(DhParameters::small_demo().validate());
    }

    #[test]
    fn bits_accessor() {
        assert_eq!(DhParameters::small_demo().bits(), 5);
    }

    #[test]
    fn custom_params() {
        let group = DhGroup::new(11, 2);
        let params = DhParameters::new(group, "custom", 4);
        assert_eq!(params.prime(), 11);
        assert_eq!(params.name(), "custom");
        assert_eq!(params.bits(), 4);
    }

    #[test]
    fn group_accessor() {
        let params = DhParameters::small_demo();
        assert_eq!(params.group().prime(), 23);
    }
}
