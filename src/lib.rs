//! # diffie-hellman-rs
//!
//! Diffie-Hellman key exchange over finite fields, implemented in pure Rust
//! with no external dependencies.
//!
//! ## Quick Start
//!
//! ```
//! use diffie_hellman_rs::{DhParameters, DhExchange};
//!
//! // Use a well-known group (small, for demonstration)
//! let params = DhParameters::small_demo();
//!
//! // Alice generates her key pair
//! let mut alice = DhExchange::new(&params);
//! alice.generate_private_key();
//! let alice_public = alice.compute_public_key();
//!
//! // Bob generates his key pair
//! let mut bob = DhExchange::new(&params);
//! bob.generate_private_key();
//! let bob_public = bob.compute_public_key();
//!
//! // They exchange public keys and compute the shared secret
//! let alice_secret = alice.compute_shared_secret(&bob_public);
//! let bob_secret = bob.compute_shared_secret(&alice_public);
//!
//! assert_eq!(alice_secret, bob_secret);
//! ```

pub mod exchange;
pub mod group;
pub mod parameters;
pub mod secret;
pub mod verify;

pub use exchange::DhExchange;
pub use group::DhGroup;
pub use parameters::DhParameters;
pub use secret::SharedSecret;
pub use verify::verify_parameters;
