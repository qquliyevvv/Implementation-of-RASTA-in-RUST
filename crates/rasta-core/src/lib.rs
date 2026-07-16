#![no_std]
#![deny(unsafe_code)]

//! Safe, constant-memory implementation of the RaSTA protocol layers.

#[cfg(test)]
extern crate std;

/// Application-facing service interface and notifications.
pub mod application;
/// Allocation-free protocol state, wire formats, and safety mechanisms.
pub mod core;

#[cfg(test)]
mod tests;
