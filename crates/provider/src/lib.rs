//! Runtime-configurable, multi-provider LLM client abstraction.
//!
//! Sondera applications need to talk to chat-completion models, but the concrete
//! provider (OpenAI, Anthropic, a local Ollama server, …) is a deployment
//! choice that should be made at runtime from configuration — not fixed at
//! compile time. This crate provides that seam:
//!
//! - [`Provider`] is a registry of every supported provider. It parses from a
//!   configuration string ([`std::str::FromStr`]), enumerates via
//!   [`Provider::ALL`], and constructs a live client with [`Provider::client`]
//!   from a [`ClientConfig`].
//! - [`Client`] is a provider-agnostic enum wrapping the selected provider's
//!   Rig client. It builds agents and extracts typed results for the
//!   selected provider without requiring callers to depend on Rig.
//!
//! ```
//! use sondera_provider::{ClientConfig, Provider};
//!
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! // Provider and endpoint come from configuration at runtime.
//! let provider: Provider = "ollama".parse()?;
//! let client = provider.client(&ClientConfig::new("").base_url("http://localhost:11434"))?;
//!
//! let _agent = client
//!     .agent("gpt-oss-safeguard:20b")
//!     .preamble("You are a helpful assistant.")
//!     .build();
//! # Ok(())
//! # }
//! ```

mod client;
mod error;
mod provider;
mod secret;

pub use client::{Client, DynamicCompletionModel};
pub use error::{ExtractionError, ProviderError};
pub use provider::{ClientConfig, Provider};
pub use secret::Secret;
