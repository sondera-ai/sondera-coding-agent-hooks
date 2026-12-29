//! Error type for provider client construction.

use thiserror::Error;

/// Errors that can occur while constructing a [`Client`](crate::Client) from a
/// [`Provider`](crate::Provider).
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum ProviderError {
    /// A provider name supplied at runtime did not match any known provider.
    #[error("unknown provider: {0}")]
    UnknownProvider(String),

    /// The selected provider requires a base URL that was not supplied.
    #[error("provider `{provider}` requires a base URL to be configured")]
    MissingBaseUrl {
        /// Canonical name of the provider that needs a base URL.
        provider: &'static str,
    },

    /// The Vertex AI client could not be constructed.
    ///
    /// This can happen when no Google Cloud project is configured or
    /// Application Default Credentials cannot be resolved on the host.
    #[error("failed to build `vertexai` client: {source}")]
    VertexClientBuild {
        /// The underlying `rig-vertexai` failure.
        #[source]
        source: rig_vertexai::client::VertexAiClientError,
    },
}
