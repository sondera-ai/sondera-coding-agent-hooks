//! Errors from provider construction and structured extraction.

use rig_agent::completion::{PromptError, StructuredOutputError};
use thiserror::Error;

/// Errors that can occur while constructing a [`Client`](crate::Client) from a
/// [`Provider`](crate::Provider).
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum ProviderError {
    /// A provider name supplied at runtime did not match any known provider.
    #[error("unknown provider: {0}")]
    UnknownProvider(String),

    /// The credential cannot be represented as an HTTP header value.
    #[error("invalid API key format for `{provider}`")]
    InvalidApiKey {
        /// Canonical name of the provider that uses this credential.
        provider: &'static str,
    },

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

/// A structured extraction failure safe to include in guardrail logs.
///
/// Rig errors can quote model output or retain chat history. Keep only the
/// category so neither formatting nor the error source chain exposes content.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum ExtractionError {
    /// The model request failed before producing a usable response.
    #[error("model request failed")]
    RequestFailed,
    /// The response did not satisfy the requested schema.
    #[error("model output did not match the expected schema")]
    SchemaMismatch,
    /// The structured response could not be decoded into the requested type.
    #[error("failed to deserialize model output")]
    Deserialization,
    /// The model supplied no structured result.
    #[error("model returned no structured output")]
    EmptyResponse,
}

impl From<StructuredOutputError> for ExtractionError {
    fn from(error: StructuredOutputError) -> Self {
        match error {
            StructuredOutputError::Prompt(PromptError::OutputSchemaMismatch { .. }) => {
                Self::SchemaMismatch
            }
            StructuredOutputError::Prompt(_) => Self::RequestFailed,
            StructuredOutputError::Deserialization { .. } => Self::Deserialization,
            StructuredOutputError::EmptyResponse => Self::EmptyResponse,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn schema_mismatch_does_not_expose_model_output() {
        let secret = "synthetic-private-content";
        let raw = StructuredOutputError::Prompt(PromptError::OutputSchemaMismatch {
            output: secret.into(),
            output_tool: None,
            problems: Vec::new(),
            chat_history: Vec::new(),
        });
        let error = ExtractionError::from(raw);
        assert!(matches!(error, ExtractionError::SchemaMismatch));
        assert!(!error.to_string().contains(secret));
        assert!(!format!("{error:?}").contains(secret));
        assert!(std::error::Error::source(&error).is_none());
    }
}
