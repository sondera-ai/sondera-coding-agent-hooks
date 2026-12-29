//! Runtime dispatch for Rig completion models, agents, and typed extraction.

use std::fmt;

use rig::{DynModel, operation::Completion, providers, schemars::JsonSchema};
use rig_agent::{AgentBuilder, completion::StructuredOutputError, extractor::ExtractorBuilder};
use serde::de::DeserializeOwned;

/// A completion model for a provider selected at runtime.
pub type DynamicCompletionModel = DynModel<Completion>;

/// A constructed LLM provider client.
///
/// Exactly one variant is populated, chosen at runtime by
/// [`Provider::client`](crate::Provider::client). Because the variants wrap
/// distinct Rig client types, use [`Client::completion_model_dyn`] to obtain
/// a uniform completion model.
#[derive(Clone)]
#[non_exhaustive]
pub enum Client {
    /// Anthropic client.
    Anthropic(providers::anthropic::Anthropic),
    /// Azure OpenAI client.
    Azure(providers::openai::OpenAI),
    /// Cohere client.
    Cohere(providers::cohere::Cohere),
    /// DeepSeek client.
    DeepSeek(providers::openai::OpenAI),
    /// Google Gemini client.
    Gemini(providers::gemini::Gemini),
    /// Groq client.
    Groq(providers::openai::OpenAI),
    /// HuggingFace client.
    HuggingFace(providers::openai::OpenAI),
    /// Hyperbolic client.
    Hyperbolic(providers::openai::OpenAI),
    /// Mira client.
    Mira(providers::openai::OpenAI),
    /// Moonshot client.
    Moonshot(providers::openai::OpenAI),
    /// OpenAI client.
    OpenAI(providers::openai::OpenAI),
    /// OpenRouter client.
    OpenRouter(providers::openai::OpenAI),
    /// Ollama client (local models).
    Ollama(providers::ollama::Ollama),
    /// Perplexity client.
    Perplexity(providers::openai::OpenAI),
    /// TogetherAI client.
    Together(providers::openai::OpenAI),
    /// Google Cloud Vertex AI client.
    VertexAi(rig_vertexai::VertexAi),
    /// xAI client.
    Xai(providers::openai::OpenAI),
}

impl Client {
    /// Build a completion model for the selected provider.
    pub fn completion_model_dyn(&self, model: &str) -> DynamicCompletionModel {
        match self {
            // Keep the native /api/chat and /v2/chat endpoints. Rig's default
            // completion method now uses OpenAI-compatible endpoints for both.
            Self::Ollama(client) => client.native_completion(model).erase(),
            Self::Cohere(client) => client.native_completion(model).erase(),
            Self::Anthropic(client) => client.completion(model).erase(),
            Self::Gemini(client) => client.completion(model).erase(),
            Self::VertexAi(client) => client.completion(model).erase(),
            Self::Azure(client)
            | Self::DeepSeek(client)
            | Self::Groq(client)
            | Self::HuggingFace(client)
            | Self::Hyperbolic(client)
            | Self::Mira(client)
            | Self::Moonshot(client)
            | Self::OpenAI(client)
            | Self::OpenRouter(client)
            | Self::Perplexity(client)
            | Self::Together(client)
            | Self::Xai(client) => client.completion(model).erase(),
        }
    }

    /// Build an agent for the selected provider and model.
    pub fn agent(&self, model: &str) -> AgentBuilder {
        AgentBuilder::new(self.completion_model_dyn(model))
    }

    /// Extract a value matching `T`'s schema using Rig's structured output tool.
    ///
    /// # Errors
    ///
    /// Returns the provider or decoding error if extraction fails.
    pub async fn extract<T>(
        &self,
        model: &str,
        temperature: f32,
        preamble: &str,
        prompt: impl Into<String>,
    ) -> Result<T, Box<StructuredOutputError>>
    where
        T: JsonSchema + DeserializeOwned + Send + Sync + 'static,
    {
        let agent = self.agent(model).temperature(f64::from(temperature));
        let extractor = ExtractorBuilder::<T>::from_agent_builder(agent)
            .append_preamble(preamble)
            .build();
        Ok(extractor.extract(prompt.into()).await?.output)
    }
}

impl fmt::Debug for Client {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Only print the provider variant. The client holds credentials.
        macro_rules! variant_name {
            ($($variant:ident),* $(,)?) => {
                match self { $( Client::$variant(_) => stringify!($variant), )* }
            };
        }
        let variant = variant_name!(
            Anthropic,
            Azure,
            Cohere,
            DeepSeek,
            Gemini,
            Groq,
            HuggingFace,
            Hyperbolic,
            Mira,
            Moonshot,
            OpenAI,
            OpenRouter,
            Ollama,
            Perplexity,
            Together,
            VertexAi,
            Xai,
        );
        f.debug_tuple("Client").field(&variant).finish()
    }
}
