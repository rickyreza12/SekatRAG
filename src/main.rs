use std::{env, net::SocketAddr, sync::Arc};

use regex::Regex;
use sekatrag::{connect, router, AppState};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "warn".into()),
        )
        .init();

    let secret = env::var("SEKATRAG_JWT_SECRET")
        .map_err(|_| "SEKATRAG_JWT_SECRET must be set to a unique secret of at least 32 bytes")?;
    if secret.len() < 32 {
        return Err("SEKATRAG_JWT_SECRET must be at least 32 bytes".into());
    }

    let database_url = env::var("DATABASE_URL").unwrap_or_else(|_| "sqlite://sekat.db".into());
    let pool = connect(&database_url).await?;
    let redaction = env::var("SEKATRAG_REDACT_EMAIL")
        .map(|value| !value.eq_ignore_ascii_case("false"))
        .unwrap_or(true);
    let configured_patterns: Vec<String> = match env::var("SEKATRAG_REDACT_PATTERNS") {
        Ok(value) => serde_json::from_str(&value)?,
        Err(env::VarError::NotPresent) => Vec::new(),
        Err(error) => return Err(error.into()),
    };
    if configured_patterns.len() > 16 || configured_patterns.iter().any(|p| p.len() > 256) {
        return Err("SEKATRAG_REDACT_PATTERNS allows at most 16 patterns of 256 bytes".into());
    }
    let regexes: Vec<Regex> = configured_patterns
        .iter()
        .map(|pattern| Regex::new(pattern))
        .collect::<Result<_, _>>()?;
    let state = Arc::new(
        AppState::new(pool, secret.into_bytes(), redaction).with_redaction_patterns(regexes),
    );
    let addr: SocketAddr = env::var("SEKATRAG_BIND")
        .unwrap_or_else(|_| "127.0.0.1:3000".into())
        .parse()?;
    let listener = tokio::net::TcpListener::bind(addr).await?;
    tracing::info!(%addr, "SekatRAG listening");
    axum::serve(listener, router(state)).await?;
    Ok(())
}
