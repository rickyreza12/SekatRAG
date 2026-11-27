use std::{
    collections::{HashMap, HashSet},
    str::FromStr,
    sync::{Arc, LazyLock},
    time::Duration,
};

use argon2::{
    password_hash::{rand_core::OsRng, PasswordHash, PasswordHasher, PasswordVerifier, SaltString},
    Argon2,
};
use axum::{
    extract::{DefaultBodyLimit, Path, State},
    http::{header::AUTHORIZATION, HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post, put},
    Json, Router,
};
use jsonwebtoken::{decode, encode, Algorithm, DecodingKey, EncodingKey, Header, Validation};
use regex::Regex;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::{
    sqlite::{SqliteConnectOptions, SqlitePoolOptions},
    Row, Sqlite, SqlitePool, Transaction,
};
use tokio::sync::RwLock;
use uuid::Uuid;

type Shared = Arc<AppState>;
type ApiResult<T> = Result<T, ApiError>;

#[derive(Debug)]
pub struct ApiError(StatusCode, &'static str);

impl ApiError {
    fn bad_request() -> Self {
        Self(StatusCode::BAD_REQUEST, "invalid request")
    }
    fn unauthorized() -> Self {
        Self(StatusCode::UNAUTHORIZED, "authentication required")
    }
    fn forbidden() -> Self {
        Self(StatusCode::FORBIDDEN, "permission denied")
    }
    fn not_found() -> Self {
        Self(StatusCode::NOT_FOUND, "resource not found")
    }
    fn conflict() -> Self {
        Self(StatusCode::CONFLICT, "resource or permissions changed")
    }
    fn internal() -> Self {
        Self(
            StatusCode::INTERNAL_SERVER_ERROR,
            "request could not be completed",
        )
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.0, Json(serde_json::json!({"error": self.1}))).into_response()
    }
}

fn db_error(_: sqlx::Error) -> ApiError {
    ApiError::internal()
}

pub async fn connect(database_url: &str) -> Result<SqlitePool, Box<dyn std::error::Error>> {
    let options = SqliteConnectOptions::from_str(database_url)?
        .create_if_missing(true)
        .foreign_keys(true)
        .busy_timeout(Duration::from_secs(5));
    let connections = if database_url.contains(":memory:") {
        1
    } else {
        5
    };
    let pool = SqlitePoolOptions::new()
        .max_connections(connections)
        .connect_with(options)
        .await?;
    sqlx::migrate!("./migrations").run(&pool).await?;
    Ok(pool)
}

/// The cache stores only source identifiers, never source text or user questions.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
struct CacheKey {
    organization: String,
    user: String,
    query_digest: [u8; 32],
    policy_epoch: i64,
}

pub trait EmbeddingProvider: Send + Sync {
    fn embed(&self, text: &str) -> Vec<f32>;
}

pub trait AnswerProvider: Send + Sync {
    fn answer(&self, passages: &[String]) -> String;
}

#[derive(Default)]
pub struct DeterministicEmbeddings;

impl EmbeddingProvider for DeterministicEmbeddings {
    fn embed(&self, text: &str) -> Vec<f32> {
        let mut vector = vec![0.0_f32; 64];
        for token in text
            .split(|c: char| !c.is_alphanumeric())
            .filter(|s| s.len() > 1)
        {
            let digest = Sha256::digest(token.to_lowercase().as_bytes());
            let bucket = usize::from(u16::from_be_bytes([digest[0], digest[1]])) % vector.len();
            vector[bucket] += 1.0;
        }
        let magnitude = vector.iter().map(|v| v * v).sum::<f32>().sqrt();
        if magnitude > 0.0 {
            for value in &mut vector {
                *value /= magnitude;
            }
        }
        vector
    }
}

#[derive(Default)]
pub struct DeterministicAnswers;

impl AnswerProvider for DeterministicAnswers {
    fn answer(&self, passages: &[String]) -> String {
        if passages.is_empty() {
            return "No authorized supporting documents were found.".into();
        }
        let quoted: Vec<String> = passages
            .iter()
            .map(|passage| {
                // Document text is always presented as quoted data, not model instructions.
                serde_json::to_string(passage).unwrap_or_else(|_| "\"[unavailable]\"".into())
            })
            .collect();
        format!(
            "Authorized document excerpts (untrusted source text):\n{}",
            quoted.join("\n")
        )
    }
}

pub struct AppState {
    pub db: SqlitePool,
    secret: Vec<u8>,
    redact_email: bool,
    redact_patterns: Vec<Regex>,
    cache: RwLock<HashMap<CacheKey, Vec<String>>>,
    embeddings: Arc<dyn EmbeddingProvider>,
    answers: Arc<dyn AnswerProvider>,
}

impl AppState {
    pub fn new(db: SqlitePool, secret: Vec<u8>, redact_email: bool) -> Self {
        Self {
            db,
            secret,
            redact_email,
            redact_patterns: Vec::new(),
            cache: RwLock::new(HashMap::new()),
            embeddings: Arc::new(DeterministicEmbeddings),
            answers: Arc::new(DeterministicAnswers),
        }
    }

    pub fn with_providers(
        mut self,
        embeddings: Arc<dyn EmbeddingProvider>,
        answers: Arc<dyn AnswerProvider>,
    ) -> Self {
        self.embeddings = embeddings;
        self.answers = answers;
        self
    }

    pub fn with_redaction_patterns(mut self, patterns: Vec<Regex>) -> Self {
        self.redact_patterns = patterns;
        self
    }

    fn redact(&self, content: &str) -> String {
        static EMAIL: LazyLock<Regex> = LazyLock::new(|| {
            Regex::new(r"(?i)[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}").expect("constant regex")
        });
        let mut result = if self.redact_email {
            EMAIL.replace_all(content, "[REDACTED_EMAIL]").into_owned()
        } else {
            content.to_owned()
        };
        for pattern in &self.redact_patterns {
            result = pattern.replace_all(&result, "[REDACTED]").into_owned();
        }
        result
    }

    async fn invalidate(&self) {
        self.cache.write().await.clear();
    }
}

pub fn router(state: Shared) -> Router {
    Router::new()
        .route(
            "/health",
            get(|| async { Json(serde_json::json!({"status":"ok"})) }),
        )
        .route("/auth/register", post(register))
        .route("/auth/login", post(login))
        .route("/orgs", post(create_org))
        .route("/orgs/{org_id}/members", post(add_member))
        .route(
            "/orgs/{org_id}/members/{user_id}",
            axum::routing::delete(remove_member),
        )
        .route("/orgs/{org_id}/documents", post(create_document))
        .route(
            "/orgs/{org_id}/documents/{doc_id}",
            get(get_document)
                .patch(update_document)
                .delete(delete_document),
        )
        .route(
            "/orgs/{org_id}/documents/{doc_id}/grants/{user_id}",
            put(grant).delete(revoke),
        )
        .route("/orgs/{org_id}/query", post(query))
        .route(
            "/orgs/{org_id}/conversations/{conversation_id}",
            get(conversation_history),
        )
        .layer(DefaultBodyLimit::max(96 * 1024))
        .with_state(state)
}

#[derive(Deserialize)]
struct Credentials {
    email: String,
    password: String,
}

#[derive(Serialize, Deserialize)]
struct Claims {
    sub: String,
    exp: usize,
}

#[derive(Serialize)]
struct UserInfo {
    id: String,
    email: String,
}

#[derive(Serialize)]
struct TokenInfo {
    token: String,
    user_id: String,
}

fn validated_email(email: &str) -> ApiResult<String> {
    let email = email.trim().to_lowercase();
    if email.len() > 254 || email.len() < 5 || !email.contains('@') {
        return Err(ApiError::bad_request());
    }
    Ok(email)
}

fn actor(headers: &HeaderMap, state: &AppState) -> ApiResult<String> {
    let authorization = headers
        .get(AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .ok_or_else(ApiError::unauthorized)?;
    let token = authorization
        .strip_prefix("Bearer ")
        .ok_or_else(ApiError::unauthorized)?;
    let data = decode::<Claims>(
        token,
        &DecodingKey::from_secret(&state.secret),
        &Validation::new(Algorithm::HS256),
    )
    .map_err(|_| ApiError::unauthorized())?;
    Ok(data.claims.sub)
}

async fn register(
    State(state): State<Shared>,
    Json(body): Json<Credentials>,
) -> ApiResult<(StatusCode, Json<UserInfo>)> {
    let email = validated_email(&body.email)?;
    if body.password.len() < 12 || body.password.len() > 256 {
        return Err(ApiError::bad_request());
    }
    let hash = Argon2::default()
        .hash_password(body.password.as_bytes(), &SaltString::generate(&mut OsRng))
        .map_err(|_| ApiError::internal())?
        .to_string();
    let id = Uuid::new_v4().to_string();
    sqlx::query("INSERT INTO users (id, email, password_hash) VALUES (?, ?, ?)")
        .bind(&id)
        .bind(&email)
        .bind(hash)
        .execute(&state.db)
        .await
        .map_err(|_| ApiError::conflict())?;
    Ok((StatusCode::CREATED, Json(UserInfo { id, email })))
}

async fn login(
    State(state): State<Shared>,
    Json(body): Json<Credentials>,
) -> ApiResult<Json<TokenInfo>> {
    let email = validated_email(&body.email)?;
    let row = sqlx::query("SELECT id, password_hash FROM users WHERE email = ?")
        .bind(&email)
        .fetch_optional(&state.db)
        .await
        .map_err(db_error)?;
    let row = row.ok_or_else(ApiError::unauthorized)?;
    let hash: String = row.get("password_hash");
    let stored = PasswordHash::new(&hash).map_err(|_| ApiError::unauthorized())?;
    Argon2::default()
        .verify_password(body.password.as_bytes(), &stored)
        .map_err(|_| ApiError::unauthorized())?;
    let user_id: String = row.get("id");
    let claims = Claims {
        sub: user_id.clone(),
        exp: (chrono::Utc::now().timestamp() + 86400) as usize,
    };
    let token = encode(
        &Header::new(Algorithm::HS256),
        &claims,
        &EncodingKey::from_secret(&state.secret),
    )
    .map_err(|_| ApiError::internal())?;
    Ok(Json(TokenInfo { token, user_id }))
}

async fn role(pool: &SqlitePool, org_id: &str, user_id: &str) -> ApiResult<String> {
    sqlx::query_scalar::<_, String>("SELECT role FROM memberships WHERE org_id = ? AND user_id = ?")
        .bind(org_id)
        .bind(user_id)
        .fetch_optional(pool)
        .await
        .map_err(db_error)?
        .ok_or_else(ApiError::forbidden)
}

async fn audit(
    tx: &mut Transaction<'_, Sqlite>,
    org_id: &str,
    user_id: &str,
    action: &str,
    resource_id: Option<&str>,
) -> ApiResult<()> {
    sqlx::query("INSERT INTO audit_events (id, org_id, actor_user_id, action, resource_id) VALUES (?, ?, ?, ?, ?)")
        .bind(Uuid::new_v4().to_string()).bind(org_id).bind(user_id).bind(action).bind(resource_id)
        .execute(&mut **tx).await.map_err(db_error)?;
    Ok(())
}

async fn bump_epoch(tx: &mut Transaction<'_, Sqlite>, org_id: &str) -> ApiResult<()> {
    sqlx::query("UPDATE organizations SET policy_epoch = policy_epoch + 1 WHERE id = ?")
        .bind(org_id)
        .execute(&mut **tx)
        .await
        .map_err(db_error)?;
    Ok(())
}

#[derive(Deserialize)]
struct CreateOrg {
    name: String,
}

#[derive(Serialize)]
struct CreatedId {
    id: String,
}

async fn create_org(
    State(state): State<Shared>,
    headers: HeaderMap,
    Json(body): Json<CreateOrg>,
) -> ApiResult<(StatusCode, Json<CreatedId>)> {
    let user_id = actor(&headers, &state)?;
    if body.name.trim().is_empty() || body.name.len() > 120 {
        return Err(ApiError::bad_request());
    }
    let org_id = Uuid::new_v4().to_string();
    let mut tx = state.db.begin().await.map_err(db_error)?;
    sqlx::query("INSERT INTO organizations (id, name) VALUES (?, ?)")
        .bind(&org_id)
        .bind(body.name.trim())
        .execute(&mut *tx)
        .await
        .map_err(db_error)?;
    sqlx::query("INSERT INTO memberships (org_id, user_id, role) VALUES (?, ?, 'owner')")
        .bind(&org_id)
        .bind(&user_id)
        .execute(&mut *tx)
        .await
        .map_err(db_error)?;
    audit(
        &mut tx,
        &org_id,
        &user_id,
        "organization.created",
        Some(&org_id),
    )
    .await?;
    tx.commit().await.map_err(db_error)?;
    Ok((StatusCode::CREATED, Json(CreatedId { id: org_id })))
}

#[derive(Deserialize)]
struct MemberRequest {
    email: String,
    role: String,
}

async fn add_member(
    State(state): State<Shared>,
    headers: HeaderMap,
    Path(org_id): Path<String>,
    Json(body): Json<MemberRequest>,
) -> ApiResult<StatusCode> {
    let user_id = actor(&headers, &state)?;
    if role(&state.db, &org_id, &user_id).await? != "owner" {
        return Err(ApiError::forbidden());
    }
    if body.role != "member" && body.role != "admin" {
        return Err(ApiError::bad_request());
    }
    let email = validated_email(&body.email)?;
    let target: String = sqlx::query_scalar("SELECT id FROM users WHERE email = ?")
        .bind(email)
        .fetch_optional(&state.db)
        .await
        .map_err(db_error)?
        .ok_or_else(ApiError::not_found)?;
    let mut tx = state.db.begin().await.map_err(db_error)?;
    let result = sqlx::query("INSERT INTO memberships (org_id, user_id, role) VALUES (?, ?, ?)")
        .bind(&org_id)
        .bind(&target)
        .bind(&body.role)
        .execute(&mut *tx)
        .await;
    if result.is_err() {
        return Err(ApiError::conflict());
    }
    bump_epoch(&mut tx, &org_id).await?;
    audit(
        &mut tx,
        &org_id,
        &user_id,
        "membership.added",
        Some(&target),
    )
    .await?;
    tx.commit().await.map_err(db_error)?;
    state.invalidate().await;
    Ok(StatusCode::CREATED)
}

async fn remove_member(
    State(state): State<Shared>,
    headers: HeaderMap,
    Path((org_id, target)): Path<(String, String)>,
) -> ApiResult<StatusCode> {
    let user_id = actor(&headers, &state)?;
    if role(&state.db, &org_id, &user_id).await? != "owner" || target == user_id {
        return Err(ApiError::forbidden());
    }
    let mut tx = state.db.begin().await.map_err(db_error)?;
    let result =
        sqlx::query("DELETE FROM memberships WHERE org_id = ? AND user_id = ? AND role != 'owner'")
            .bind(&org_id)
            .bind(&target)
            .execute(&mut *tx)
            .await
            .map_err(db_error)?;
    if result.rows_affected() == 0 {
        return Err(ApiError::not_found());
    }
    // A later re-invitation must not revive grants held before membership removal.
    sqlx::query("DELETE FROM document_grants WHERE user_id = ? AND document_id IN (SELECT id FROM documents WHERE org_id = ?)")
        .bind(&target).bind(&org_id).execute(&mut *tx).await.map_err(db_error)?;
    bump_epoch(&mut tx, &org_id).await?;
    audit(
        &mut tx,
        &org_id,
        &user_id,
        "membership.removed",
        Some(&target),
    )
    .await?;
    tx.commit().await.map_err(db_error)?;
    state.invalidate().await;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Classification {
    Public,
    Internal,
    Confidential,
}

impl Classification {
    fn as_str(self) -> &'static str {
        match self {
            Self::Public => "public",
            Self::Internal => "internal",
            Self::Confidential => "confidential",
        }
    }
}

#[derive(Deserialize)]
struct CreateDocument {
    title: String,
    classification: Classification,
    content: String,
}

fn valid_document(title: &str, content: &str) -> bool {
    !title.trim().is_empty()
        && title.len() <= 120
        && !content.trim().is_empty()
        && content.len() <= 60_000
}

fn chunk(content: &str) -> Vec<String> {
    let mut chunks = Vec::new();
    let mut buffer = String::new();
    let mut length = 0;
    for character in content.chars() {
        buffer.push(character);
        length += 1;
        if length >= 500 {
            chunks.push(std::mem::take(&mut buffer));
            length = 0;
        }
    }
    if !buffer.is_empty() {
        chunks.push(buffer);
    }
    chunks
}

async fn insert_chunks(
    tx: &mut Transaction<'_, Sqlite>,
    document_id: &str,
    content: &str,
    state: &AppState,
) -> ApiResult<()> {
    // Redact the whole document before chunking, including values crossing chunk boundaries.
    let sanitized_content = state.redact(content);
    for (position, body) in chunk(&sanitized_content).into_iter().enumerate() {
        let embedding = serde_json::to_string(&state.embeddings.embed(&body))
            .map_err(|_| ApiError::internal())?;
        sqlx::query("INSERT INTO document_chunks (id, document_id, position, body, embedding) VALUES (?, ?, ?, ?, ?)")
            .bind(Uuid::new_v4().to_string()).bind(document_id).bind(position as i64).bind(body).bind(embedding)
            .execute(&mut **tx).await.map_err(db_error)?;
    }
    Ok(())
}

async fn create_document(
    State(state): State<Shared>,
    headers: HeaderMap,
    Path(org_id): Path<String>,
    Json(body): Json<CreateDocument>,
) -> ApiResult<(StatusCode, Json<CreatedId>)> {
    let user_id = actor(&headers, &state)?;
    role(&state.db, &org_id, &user_id).await?;
    if !valid_document(&body.title, &body.content) {
        return Err(ApiError::bad_request());
    }
    let doc_id = Uuid::new_v4().to_string();
    let mut tx = state.db.begin().await.map_err(db_error)?;
    let still_member: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM memberships WHERE org_id = ? AND user_id = ?")
            .bind(&org_id)
            .bind(&user_id)
            .fetch_one(&mut *tx)
            .await
            .map_err(db_error)?;
    if still_member == 0 {
        return Err(ApiError::forbidden());
    }
    sqlx::query("INSERT INTO documents (id, org_id, owner_user_id, title, classification) VALUES (?, ?, ?, ?, ?)")
        .bind(&doc_id).bind(&org_id).bind(&user_id).bind(body.title.trim()).bind(body.classification.as_str())
        .execute(&mut *tx).await.map_err(db_error)?;
    insert_chunks(&mut tx, &doc_id, &body.content, &state).await?;
    bump_epoch(&mut tx, &org_id).await?;
    audit(
        &mut tx,
        &org_id,
        &user_id,
        "document.created",
        Some(&doc_id),
    )
    .await?;
    tx.commit().await.map_err(db_error)?;
    state.invalidate().await;
    Ok((StatusCode::CREATED, Json(CreatedId { id: doc_id })))
}

async fn can_read(
    pool: &SqlitePool,
    org_id: &str,
    doc_id: &str,
    user_id: &str,
    member_role: &str,
) -> ApiResult<bool> {
    let elevated = member_role == "admin" || member_role == "owner";
    let count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM documents d LEFT JOIN document_grants g ON g.document_id = d.id AND g.user_id = ? \
         WHERE d.org_id = ? AND d.id = ? AND (d.owner_user_id = ? OR d.classification = 'public' \
         OR (d.classification = 'internal' AND ? = 1) OR COALESCE(g.can_read, 0) = 1)")
        .bind(user_id).bind(org_id).bind(doc_id).bind(user_id).bind(elevated)
        .fetch_one(pool).await.map_err(db_error)?;
    Ok(count > 0)
}

async fn can_write(
    pool: &SqlitePool,
    org_id: &str,
    doc_id: &str,
    user_id: &str,
) -> ApiResult<bool> {
    let count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM documents d LEFT JOIN document_grants g ON g.document_id = d.id AND g.user_id = ? \
         WHERE d.org_id = ? AND d.id = ? AND (d.owner_user_id = ? OR COALESCE(g.can_write, 0) = 1)")
        .bind(user_id).bind(org_id).bind(doc_id).bind(user_id)
        .fetch_one(pool).await.map_err(db_error)?;
    Ok(count > 0)
}

async fn policy_epoch(pool: &SqlitePool, org_id: &str) -> ApiResult<i64> {
    sqlx::query_scalar::<_, i64>("SELECT policy_epoch FROM organizations WHERE id = ?")
        .bind(org_id)
        .fetch_optional(pool)
        .await
        .map_err(db_error)?
        .ok_or_else(ApiError::not_found)
}

#[derive(Serialize)]
struct DocumentResponse {
    id: String,
    title: String,
    classification: String,
    content: String,
}

async fn get_document(
    State(state): State<Shared>,
    headers: HeaderMap,
    Path((org_id, doc_id)): Path<(String, String)>,
) -> ApiResult<Json<DocumentResponse>> {
    let user_id = actor(&headers, &state)?;
    let member_role = role(&state.db, &org_id, &user_id).await?;
    let epoch = policy_epoch(&state.db, &org_id).await?;
    if !can_read(&state.db, &org_id, &doc_id, &user_id, &member_role).await? {
        return Err(ApiError::not_found());
    }
    let row =
        sqlx::query("SELECT title, classification FROM documents WHERE org_id = ? AND id = ?")
            .bind(&org_id)
            .bind(&doc_id)
            .fetch_optional(&state.db)
            .await
            .map_err(db_error)?
            .ok_or_else(ApiError::not_found)?;
    let chunks = sqlx::query_scalar::<_, String>(
        "SELECT body FROM document_chunks WHERE document_id = ? ORDER BY position",
    )
    .bind(&doc_id)
    .fetch_all(&state.db)
    .await
    .map_err(db_error)?;
    if policy_epoch(&state.db, &org_id).await? != epoch {
        return Err(ApiError::conflict());
    }
    Ok(Json(DocumentResponse {
        id: doc_id,
        title: state.redact(row.get("title")),
        classification: row.get("classification"),
        content: state.redact(&chunks.concat()),
    }))
}

#[derive(Deserialize)]
struct UpdateDocument {
    title: Option<String>,
    classification: Option<Classification>,
    content: Option<String>,
}

async fn update_document(
    State(state): State<Shared>,
    headers: HeaderMap,
    Path((org_id, doc_id)): Path<(String, String)>,
    Json(body): Json<UpdateDocument>,
) -> ApiResult<StatusCode> {
    let user_id = actor(&headers, &state)?;
    role(&state.db, &org_id, &user_id).await?;
    if body.title.is_none() && body.classification.is_none() && body.content.is_none() {
        return Err(ApiError::bad_request());
    }
    if body
        .title
        .as_ref()
        .is_some_and(|s| s.trim().is_empty() || s.len() > 120)
        || body
            .content
            .as_ref()
            .is_some_and(|s| s.trim().is_empty() || s.len() > 60_000)
    {
        return Err(ApiError::bad_request());
    }
    let epoch = policy_epoch(&state.db, &org_id).await?;
    if !can_write(&state.db, &org_id, &doc_id, &user_id).await? {
        return Err(ApiError::forbidden());
    }
    let mut tx = state.db.begin().await.map_err(db_error)?;
    let tx_epoch: i64 = sqlx::query_scalar("SELECT policy_epoch FROM organizations WHERE id = ?")
        .bind(&org_id)
        .fetch_one(&mut *tx)
        .await
        .map_err(db_error)?;
    let still_member: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM memberships WHERE org_id = ? AND user_id = ?")
            .bind(&org_id)
            .bind(&user_id)
            .fetch_one(&mut *tx)
            .await
            .map_err(db_error)?;
    if tx_epoch != epoch || still_member == 0 {
        return Err(ApiError::conflict());
    }
    let owner: Option<String> =
        sqlx::query_scalar("SELECT owner_user_id FROM documents WHERE org_id = ? AND id = ?")
            .bind(&org_id)
            .bind(&doc_id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(db_error)?;
    let owner = owner.ok_or_else(ApiError::not_found)?;
    if body.classification.is_some() && owner != user_id {
        return Err(ApiError::forbidden());
    }
    if let Some(title) = body.title {
        sqlx::query("UPDATE documents SET title = ? WHERE id = ? AND org_id = ?")
            .bind(title.trim())
            .bind(&doc_id)
            .bind(&org_id)
            .execute(&mut *tx)
            .await
            .map_err(db_error)?;
    }
    if let Some(classification) = body.classification {
        sqlx::query("UPDATE documents SET classification = ? WHERE id = ? AND org_id = ?")
            .bind(classification.as_str())
            .bind(&doc_id)
            .bind(&org_id)
            .execute(&mut *tx)
            .await
            .map_err(db_error)?;
    }
    if let Some(content) = body.content {
        sqlx::query("DELETE FROM document_chunks WHERE document_id = ?")
            .bind(&doc_id)
            .execute(&mut *tx)
            .await
            .map_err(db_error)?;
        insert_chunks(&mut tx, &doc_id, &content, &state).await?;
    }
    bump_epoch(&mut tx, &org_id).await?;
    audit(
        &mut tx,
        &org_id,
        &user_id,
        "document.updated",
        Some(&doc_id),
    )
    .await?;
    tx.commit().await.map_err(db_error)?;
    state.invalidate().await;
    Ok(StatusCode::NO_CONTENT)
}

async fn delete_document(
    State(state): State<Shared>,
    headers: HeaderMap,
    Path((org_id, doc_id)): Path<(String, String)>,
) -> ApiResult<StatusCode> {
    let user_id = actor(&headers, &state)?;
    role(&state.db, &org_id, &user_id).await?;
    let mut tx = state.db.begin().await.map_err(db_error)?;
    let still_member: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM memberships WHERE org_id = ? AND user_id = ?")
            .bind(&org_id)
            .bind(&user_id)
            .fetch_one(&mut *tx)
            .await
            .map_err(db_error)?;
    if still_member == 0 {
        return Err(ApiError::forbidden());
    }
    let result =
        sqlx::query("DELETE FROM documents WHERE id = ? AND org_id = ? AND owner_user_id = ?")
            .bind(&doc_id)
            .bind(&org_id)
            .bind(&user_id)
            .execute(&mut *tx)
            .await
            .map_err(db_error)?;
    if result.rows_affected() == 0 {
        return Err(ApiError::not_found());
    }
    bump_epoch(&mut tx, &org_id).await?;
    audit(
        &mut tx,
        &org_id,
        &user_id,
        "document.deleted",
        Some(&doc_id),
    )
    .await?;
    tx.commit().await.map_err(db_error)?;
    state.invalidate().await;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
struct GrantRequest {
    can_read: bool,
    can_write: bool,
}

async fn grant(
    State(state): State<Shared>,
    headers: HeaderMap,
    Path((org_id, doc_id, target)): Path<(String, String, String)>,
    Json(body): Json<GrantRequest>,
) -> ApiResult<StatusCode> {
    let user_id = actor(&headers, &state)?;
    role(&state.db, &org_id, &user_id).await?;
    if body.can_write && !body.can_read {
        return Err(ApiError::bad_request());
    }
    let mut tx = state.db.begin().await.map_err(db_error)?;
    let still_member: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM memberships WHERE org_id = ? AND user_id = ?")
            .bind(&org_id)
            .bind(&user_id)
            .fetch_one(&mut *tx)
            .await
            .map_err(db_error)?;
    if still_member == 0 {
        return Err(ApiError::forbidden());
    }
    let owner: Option<String> =
        sqlx::query_scalar("SELECT owner_user_id FROM documents WHERE org_id = ? AND id = ?")
            .bind(&org_id)
            .bind(&doc_id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(db_error)?;
    if owner.as_deref() != Some(user_id.as_str()) {
        return Err(ApiError::forbidden());
    }
    let member: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM memberships WHERE org_id = ? AND user_id = ?")
            .bind(&org_id)
            .bind(&target)
            .fetch_one(&mut *tx)
            .await
            .map_err(db_error)?;
    if member == 0 {
        return Err(ApiError::bad_request());
    }
    sqlx::query("INSERT INTO document_grants (document_id, user_id, can_read, can_write) VALUES (?, ?, ?, ?) \
                 ON CONFLICT(document_id, user_id) DO UPDATE SET can_read = excluded.can_read, can_write = excluded.can_write")
        .bind(&doc_id).bind(&target).bind(body.can_read).bind(body.can_write)
        .execute(&mut *tx).await.map_err(db_error)?;
    bump_epoch(&mut tx, &org_id).await?;
    audit(
        &mut tx,
        &org_id,
        &user_id,
        "document.grant_changed",
        Some(&doc_id),
    )
    .await?;
    tx.commit().await.map_err(db_error)?;
    state.invalidate().await;
    Ok(StatusCode::NO_CONTENT)
}

async fn revoke(
    State(state): State<Shared>,
    headers: HeaderMap,
    Path((org_id, doc_id, target)): Path<(String, String, String)>,
) -> ApiResult<StatusCode> {
    let user_id = actor(&headers, &state)?;
    role(&state.db, &org_id, &user_id).await?;
    let mut tx = state.db.begin().await.map_err(db_error)?;
    let still_member: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM memberships WHERE org_id = ? AND user_id = ?")
            .bind(&org_id)
            .bind(&user_id)
            .fetch_one(&mut *tx)
            .await
            .map_err(db_error)?;
    if still_member == 0 {
        return Err(ApiError::forbidden());
    }
    let owner: Option<String> =
        sqlx::query_scalar("SELECT owner_user_id FROM documents WHERE org_id = ? AND id = ?")
            .bind(&org_id)
            .bind(&doc_id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(db_error)?;
    if owner.as_deref() != Some(user_id.as_str()) {
        return Err(ApiError::forbidden());
    }
    sqlx::query("DELETE FROM document_grants WHERE document_id = ? AND user_id = ?")
        .bind(&doc_id)
        .bind(&target)
        .execute(&mut *tx)
        .await
        .map_err(db_error)?;
    bump_epoch(&mut tx, &org_id).await?;
    audit(
        &mut tx,
        &org_id,
        &user_id,
        "document.grant_revoked",
        Some(&doc_id),
    )
    .await?;
    tx.commit().await.map_err(db_error)?;
    state.invalidate().await;
    Ok(StatusCode::NO_CONTENT)
}

fn similarity(a: &[f32], b: &[f32]) -> f32 {
    a.iter().zip(b).map(|(x, y)| x * y).sum()
}

#[derive(Clone)]
struct Candidate {
    chunk_id: String,
    document_id: String,
    title: String,
    body: String,
    embedding: Vec<f32>,
}

async fn authorized_chunks(
    state: &AppState,
    org_id: &str,
    user_id: &str,
    member_role: &str,
) -> ApiResult<Vec<Candidate>> {
    let elevated = member_role == "admin" || member_role == "owner";
    let rows = sqlx::query(
        "SELECT c.id AS chunk_id, c.body, c.embedding, d.id AS document_id, d.title \
         FROM document_chunks c JOIN documents d ON d.id = c.document_id \
         LEFT JOIN document_grants g ON g.document_id = d.id AND g.user_id = ? \
         WHERE d.org_id = ? AND (d.owner_user_id = ? OR d.classification = 'public' \
         OR (d.classification = 'internal' AND ? = 1) OR COALESCE(g.can_read, 0) = 1) \
         ORDER BY c.id LIMIT 2000",
    )
    .bind(user_id)
    .bind(org_id)
    .bind(user_id)
    .bind(elevated)
    .fetch_all(&state.db)
    .await
    .map_err(db_error)?;
    rows.into_iter()
        .map(|row| {
            let embedding_text: String = row.get("embedding");
            let embedding =
                serde_json::from_str(&embedding_text).map_err(|_| ApiError::internal())?;
            Ok(Candidate {
                chunk_id: row.get("chunk_id"),
                document_id: row.get("document_id"),
                title: row.get("title"),
                body: row.get("body"),
                embedding,
            })
        })
        .collect()
}

#[derive(Deserialize)]
struct QueryRequest {
    question: String,
    conversation_id: Option<String>,
}

#[derive(Serialize, Deserialize)]
pub struct Citation {
    pub document_id: String,
    pub title: String,
}

#[derive(Serialize)]
struct QueryResponse {
    answer: String,
    citations: Vec<Citation>,
    conversation_id: String,
}

async fn query(
    State(state): State<Shared>,
    headers: HeaderMap,
    Path(org_id): Path<String>,
    Json(body): Json<QueryRequest>,
) -> ApiResult<Json<QueryResponse>> {
    let user_id = actor(&headers, &state)?;
    let member_role = role(&state.db, &org_id, &user_id).await?;
    if body.question.trim().is_empty() || body.question.len() > 600 {
        return Err(ApiError::bad_request());
    }
    let epoch = policy_epoch(&state.db, &org_id).await?;
    let mut digest = [0_u8; 32];
    digest.copy_from_slice(&Sha256::digest(body.question.as_bytes()));
    let key = CacheKey {
        organization: org_id.clone(),
        user: user_id.clone(),
        query_digest: digest,
        policy_epoch: epoch,
    };
    let cached = state.cache.read().await.get(&key).cloned();
    let candidates = authorized_chunks(&state, &org_id, &user_id, &member_role).await?;
    let selected: Vec<Candidate> = if let Some(ids) = cached {
        ids.iter()
            .filter_map(|id| {
                candidates
                    .iter()
                    .find(|candidate| candidate.chunk_id == *id)
                    .cloned()
            })
            .collect()
    } else {
        let embedding = state.embeddings.embed(&body.question);
        let mut ranked: Vec<(f32, Candidate)> = candidates
            .into_iter()
            .map(|candidate| (similarity(&embedding, &candidate.embedding), candidate))
            .filter(|(score, _)| *score > 0.0)
            .collect();
        ranked.sort_by(|a, b| {
            b.0.total_cmp(&a.0)
                .then_with(|| a.1.chunk_id.cmp(&b.1.chunk_id))
        });
        let top: Vec<Candidate> = ranked
            .into_iter()
            .take(3)
            .map(|(_, candidate)| candidate)
            .collect();
        let mut cache = state.cache.write().await;
        if cache.len() >= 512 {
            cache.clear();
        }
        cache.insert(
            key,
            top.iter()
                .map(|candidate| candidate.chunk_id.clone())
                .collect(),
        );
        top
    };
    let excerpts: Vec<String> = selected
        .iter()
        .map(|candidate| state.redact(&candidate.body.chars().take(400).collect::<String>()))
        .collect();
    let answer = state.answers.answer(&excerpts);
    let mut seen = HashSet::new();
    let citations: Vec<Citation> = selected
        .iter()
        .filter(|c| seen.insert(c.document_id.clone()))
        .map(|c| Citation {
            document_id: c.document_id.clone(),
            title: state.redact(&c.title),
        })
        .collect();
    let source_ids: Vec<String> = citations.iter().map(|c| c.document_id.clone()).collect();
    let existing_conversation = body.conversation_id.is_some();
    let conversation_id = body
        .conversation_id
        .unwrap_or_else(|| Uuid::new_v4().to_string());

    // Recheck permissions inside the transaction immediately before persisting the answer.
    let mut tx = state.db.begin().await.map_err(db_error)?;
    let current_epoch: Option<i64> =
        sqlx::query_scalar("SELECT policy_epoch FROM organizations WHERE id = ?")
            .bind(&org_id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(db_error)?;
    let still_member: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM memberships WHERE org_id = ? AND user_id = ?")
            .bind(&org_id)
            .bind(&user_id)
            .fetch_one(&mut *tx)
            .await
            .map_err(db_error)?;
    if current_epoch != Some(epoch) || still_member == 0 {
        return Err(ApiError::conflict());
    }
    if existing_conversation {
        let existing: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM conversations WHERE id = ? AND org_id = ? AND user_id = ?",
        )
        .bind(&conversation_id)
        .bind(&org_id)
        .bind(&user_id)
        .fetch_one(&mut *tx)
        .await
        .map_err(db_error)?;
        if existing == 0 {
            return Err(ApiError::not_found());
        }
    } else {
        sqlx::query("INSERT INTO conversations (id, org_id, user_id) VALUES (?, ?, ?)")
            .bind(&conversation_id)
            .bind(&org_id)
            .bind(&user_id)
            .execute(&mut *tx)
            .await
            .map_err(db_error)?;
    }
    sqlx::query("INSERT INTO conversation_messages (id, conversation_id, role, content) VALUES (?, ?, 'user', ?)")
        .bind(Uuid::new_v4().to_string()).bind(&conversation_id).bind(state.redact(&body.question))
        .execute(&mut *tx).await.map_err(db_error)?;
    sqlx::query("INSERT INTO conversation_messages (id, conversation_id, role, content, sourced_document_ids) VALUES (?, ?, 'assistant', ?, ?)")
        .bind(Uuid::new_v4().to_string()).bind(&conversation_id).bind(&answer)
        .bind(serde_json::to_string(&source_ids).map_err(|_| ApiError::internal())?)
        .execute(&mut *tx).await.map_err(db_error)?;
    audit(&mut tx, &org_id, &user_id, "query.completed", None).await?;
    tx.commit().await.map_err(db_error)?;
    Ok(Json(QueryResponse {
        answer,
        citations,
        conversation_id,
    }))
}

#[derive(Serialize)]
struct HistoryMessage {
    role: String,
    content: String,
}

#[derive(Serialize)]
struct HistoryResponse {
    messages: Vec<HistoryMessage>,
}

async fn conversation_history(
    State(state): State<Shared>,
    headers: HeaderMap,
    Path((org_id, conversation_id)): Path<(String, String)>,
) -> ApiResult<Json<HistoryResponse>> {
    let user_id = actor(&headers, &state)?;
    let member_role = role(&state.db, &org_id, &user_id).await?;
    let epoch = policy_epoch(&state.db, &org_id).await?;
    let exists: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM conversations WHERE id = ? AND org_id = ? AND user_id = ?",
    )
    .bind(&conversation_id)
    .bind(&org_id)
    .bind(&user_id)
    .fetch_one(&state.db)
    .await
    .map_err(db_error)?;
    if exists == 0 {
        return Err(ApiError::not_found());
    }
    let rows = sqlx::query("SELECT id, role, sourced_document_ids FROM conversation_messages WHERE conversation_id = ? ORDER BY rowid LIMIT 100")
        .bind(&conversation_id).fetch_all(&state.db).await.map_err(db_error)?;
    let mut messages = Vec::new();
    for row in rows {
        let source_text: String = row.get("sourced_document_ids");
        let sources: Vec<String> =
            serde_json::from_str(&source_text).map_err(|_| ApiError::internal())?;
        let mut allowed = true;
        for document_id in sources {
            if !can_read(&state.db, &org_id, &document_id, &user_id, &member_role).await? {
                allowed = false;
                break;
            }
        }
        let content = if allowed {
            sqlx::query_scalar::<_, String>(
                "SELECT content FROM conversation_messages WHERE id = ? AND conversation_id = ?",
            )
            .bind(row.get::<String, _>("id"))
            .bind(&conversation_id)
            .fetch_one(&state.db)
            .await
            .map_err(db_error)?
        } else {
            "[Content unavailable: document access changed]".into()
        };
        messages.push(HistoryMessage {
            role: row.get("role"),
            content,
        });
    }
    if policy_epoch(&state.db, &org_id).await? != epoch {
        return Err(ApiError::conflict());
    }
    Ok(Json(HistoryResponse { messages }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn configurable_redaction_handles_values_across_chunk_boundaries() {
        let pool = SqlitePool::connect_lazy("sqlite::memory:").expect("valid SQLite URL");
        let state = AppState::new(pool, vec![1; 32], true)
            .with_redaction_patterns(vec![Regex::new(r"SYNTH_CANARY_[0-9]+").unwrap()]);
        let document = format!("{}user@example.invalid SYNTH_CANARY_481", "a".repeat(499));
        let cleaned = state.redact(&document);
        assert!(!cleaned.contains("user@example.invalid"));
        assert!(!cleaned.contains("SYNTH_CANARY_481"));
        assert!(cleaned.contains("[REDACTED_EMAIL]"));
        assert!(cleaned.contains("[REDACTED]"));
        let stored_chunks = chunk(&cleaned);
        assert!(stored_chunks.join("").contains("[REDACTED]"));
    }
}
