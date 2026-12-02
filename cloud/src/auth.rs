//! Jani's application-facing principal, derived from ifinsta-auth's shared extractor.
//! ifinsta-auth owns cookie parsing, session lookup and identity verification. Jani
//! owns application authorization; an unverified email never grants approval.

use axum::{
    extract::{FromRef, FromRequestParts},
    http::{request::Parts, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use ifinsta_auth::AccountsClient;
use ifinsta_auth_axum::{AuthRejection, AuthUser};
use serde_json::json;
use std::sync::Arc;

#[derive(Clone, Debug)]
pub struct Person {
    pub sub: String,
    pub email: Option<String>,
    pub email_verified: bool,
    pub name: Option<String>,
    pub degraded: bool,
}

pub struct Unauthenticated(StatusCode);

impl IntoResponse for Unauthenticated {
    fn into_response(self) -> Response {
        let error = if self.0 == StatusCode::UNAUTHORIZED {
            "login_required"
        } else {
            "identity_provider_unavailable"
        };
        (self.0, Json(json!({ "error": error }))).into_response()
    }
}

impl<S> FromRequestParts<S> for Person
where
    S: Send + Sync,
    Arc<AccountsClient>: FromRef<S>,
{
    type Rejection = Unauthenticated;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        let user = AuthUser::from_request_parts(parts, state)
            .await
            .map_err(|rejection| match rejection {
                AuthRejection::LoginRequired => Unauthenticated(StatusCode::UNAUTHORIZED),
                _ => Unauthenticated(StatusCode::SERVICE_UNAVAILABLE),
            })?;
        Ok(Person {
            email_verified: user.email_verified(),
            sub: user.sub,
            email: user.email,
            name: user.name,
            degraded: user.degraded,
        })
    }
}

/// Never rejects.
pub struct MaybePerson(pub Option<Person>);

impl<S> FromRequestParts<S> for MaybePerson
where
    S: Send + Sync,
    Arc<AccountsClient>: FromRef<S>,
{
    type Rejection = std::convert::Infallible;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        Ok(MaybePerson(
            Person::from_request_parts(parts, state).await.ok(),
        ))
    }
}
