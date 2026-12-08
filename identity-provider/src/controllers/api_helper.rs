use axum::{
    extract::FromRequest,
    http::StatusCode,
    response::{IntoResponse, Response},
};
use axum::extract::rejection::JsonRejection;
use log::error;
use openssl::error::ErrorStack;
use serde::{Deserialize, Serialize,  Serializer, Deserializer};
use serde::de::Error as DeError;

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let (status, error) = match self {
            ApiError::JsonRejection(_, rejection) => {
                (rejection.status(), rejection.body_text())
            }
            ApiError::Error(s, err) => {
                error!("{}", err);
                (
                    s,
                    "Something went wrong".to_owned(),
                )
            }
            ApiError::VisibleError(s, err) => {
                (s, err)
            }
        };

        (status, CustomJson(ErrorResponse { error })).into_response()
    }
}


impl From<JsonRejection> for ApiError {
    fn from(rejection: JsonRejection) -> Self {
        Self::JsonRejection(StatusCode::BAD_REQUEST, rejection)
    }
}

impl From<ErrorStack> for ApiError {
    fn from(error: ErrorStack) -> Self {
        Self::Error(StatusCode::BAD_REQUEST, anyhow::Error::new(error))
    }
}

impl From<migration::DbErr> for ApiError {
    fn from(error: migration::DbErr) -> Self {
        Self::Error(StatusCode::BAD_REQUEST, anyhow::Error::new(error))
    }
}

impl From<anyhow::Error> for ApiError {
    fn from(err: anyhow::Error) -> Self {
        Self::Error(StatusCode::INTERNAL_SERVER_ERROR, err)
    }
}

pub enum ApiError {
    JsonRejection(StatusCode, JsonRejection),
    Error(StatusCode, anyhow::Error),
    VisibleError(StatusCode, String)
}

#[derive(Serialize, Deserialize, FromRequest)]
#[from_request(via(axum::Json), rejection(ApiError))]
pub struct CustomJson<T>(pub T);

impl<T> IntoResponse for CustomJson<T>
    where
        axum::Json<T>: IntoResponse,
{
    fn into_response(self) -> Response {
        axum::Json(self.0).into_response()
    }
}

#[derive(Serialize)]
pub struct ErrorResponse {
    pub error: String,
}



pub fn serialize_i64<S>(x: &i64, s: S) -> Result<S::Ok, S::Error>
where
    S: Serializer,
{
    s.serialize_str(&x.to_string())
}

pub fn deserialize_i64<'de, D>(d: D) -> Result<i64, D::Error>
where
    D: Deserializer<'de>,
{
    let s = String::deserialize(d)?;
    s.parse::<i64>().map_err(DeError::custom)
}