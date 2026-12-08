use utoipa::OpenApi;
use models::certificate::certificate::Certificate;
use models::certificate::certificate::CertificateData;
use models::request::user_request::UserRequest;
use models::request::user_login_request::UserLoginRequest;
use models::response::user_login_response::UserLoginResponse;
use models::request::register_request::RegisterRequest;
use models::response::register_response::RegisterResponse;
use crate::models;
use crate::controllers;

#[derive(OpenApi)]
#[openapi(
    paths(
        controllers::user_controller::create_user,
        controllers::user_controller::login_user,
        controllers::service_controller::create_service,
        controllers::registration_controller::register,
    ),
    components(
        schemas(UserRequest),
        schemas(Certificate),
        schemas(CertificateData),
        schemas(RegisterRequest),
        schemas(RegisterResponse),
        schemas(UserLoginRequest),
        schemas(UserLoginResponse),
    ),
    tags(
        (name = "UPPIT Identity Provider API", description = "This is a sample IdP implementation.")
    ),
    info(
        title = "UPPIT Identity Provider"
    )
)]
pub struct ApiDoc;