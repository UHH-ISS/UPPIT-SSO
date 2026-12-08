use crate::response;
use crate::{controller, request};
use request::login_request2::LoginRequest2;
use request::register_request2::RegisterRequest2;
use response::login_response1::LoginResponse1;
use response::register_response1::RegisterResponse1;
use utoipa::OpenApi;

#[derive(OpenApi)]
#[openapi(
    paths(
        controller::uppit_controller::register1,
        controller::uppit_controller::register2,
        controller::uppit_controller::login1,
        controller::uppit_controller::login2,
    ),
    components(
        schemas(RegisterResponse1),
        schemas(RegisterRequest2),
        schemas(LoginRequest2),
        schemas(LoginResponse1),
    ),
    tags(
        (name = "UPPIT Relying Party API", description = "This is a sample RP implementation.")
    ),
    info(
        title = "UPPIT Relying Party"
    )
)]
pub struct ApiDoc;