//! The OpenAPI document root: info, the signed-request security scheme and shared schemas. Module routers are merged
//! into [`root`] by the agent binary; every `#[utoipa::path]` of a signed route declares `security(("helm" = []))`.

use crate::error::{ErrorBody, OkReply};
use utoipa::openapi::security::{ApiKey, ApiKeyValue, SecurityScheme};
use utoipa::{Modify, OpenApi};
use utoipa_axum::router::OpenApiRouter;

/// Name of the security scheme used in `security(...)`.
pub const SECURITY: &str = "helm";

/// Adds the `helm` scheme.
#[derive(Debug)]
pub struct SecurityAddon;

impl Modify for SecurityAddon {
    fn modify(&self, openapi: &mut utoipa::openapi::OpenApi) {
        let components = openapi.components.get_or_insert_with(Default::default);
        components.add_security_scheme(
            SECURITY,
            SecurityScheme::ApiKey(ApiKey::Header(ApiKeyValue::with_description(
                "X-Helm-Signature",
                "Signed request. Send X-Helm-Device (device id), X-Helm-Time (unix seconds, within 60 s), X-Helm-Nonce \
                 (32 lowercase hex, single use) and X-Helm-Signature: base64 DER ECDSA P-256/SHA-256 over \
                 `METHOD\\n<path?query as sent>\\n<time>\\n<nonce>\\n<sha256 hex of body>`.",
            ))),
        );
    }
}

/// The document root.
#[derive(OpenApi)]
#[openapi(
    info(title = "Helm agent", version = "3", description = "The Helm server agent API: request signing, pairing and every route the Android app and the web app call."),
    modifiers(&SecurityAddon),
    components(schemas(ErrorBody, OkReply))
)]
pub struct ApiDoc;

/// An empty router carrying the document root; modules are merged into it.
pub fn root<S: Clone + Send + Sync + 'static>() -> OpenApiRouter<S> {
    OpenApiRouter::with_openapi(ApiDoc::openapi())
}

/// Standard text of a status, used for responses documented without a description (OpenAPI requires one).
pub fn status_text(code: &str) -> &'static str {
    match code {
        "200" => "OK",
        "202" => "Accepted, runs in the background",
        "400" => "Bad request: `{\"error\": message}`",
        "401" => "Missing, stale, replayed or bad signature, unknown or revoked phone",
        "403" => "Not allowed for this phone",
        "404" => "Not found",
        "409" => "Conflict",
        "429" => "Too many requests, slow down",
        "500" => "The agent hit an internal error, it was logged",
        "501" => "Not implemented",
        "502" => "Bad gateway",
        "503" => "Unavailable",
        "504" => "Upstream timeout",
        _ => "Response",
    }
}

/// Final touches on the merged document: every response gets a description, and every operation id is unique
/// (a handler documented for several methods gets `<id>_<method>` for the later ones), as client generators need.
pub fn finish(doc: &mut utoipa::openapi::OpenApi) {
    use utoipa::openapi::RefOr;
    let mut seen = std::collections::HashSet::new();
    for item in doc.paths.paths.values_mut() {
        let ops = [
            ("get", &mut item.get),
            ("post", &mut item.post),
            ("put", &mut item.put),
            ("delete", &mut item.delete),
            ("patch", &mut item.patch),
            ("head", &mut item.head),
            ("options", &mut item.options),
            ("trace", &mut item.trace),
        ];
        for (method, op) in ops {
            let Some(op) = op.as_mut() else { continue };
            if let Some(id) = op.operation_id.as_mut()
                && !seen.insert(id.clone())
            {
                id.push('_');
                id.push_str(method);
                seen.insert(id.clone());
            }
            for (code, response) in &mut op.responses.responses {
                if let RefOr::T(r) = response
                    && r.description.is_empty()
                {
                    status_text(code).clone_into(&mut r.description);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_descriptions_are_filled() {
        use utoipa::openapi::path::{HttpMethod, OperationBuilder, PathItem};
        use utoipa::openapi::{PathsBuilder, ResponseBuilder};
        let op = OperationBuilder::new()
            .response("403", ResponseBuilder::new().build())
            .response("200", ResponseBuilder::new().description("Mine").build())
            .build();
        let mut doc = ApiDoc::openapi();
        doc.paths = PathsBuilder::new().path("/x", PathItem::new(HttpMethod::Get, op)).build();
        finish(&mut doc);
        let json = serde_json::to_value(&doc).unwrap();
        assert_eq!(json["paths"]["/x"]["get"]["responses"]["403"]["description"], "Not allowed for this phone");
        assert_eq!(json["paths"]["/x"]["get"]["responses"]["200"]["description"], "Mine");
    }
}
