//! Print the authoritative `kata-api` OpenAPI 3.1.0 + JSON Schema document
//! (`sdk/schema/kata-api.openapi.json`) to stdout.

fn main() {
    print!("{}", kata_client::openapi::openapi_document_json());
}
