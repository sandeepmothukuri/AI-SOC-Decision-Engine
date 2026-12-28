from app import create_app


def test_docs_resolve_request_models(offline_config):
    schema = create_app(offline_config).openapi()
    for path, model in (("/playbook", "PlaybookRequest"), ("/query", "QueryRequest")):
        body = schema["paths"][path]["post"]["requestBody"]
        ref = body["content"]["application/json"]["schema"]["$ref"]
        assert ref == f"#/components/schemas/{model}"
        assert model in schema["components"]["schemas"]
