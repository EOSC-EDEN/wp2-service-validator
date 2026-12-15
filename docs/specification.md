# Service Validator Specification

# **Abstract**

This specification defines the functional and technical requirements for the Service Validator (SV), a tool that checks whether a registered repository service endpoint (for example OAI-PMH, SPARQL, OGC or REST APIs) is reachable and behaves like the service type it claims to be. It uses content negotiation, body signature matching and HTML page classification to tell machine-readable endpoints apart from documentation pages and retired services, and it rates each result with a confidence score from 0 to 10. All protocol knowledge lives in a shared set of service profiles, so service types can be added or changed without code changes.

# **Status of This Document**

WIP TRL4, open for review/comments. Describes release v0.1.1 of the reference implementation (Python package `eden-service-validator`, git tag `v0.1.1`, October 2026), except for type inference (SV-REQ-004 to SV-REQ-006 and `type_source` in SV-REQ-015), which is specified here but not implemented yet

# **Introduction**

The Service Validator checks service endpoints used in research data management. It confirms that a URL leads to a working service that answers the way its protocol prescribes, for example with `text/xml` and an `<OAI-PMH>` root element for OAI-PMH. An HTTP 200 OK with a generic HTML page is not enough. When the registered URL is only the base of a service, the SV tries the protocol's standard request (the "magic URL", such as `?verb=Identify`). It also recognises documentation pages and notices of decommissioned or migrated services.

Currently, the validator is set up to run as part of the the repository harvester (wp2-repo-harvester). The harvstser collects service descriptions into the registry's Fuseki triple store, then validates the harvested endpoints with the SV, which it imports as a library. The scores appear in the registry. When the harvested metadata does not state the service type, the SV tries to infer it from the endpoint's response.

## **Rationale**

Automated workflows depend on registered endpoints that work. Registered URLs often point to a human-readable documentation page instead of the machine-readable API endpoint, and services get retired without anyone updating their records in re3data or FAIRsharing. Downstream processes that expect XML, JSON or RDF then fail. The SV marks an endpoint valid only when it is active and answers in the format its protocol prescribes.

A plain valid/invalid flag does not show how sure that verdict is, so the SV also reports a confidence score.

# **Scope**

## **In scope**

*   Validating endpoints against a service type, using content negotiation, the response `Content-Type` and body signatures (e.g. XML namespaces).
*   Resolving the service type from harvested metadata when it is not given, or inferring it from the endpoint's response when the metadata does not help.
*   Detecting documentation pages and decommissioned services.
*   Constructing magic URLs from standard protocol suffixes.
*   A confidence score per result.
*   Batch validation of all harvested endpoints.

## **Out of scope**

*   Validating payloads against the protocol's schema. The SV only checks that the response is in the expected format.
*   Performance and load testing.
*   Authentication. The SV reports when an endpoint requires a login (401/403) but does not log in.
*   Writing results back to the registry.

# **Conformance**

The keywords MUST, MUST NOT, SHOULD, SHOULD NOT, and MAY are to be interpreted as described in RFC 2119 (https://www.rfc-editor.org/rfc/rfc2119).

# **Core-Preservation Processes**

The SV does not map to any of the Core Preservation Processes (CPPs). The CPPs describe what a Trustworthy Digital Archive does with the objects, files and metadata it holds, whereas the SV checks from the outside whether a repository's service endpoints work. The closest candidates exclude this: CPP-025 (Enabling Access) leaves out delivery methods such as APIs, and CPP-024 (Enabling Discovery) covers only the metadata prepared for discovery.

# **Normative Requirements**

## **Requirement Group 1 – Service Profiles**

*   {{ SV-REQ-001 }} The Service MUST read all service types and their validation rules (expected media types, probe suffixes, body signatures, spec URLs) from a JSON profile file, so that service types can be added or changed without code changes.
*   {{ SV-REQ-002 }} Service types that cannot be checked over HTTP (e.g. NetCDF) MAY be marked unsupported in the profile file. The Service MUST then skip validation and report them as unsupported.

## **Requirement Group 2 – Service Type**

*   {{ SV-REQ-003 }} The Service MUST validate an endpoint against exactly one known service type. If the given type is unknown, it MUST report the endpoint as invalid without validating it. It MUST NOT replace a given type with an inferred one, because that would hide mislabelled endpoints.
*   {{ SV-REQ-004 }} If no type is given, the Service SHOULD resolve it in this order: the `dct:conformsTo` value matched against the spec URLs in the profiles, then the service title, then inference from the endpoint's response (SV-REQ-005).
*   {{ SV-REQ-005 }} The Service MUST infer a type only from the response to the registered URL, without trying the standard requests of other protocols. The response MUST match both the expected media type and at least one body signature of the inferred type. Documentation pages and decommissioned services (SV-REQ-010) MUST NOT be given an inferred type.
*   {{ SV-REQ-006 }} If no type can be inferred, the Service MUST report the endpoint as invalid because its type could not be determined. It MUST still report the HTTP status, the redirect chain and whether authentication is required, and score the endpoint on its HTTP status alone.

## **Requirement Group 3 – Validation Logic**

*   {{ SV-REQ-007 }} The Service MUST send an HTTP `Accept` header for the media type of the expected service type (e.g. `text/xml, application/xml` for OAI-PMH).
*   {{ SV-REQ-008 }} The Service MUST NOT consider an endpoint valid on HTTP status alone. A response is valid if its status is between 200 and 399 and either its `Content-Type` matches the expected media type or its body contains one of the type's signatures.
*   {{ SV-REQ-009 }} A body signature match MUST override a non-matching `Content-Type`, to allow for misconfigured servers.
*   {{ SV-REQ-010 }} Before the content check, the Service MUST scan HTML responses for documentation keywords (e.g. "swagger-ui", "api reference") and decommissioning notices (e.g. "decommissioned", "migrated to") and treat such pages as invalid. Otherwise a documentation page about a protocol would pass the body signature check.
*   {{ SV-REQ-011 }} The Service SHOULD handle protocol-specific cases configured in the profiles, such as POST-only endpoints (DiGIR), a POST retry on HTTP 405, Linked Data Notifications inboxes, search URL templates (schema.org SearchAction) and `ftp://` endpoints.

## **Requirement Group 4 – Recovery**

*   {{ SV-REQ-012 }} If the initial URL fails, the Service SHOULD append the profile's standard suffix (e.g. `?verb=Identify` for OAI-PMH) and validate the resulting magic URL, unless the page announced that the service is decommissioned.
*   {{ SV-REQ-013 }} If the magic URL validates, the Service MUST report it in `constructed_url`. This tells the registry that the registered URL is only the base of the service.

## **Requirement Group 5 – Scoring and Reporting**

*   {{ SV-REQ-014 }} Each result MUST include a confidence score from 0 to 10:

    | Criterion | Points |
    |-----------|--------|
    | HTTP status between 200 and 399 | 3 |
    | `dct:conformsTo` resolves to the validated type | 2 |
    | `Content-Type` matches the expected media type | 2 |
    | Body signatures found (share of the type's signatures) | up to 2 |
    | Service title resolves to the validated type | 1 |
    | Known spec URLs in the response body | +1 if one matches the type, −2 if they only match other types |

*   {{ SV-REQ-015 }} The output MUST be machine-actionable JSON and include at least `valid`, `score`, the service type, how the type was found (`type_source`: `given`, `conforms_to`, `service_title`, `inferred` or `none`), the HTTP status code, the received and expected `Content-Type`, whether authentication is required (`Yes`/`No`/`Unknown`), the redirect chain and the constructed URL if one was used.
*   {{ SV-REQ-016 }} The Service MUST distinguish valid services from documentation pages, decommissioned services, unsupported types, endpoints whose type could not be determined and other errors (4xx/5xx, wrong content, connection failure).

## **Requirement Group 6 – Interfaces**

*   {{ SV-REQ-017 }} The validation core MUST be installable as a Python package (`eden_validator`) so the harvester can call it. It SHOULD also be available as an HTTP API (`GET /validate`) and as a command line tool. The HTTP API MUST accept only `http` and `https` URLs.
*   {{ SV-REQ-018 }} The Service MUST support batch validation of all endpoints in the harmonized graphs of the Fuseki triple store, with a CSV file as alternative input. It MUST write the results to a CSV file, plus a list of `dct:conformsTo` values that matched no profile.

# **Non-normative Guidance**

## **Implementation Considerations**

*   The profile file is maintained in the `service-profiles` repository and synced into the SV and the harvester, so edits belong there. v0.1.1 ships 40 service types, from OAI-PMH and OGC services to IVOA protocols and FTP. The package does not bundle the profile file. 
*   Requests use the User-Agent `EDEN-Endpoint-Validator/1.0` and a 10 second timeout.
*   `valid` and `score` can disagree: a documentation page that answers 200 is invalid but still scores 3.
*   An endpoint with an inferred type scores at most 8, because the points for `dct:conformsTo` and the title need metadata that resolves to the type.
*   Inference needs signatures that are specific to one protocol. A string such as `"@context"` appears in any JSON-LD response and does not belong in a profile.

## **Known Limitations**

*   The keyword lists are heuristic and will misclassify some pages.
*   Pages that render their content with JavaScript are judged on the HTML the server sends.
*   An inferred type only says what the endpoint looks like. It cannot reveal a mislabelled endpoint, because there is no claim to check.
*   Inference misses base URLs that only answer a protocol-specific query (e.g. OGC services) and types without body signatures (e.g. generic REST APIs). Types that share their signatures, such as OAI-PMH and Static OAI, cannot be told apart.
*   Spec URLs are read from the initial response even when the magic URL decided the result (see the example below).
*   The HTTP API refuses URLs that point to internal addresses, but it does not check redirects.

## **Example of Validation Output**

An OAI-PMH endpoint registered as `http://example.org/oai`, with `dct:conformsTo` and title given. The base URL redirects to a plain HTML page, so the SV appends `?verb=Identify` and validates that instead. Score: 3 (status) + 2 (`dct:conformsTo`) + 2 (Content-Type) + 0.4 (1 of 5 signatures) + 1 (title) = 8.4.

```json
{
  "valid": true,
  "status_code": 200,
  "content_type": "text/xml;charset=utf-8",
  "url": "http://example.org/oai?verb=Identify",
  "service_type": "OAI-PMH",
  "type_source": "conforms_to",
  "expected_content_type": "text/xml, application/xml",
  "is_doc_page": false,
  "auth_required": "No",
  "redirects": [
    {
      "status_code": 301,
      "from_url": "http://example.org/oai",
      "to_url": "http://example.org/oai/"
    }
  ],
  "had_redirect": true,
  "redirect_chain": "301: http://example.org/oai/",
  "constructed_url": "http://example.org/oai?verb=Identify",
  "redirected_url": "http://example.org/oai/",
  "score": 8.4,
  "extracted_conforms_to": "",
  "conforms_to_verified": "not_found"
}
```

# **References**

1.  EOSC Interoperability Framework.
2.  IETF RFC 2119: Key words for use in RFCs to Indicate Requirement Levels.
3.  Open Archives Initiative Protocol for Metadata Harvesting (OAI-PMH) Specification.
4.  OpenAPI Specification (formerly Swagger).
5.  EOSC EDEN Core Preservation Processes: <https://eosc-eden.github.io/wp1-cpp-descriptions/>.
