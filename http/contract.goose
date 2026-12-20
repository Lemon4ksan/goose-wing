// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Shared client/server endpoint contract types without transport or code generation.
//
// =========================================================================
// Endpoint Contract Flow (shared across http, server, and client)
//
//   endpoint / query_endpoint / body_endpoint
//     -> EndpointSpec<Params, Query, ReqBody, ResBody>
//          +-> server/app.goose: handle_{empty,json,query}, {empty,query,json}_route
//          +-> client/contract.goose: build_contract_request, call_{endpoint,get,query,body}
// =========================================================================
//
// Usage:
//   const EP = http::body_endpoint<CreateItemReq, ItemRes>("/api/items");
//   let empty = http::EmptyPart {};
namespace wing_http;

import std;
import core.ufcs_base;

// Marker struct for contract endpoints without path parameters, query parameters, or bodies.
struct EmptyPart {}

// Shared HTTP method and path template parameterized by request and response DTO types.
struct EndpointSpec<Params, Query, ReqBody, ResBody> {
    method:        u8[..16]  = "GET",
    path_template: u8[..256] = "/",
}

// Builds an `EndpointSpec` with no path, query, or body inputs (asserts `method <= 16 B` and `path <= 256 B`).
fn endpoint<ResBody>(
    path:   const u8[:],
    method: const u8[:] = "GET",
) -> EndpointSpec<EmptyPart, EmptyPart, EmptyPart, ResBody> {
    var spec = EndpointSpec<EmptyPart, EmptyPart, EmptyPart, ResBody> { .. };
    assert(spec.method.try_set(method));
    assert(spec.path_template.try_set(path));
    return spec;
}

// Builds an `EndpointSpec` with typed `Query` parameters (asserts `method <= 16 B` and `path <= 256 B`).
fn query_endpoint<Query, ResBody>(
    path:   const u8[:],
    method: const u8[:] = "GET",
) -> EndpointSpec<EmptyPart, Query, EmptyPart, ResBody> {
    var spec = EndpointSpec<EmptyPart, Query, EmptyPart, ResBody> { .. };
    assert(spec.method.try_set(method));
    assert(spec.path_template.try_set(path));
    return spec;
}

// Builds an `EndpointSpec` with a typed `ReqBody` payload (asserts `method <= 16 B` and `path <= 256 B`).
fn body_endpoint<ReqBody, ResBody>(
    path:   const u8[:],
    method: const u8[:] = "POST",
) -> EndpointSpec<EmptyPart, EmptyPart, ReqBody, ResBody> {
    var spec = EndpointSpec<EmptyPart, EmptyPart, ReqBody, ResBody> { .. };
    assert(spec.method.try_set(method));
    assert(spec.path_template.try_set(path));
    return spec;
}
