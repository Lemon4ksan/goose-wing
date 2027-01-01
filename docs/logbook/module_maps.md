# Wing logbook: module maps

Generated from module-top `// ===` diagrams by `goose-dev logbook`. Do not edit
manually.

## auth/acme.goose

Source: [auth/acme.goose:5](../../auth/acme.goose#L5)

```text
============================================================================
ACME HTTP-01 Challenge Helpers (auth/acme.goose, RFC 8555 Section 8.3)
----------------------------------------------------------------------------
  token + JWK thumbprint -> validate_acme_token / build_acme_key_authorization
  request path           -> build_acme_http01_path / match_acme_http01
  challenge table        -> find_acme_challenge (constant-time scan)

Usage:
  let ok = auth::validate_acme_token(token);
  var key_auth: u8[..256] = [];
  let built = auth::find_acme_challenge(challenges[..], req_path, key_auth);
============================================================================
```

## auth/acme_wire.goose

Source: [auth/acme_wire.goose:7](../../auth/acme_wire.goose#L7)

```text
============================================================================
ACME v2 Wire Codecs (auth/acme_wire.goose, RFC 8555)
----------------------------------------------------------------------------
  P-256 key      -> acme_make_p256_jwk / acme_jwk_thumbprint_p256
  JWS ES256      -> acme_sign_jws_es256 / acme_sign_{revoke_cert,key_change}_jws
  JSON resources -> acme_parse_{directory,order,authz_http01,authz_dns01,authz_tls_alpn01}
  proof builders -> build_acme_{dns01_record_name,tls_alpn01_ext_der}

Usage:
  var jwk_thumb: u8[..64] = [];
  let ok = auth::acme_jwk_thumbprint_p256(account_sk, jwk_thumb);
============================================================================
```

## auth/device_grant.goose

Source: [auth/device_grant.goose:5](../../auth/device_grant.goose#L5)

```text
============================================================================
OAuth 2.0 Device Grant Flow (auth/device_grant.goose, RFC 8628)
----------------------------------------------------------------------------
  auth request  -> build_device_auth_request_form
  auth response -> parse_device_auth_response -> DeviceAuthResponse
  poll loop     -> build_device_token_poll_form / parse_device_poll_{response,error}
                   -> step_device_poll_interval (+5s on SlowDown)

Usage:
  let resp, ok = auth::parse_device_auth_response(raw_json);
  let next_sec, keep = auth::step_device_poll_interval(status, resp.interval_sec, 60);
============================================================================
```

## auth/digest.goose

Source: [auth/digest.goose:5](../../auth/digest.goose#L5)

```text
============================================================================
HTTP Digest Auth (auth/digest.goose, RFC 7616)
----------------------------------------------------------------------------
  WWW-Authenticate     -> parse_digest_challenge -> format_digest_challenge
  stale nonce retry    -> sync_digest_stale_challenge / refresh_digest_stale_nonce
  Authorization header -> compute_digest_response / serialize_digest_auth
  server verify        -> parse_digest_authorization / verify_digest_authorization
  Authentication-Info  -> parse_digest_auth_info

Usage:
  let chal, ok = auth::parse_digest_challenge(www_auth);
  var out: u8[..512] = [];
  let built = auth::compute_digest_response(chal, creds, "GET", "/", 1, cnonce, "", out);
============================================================================
```

## auth/digest_core.goose

Source: [auth/digest_core.goose:5](../../auth/digest_core.goose#L5)

```text
============================================================================
HTTP Digest Core Primitives (auth/digest_core.goose, RFC 7616)
----------------------------------------------------------------------------
  auth-param lexer -> parse_digest_param_key / parse_quoted_param / parse_digest_param_val
  hash pipeline    -> digest_hash_hex -> calculate_digest_{ha1,ha2,response}
  identity/qop     -> resolve_userhash / qop_list_has_token / append_digest_uri

Usage:
  let ha1 = auth::calculate_digest_ha1("SHA-256", user, realm, pass, nonce, cnonce);
  let ha2 = auth::calculate_digest_ha2("SHA-256", "GET", "/", false, "");
============================================================================
```

## auth/digest_internal.goose

Source: [auth/digest_internal.goose:5](../../auth/digest_internal.goose#L5)

```text
============================================================================
Internal Digest Helpers (auth/digest_internal.goose, wing_auth_internal)
----------------------------------------------------------------------------
  scheme/sep scan -> skip_{required_digest_scheme,digest_scheme,whitespace_and_commas}
  param dispatch  -> apply_digest_{param,auth_param,auth_info_param}
  stale/qop rules -> resolve_{active_qop,digest_user,stale_digest_algo}
  header encode   -> append_escaped_digest_param / serialize_digest_*_kv

Usage:
  let qop = auth_internal::resolve_active_qop(chal.qop[..]);
============================================================================
```

## auth/dpop.goose

Source: [auth/dpop.goose:5](../../auth/dpop.goose#L5)

```text
============================================================================
OAuth 2.0 DPoP Proofs (auth/dpop.goose, RFC 9449)
----------------------------------------------------------------------------
  mint   -> create_dpop_proof / create_dpop_proof_es256
  attach -> try_attach_dpop{,_with_prev} / attach_dpop / extract_dpop_nonce{,_spill}
  verify -> verify_dpop_{proof,token_request}{,_with_replay_cache}
  replay -> check_and_record_dpop_jti{,_for_jkt} (DPoPReplayCache)

Usage:
  var proof: u8[..2048] = [];
  let ok = auth::create_dpop_proof(sk, "POST", uri, tok, nonce, now_sec, jti, proof);
============================================================================
```

## auth/dpop_claims.goose

Source: [auth/dpop_claims.goose:5](../../auth/dpop_claims.goose#L5)

```text
============================================================================
DPoP Claims & Header Verification (auth/dpop_claims.goose, RFC 9449)
----------------------------------------------------------------------------
  claims build -> normalize_dpop_target_uri / compute_dpop_ath / generate_dpop_jti
                  -> build_dpop_claims_json
  header check -> parse_dpop_header_jwk_info / verify_dpop_header
  claims check -> parse_dpop_claims / verify_dpop_{jti,method,uri,iat,jkt,claims}
  key binding  -> matches_dpop_jkt_thumbprint / verify_dpop_key_binding

Usage:
  var norm: u8[..256] = [];
  let ok = auth::normalize_dpop_target_uri("https://api.example.com/tok?a=1#f", norm);
============================================================================
```

## auth/dpop_internal.goose

Source: [auth/dpop_internal.goose:5](../../auth/dpop_internal.goose#L5)

```text
============================================================================
Internal DPoP Proof Verifier (auth/dpop_internal.goose, wing_auth_internal)
----------------------------------------------------------------------------
  DpopVerifyCtx -> verify_dpop_proof_core -> (out_jkt, out_claims, ok)
                -> verify_dpop_proof_into_claims -> (out_claims, ok)

Usage:
  var claims = auth::DPoPClaims { .. };
  let ok = auth_internal::verify_dpop_proof_into_claims(ctx, claims);
============================================================================
```

## auth/dpop_leaf_internal.goose

Source: [auth/dpop_leaf_internal.goose:5](../../auth/dpop_leaf_internal.goose#L5)

```text
============================================================================
Internal DPoP JWK & Signature Helpers (auth/dpop_leaf_internal.goose)
----------------------------------------------------------------------------
  header/JWK   -> read_dpop_header_member / verify_dpop_jwk / is_dpop_alg_jwk_compatible
  claims parse -> parse_dpop_claim_str / parse_dpop_iat_field / is_valid_dpop_method
  binding/sig  -> compute_dpop_jwk_thumbprint / matches_dpop_jkt_thumbprint_jwk
                  -> verify_dpop_{eddsa_key_binding,ec_key_binding,signature_with_jwk}

Usage:
  var jkt: u8[..64] = [];
  let ok = auth_internal::compute_dpop_jwk_thumbprint(jwk_info, jkt);
============================================================================
```

## auth/internal.goose

Source: [auth/internal.goose:5](../../auth/internal.goose#L5)

```text
============================================================================
Shared Auth Internal Primitives (auth/internal.goose, wing_auth_internal)
----------------------------------------------------------------------------
  dup-key/JSON -> each_json_member / is_header_key_present / seen_custom_keys_contains
  key checks   -> hmac_min_key_len / is_valid_jwk_ec_* / is_canonical_jwk_rsa_params
  JWE framing  -> split_jwe_compact_parts / parse_jwe_protected_header / build_concat_kdf_input
  Digest lexer -> scan_{digest,qop}_token_len / try_consume_quoted_char / append_digest_*

Usage:
  let min_bytes = auth_internal::hmac_min_key_len(auth::JwtAlg.HS256);
============================================================================
```

## auth/introspection.goose

Source: [auth/introspection.goose:5](../../auth/introspection.goose#L5)

```text
============================================================================
OAuth 2.0 Introspection & Client Auth (auth/introspection.goose)
----------------------------------------------------------------------------
  token form    -> encode_token_endpoint_form (RFC 7009 / RFC 7662)
  introspection -> parse_introspection_response -> validate_introspection_response
  scope/aud     -> scope_list_contains / has_required_scopes / matches_introspection_aud
  client Basic  -> encode_oauth2_basic_auth / decode_oauth2_basic_auth (RFC 6749 §2.3.1)

Usage:
  let resp, ok = auth::parse_introspection_response(raw_json);
  var hdr: u8[..256] = [];
  let encoded = auth::encode_oauth2_basic_auth(client_id, client_secret, hdr);
============================================================================
```

## auth/jwe.goose

Source: [auth/jwe.goose:6](../../auth/jwe.goose#L6)

```text
============================================================================
JWE Compact Encryption (auth/jwe.goose, RFC 7516 / RFC 7518)
----------------------------------------------------------------------------
  dir        -> jwe_{seal,open}_dir_{a128gcm,a256gcm} (+ _random_iv)
  A256KW     -> aes256_kw_{wrap,unwrap} -> jwe_{seal,open}_a256kw
  ECDH-ES    -> concat_kdf_sha256{,_bytes} -> jwe_{seal,open}_ecdh_es
  AEAD core  -> jwe_aead_{seal,open} (5-part compact JWE framing)

Usage:
  var tok: u8[>..] = [];
  let ok = auth::jwe_seal_dir_a256gcm_random_iv(hdr_b64, cek, plaintext, tok);
============================================================================
```

## auth/jwk.goose

Source: [auth/jwk.goose:5](../../auth/jwk.goose#L5)

```text
============================================================================
JWK Thumbprints & Policy Checks (auth/jwk.goose, RFC 7517 / RFC 7638)
----------------------------------------------------------------------------
  JwksKey -> compute_canonical_jwk -> compute_jwk_thumbprint (SHA-256 b64url)
          -> validate_jwks_key_compatibility (kty / alg / use / key_ops)
          -> zeroize_jwks_key (wipes secret material)

Usage:
  var jkt: u8[..64] = [];
  let ok = auth::compute_jwk_thumbprint(key, jkt);
============================================================================
```

## auth/jwk_internal.goose

Source: [auth/jwk_internal.goose:5](../../auth/jwk_internal.goose#L5)

```text
============================================================================
Internal JWK Parsing & Finalization (auth/jwk_internal.goose)
----------------------------------------------------------------------------
  JSON object -> parse_jwk_key_{ident,material} -> validate_jwk_x5c_and_ops
              -> finalize_{okp,oct,ec,rsa}_key -> JwksKey
  kty codec   -> parse_jwk_key_type / jwk_key_type_to_string

Usage:
  let kty = auth_internal::parse_jwk_key_type("EC");
============================================================================
```

## auth/jwks.goose

Source: [auth/jwks.goose:5](../../auth/jwks.goose#L5)

```text
============================================================================
JSON Web Key Set Manager (auth/jwks.goose, RFC 7517 / RFC 8725)
----------------------------------------------------------------------------
  insert     -> add_{ed25519,es256,es384,rsa,symmetric}_key -> Jwks (max 16)
  wire codec -> parse_jwks_json / serialize_jwks / is_safe_remote_jwks_url
  lookup     -> find_key / resolve_jwks_key_index / verify_jwt
  cleanup    -> zeroize_jwks

Usage:
  var jwks = auth::Jwks { .. };
  let ok = auth::parse_jwks_json(json_bytes, jwks);
============================================================================
```

## auth/jwks_internal.goose

Source: [auth/jwks_internal.goose:5](../../auth/jwks_internal.goose#L5)

```text
============================================================================
Internal JWKS Helpers (auth/jwks_internal.goose, wing_auth_internal)
----------------------------------------------------------------------------
  parse/encode -> parse_jwks_keys_array / serialize_jwk_key
  JWT verify   -> verify_jwt_with_matching_kid -> dispatch_jwks_verification

Usage:
  var out: u8[..2048] = [];
  let ok = auth_internal::serialize_jwk_key(jwks.keys[0], out);
============================================================================
```

## auth/jwt.goose

Source: [auth/jwt.goose:5](../../auth/jwt.goose#L5)

```text
============================================================================
JWT/JWS Signing & Verification (auth/jwt.goose, RFC 7515 / 7519 / 8725)
----------------------------------------------------------------------------
  parse  -> parse_jwt_{header_json,claims_json,header_only,unverified}
  sign   -> sign_jwt_{hmac,eddsa,es256,es384,rsa,rs256,rs384,rs512,ps256}
  verify -> verify_jwt_{hmac,eddsa,es256,es384,rsa} -> validate_jwt_claims_rules

Usage:
  var tok: u8[>..] = [];
  let ok = auth::sign_jwt_hmac(header, claims, secret, tok);
============================================================================
```

## auth/jwt_core.goose

Source: [auth/jwt_core.goose:5](../../auth/jwt_core.goose#L5)

```text
============================================================================
JWT Core Constructors & Primitives (auth/jwt_core.goose)
----------------------------------------------------------------------------
  header  -> parse_jwt_alg / new_jwt_header / add_header_crit / serialize_jwt_header
  claims  -> set_{audience,claim,claim_int,claim_bool} / claim_{str,int,bool}
  checks  -> split_jwt_parts / validate_jwt_{expiration,not_before} / verify_jwt_algorithm
  verify  -> verify_jwt_{hmac,eddsa,rsa}_signature

Usage:
  var hdr = auth::new_jwt_header(auth::JwtAlg.HS256, "k1");
  let err = auth::verify_jwt_algorithm(hdr.alg, auth::JwtAlg.HS256, false);
============================================================================
```

## auth/jwt_internal.goose

Source: [auth/jwt_internal.goose:5](../../auth/jwt_internal.goose#L5)

```text
============================================================================
Internal JWT Helpers (auth/jwt_internal.goose, wing_auth_internal)
----------------------------------------------------------------------------
  header/claims -> parse_jwt_{header_member,standard_claim,cnf_claim} / record_custom_claim
  policy checks -> verify_jwt_header_rules / claims_match_{issuer,audience}_allowlist
  sign finish   -> jwt_fits_stack_4096 -> finish_sign_jwt_{hmac,eddsa,es256,es384,rsa_*}

Usage:
  let err = auth_internal::verify_jwt_header_rules(hdr, opts);
============================================================================
```

## auth/layers.goose

Source: [auth/layers.goose:5](../../auth/layers.goose#L5)

```text
============================================================================
Bearer Authorization Layer (auth/layers.goose)
----------------------------------------------------------------------------
  BearerAuthLayer { token: u8[..4096] }
    -> on_request: sets Authorization: Bearer <token> when absent
    -> on_response: pass-through

Usage:
  let layer = auth::BearerAuthLayer { token: "eyJ..." };
  layer.on_request(req);
============================================================================
```

## auth/oauth_internal.goose

Source: [auth/oauth_internal.goose:5](../../auth/oauth_internal.goose#L5)

```text
============================================================================
Internal OAuth 2.0 Helpers (auth/oauth_internal.goose, wing_auth_internal)
----------------------------------------------------------------------------
  ACME          -> is_acme_base64url_chars / is_valid_acme_{thumbprint,challenge_slot}
  PKCE          -> is_uri_unreserved_bytes / generate_derived_verifier
  Device Grant  -> is_valid_device_verification_uri / parse_device_{auth,token}_field
  Introspection -> parse_introspection_field / append_form_urlencoded
  Basic Auth    -> is_valid_basic_auth_credential

Usage:
  let ok = auth_internal::is_valid_basic_auth_credential(client_id);
============================================================================
```

## auth/pkce.goose

Source: [auth/pkce.goose:5](../../auth/pkce.goose#L5)

```text
============================================================================
OAuth 2.0 PKCE (auth/pkce.goose, RFC 7636 / RFC 9700 Section 2.1.1)
----------------------------------------------------------------------------
  entropy -> generate_code_verifier -> compute_code_challenge (S256 / plain)
          -> create_pkce_pair -> PkcePair
  verify  -> validate_code_challenge{,_strict} (strict rejects "plain")

Usage:
  let pair, ok = auth::create_pkce_pair();
  let valid = auth::validate_code_challenge_strict(pair.verifier[..], pair.challenge[..]);
============================================================================
```

## auth/types.goose

Source: [auth/types.goose:5](../../auth/types.goose#L5)

```text
============================================================================
Shared Auth Public Types (auth/types.goose)
----------------------------------------------------------------------------
  ACME          -> AcmeChallenge
  Device Grant  -> DeviceAuthResponse / DevicePollStatus / DeviceTokenResponse
  Digest        -> DigestChallenge / DigestCredentials / DigestAuthorization / DigestAuthInfo
  PKCE/OAuth    -> PkcePair / TokenTypeHint / IntrospectionResponse
  DPoP/JWK/JWT  -> DPoPJwkInfo / DPoPClaims / DPoPReplayCache / Jwks / Jwt* / JweHeader

Usage:
  var claims = auth::JwtClaims { sub: "user_1", exp: 1800000000, .. };
============================================================================
```

## client/acme.goose

Source: [client/acme.goose:6](../../client/acme.goose#L6)

```text
============================================================================
ACME v2 HTTP-01 Client (client/acme.goose, RFC 8555)
----------------------------------------------------------------------------
  directory -> fetch_nonce -> ensure_account -> create_order
    -> run_http01_authorizations (badNonce retry + defer cleanup)
    -> poll_acme_order_until -> finalize_acme_order -> download_acme_cert_pem

Usage:
  let cert, ok = client::acme_obtain_cert_http01(session, cfg);
============================================================================
```

## client/client.goose

Source: [client/client.goose:5](../../client/client.goose#L5)

```text
============================================================================
Client Session Facade (client/client.goose)
----------------------------------------------------------------------------
  Config -> new_client / new_session -> Client (Session)
    -> TLS/CA/mTLS/CRL, proxy/NO_PROXY, DoH/DoT/ECH/Alt-Svc, HSTS, SSRF
    -> interceptors, credentials (Digest/DPoP/Sig), clock & session tag
    -> drain_session_connections / close

Usage:
  var c = client::new_client("https://api.example.com");
  defer c.close();
============================================================================
```

## client/contract.goose

Source: [client/contract.goose:5](../../client/contract.goose#L5)

```text
============================================================================
Typed Endpoint Contracts (client/contract.goose)
----------------------------------------------------------------------------
  EndpointSpec<Params, Query, ReqBody, ResBody>
    -> build_contract_request (path/query expand + JSON body)
    -> call_endpoint / call_session / call_secret / call_{get,query,body}
    -> decode_contract_response -> (ResBody, http::Response, http::Error)

Usage:
  let res, resp, err = client::call_endpoint(c, spec, base, p, q, body);
============================================================================
```

## client/interceptor.goose

Source: [client/interceptor.goose:9](../../client/interceptor.goose#L9)

```text
============================================================================
Two-Tier Interceptor Pipeline (client/interceptor.goose)
----------------------------------------------------------------------------
  InterceptorPipeline (Application | Network)
    -> add_{logging,bearer_auth,scoped_bearer_auth,header,request_id}
    -> add_{traceparent,retry,metrics} -> find_retry_policy
    -> apply_{app,network}_interceptors_request

Usage:
  let _ = pipeline.add_bearer_auth(token);
  let _ = pipeline.add_retry(2, true);
============================================================================
```

## client/internal.goose

Source: [client/internal.goose:5](../../client/internal.goose#L5)

```text
============================================================================
Client Shared Internals (client/internal.goose)
----------------------------------------------------------------------------
  Telemetry: format_us_as_ms
  Redirect: mutate_redirect_method / validate_redirect_target / referrer
    -> remove_payload_and_conditional_headers / remove_sec_headers_on_downgrade
  Interceptors: upsert_interceptor_header / generate_traceparent
    -> log_interceptor_* / apply_{app,network}_interceptors_response

Usage:
  let msg = client_internal::redirect_error_to_string(err);
============================================================================
```

## client/live_realtime.goose

Source: [client/live_realtime.goose:6](../../client/live_realtime.goose#L6)

```text
============================================================================
Live WebSocket & SSE Client (client/live_realtime.goose, RFC 6455)
----------------------------------------------------------------------------
  dial_live_transport (direct | HTTP CONNECT | SOCKS5 + ECH/TLS upgrade)
    -> dial_ws -> build_ws_client_upgrade_wire -> validate 101 head
    -> dial_sse -> chunked SSE decode -> sse_recv_event / sse_close

Usage:
  let conn, ok = client::dial_ws(session, "wss://example.com/socket");
============================================================================
```

## client/policy.goose

Source: [client/policy.goose:5](../../client/policy.goose#L5)

```text
============================================================================
Backoff & Rate-Limit Policies (client/policy.goose)
----------------------------------------------------------------------------
  Backoff: new_backoff(base_ns, max_ns, factor) -> delay(attempt)
  RateLimiter: new_rate_limiter(rate_per_sec, burst) -> allow(now_mono)

Usage:
  let b = client::new_backoff(100 * core::MILLISECOND, 10 * core::SECOND);
  let wait_ns = b.delay(attempt);
============================================================================
```

## client/redirect.goose

Source: [client/redirect.goose:6](../../client/redirect.goose#L6)

```text
============================================================================
Redirect FSM & Header Sanitizer (client/redirect.goose, RFC 9110 §15.4)
----------------------------------------------------------------------------
  parse_referrer_policy_with_fallback -> compute_redirect_info
    -> method rewrite + cross-origin flag + referrer calculation
    -> sanitize_headers_on_redirect / apply_custom_redirect_strip
    -> record_redirect_hop_cache_headers (taint uncacheable redirect chains)

Usage:
  let info = client::compute_redirect_info(status, method, src_url, loc, pol);
============================================================================
```

## client/replay_guard.goose

Source: [client/replay_guard.goose:8](../../client/replay_guard.goose#L8)

```text
============================================================================
0-RTT Early Data Replay Guard (client/replay_guard.goose, RFC 8470)
----------------------------------------------------------------------------
  request method -> evaluate_early_data_request -> Allow | RejectMutating
    -> append_early_data_header ("Early-Data: 1")
  response 425 -> evaluate_early_data_response -> RetryOn1Rtt

Usage:
  let dec = client::evaluate_early_data_request("GET");
============================================================================
```

## client/response_stream.goose

Source: [client/response_stream.goose:5](../../client/response_stream.goose#L5)

```text
============================================================================
Incremental Response Stream API (client/response_stream.goose)
----------------------------------------------------------------------------
  open_response_stream (pipeline + H1/H2/H3 head)
    -> read_response_stream_chunk (checks AbortSignal each read)
    -> close_response_stream (cancels H2/H3 or releases socket)

Usage:
  var st = client::ResponseStream { .. };
  let err = client::open_response_stream(session, req, sig, st);
============================================================================
```

## client/session/dns_dial_internal.goose

Source: [client/session/dns_dial_internal.goose:5](../../client/session/dns_dial_internal.goose#L5)

```text
============================================================================
DNS, SSRF & Proxy Dialer (client/session/dns_dial_internal.goose)
----------------------------------------------------------------------------
  resolve_and_validate_live_host (override/SVCB/DoT/DoH/system + SSRF check)
    -> resolve_effective_hop_proxy (env/NO_PROXY/chain)
    -> race_ssrf_candidates_happy_eyeballs / dial_live_tcp_or_proxy
    -> establish_pooled_connection -> register_dialed_socket_to_pool

Usage:
  let tmo = client_internal::calc_effective_timeout_ms(sess_tmo, req_tmo);
============================================================================
```

## client/session/exec.goose

Source: [client/session/exec.goose:5](../../client/session/exec.goose#L5)

```text
============================================================================
Client Request Execution (client/session/exec.goose)
----------------------------------------------------------------------------
  execute_request / execute_request_with_arena
    -> apply_app_interceptors_request -> run_retry_attempt_loop
    -> apply_attempt_deadline_budget -> execute_request_inner_with_arena
    -> zeroize_secret_request_bufs / apply_app_interceptors_response

Usage:
  let resp, err = client::execute_request(session, req);
============================================================================
```

## client/session/h1_h2_internal.goose

Source: [client/session/h1_h2_internal.goose:45](../../client/session/h1_h2_internal.goose#L45)

```text
=========================================================================
client/session/h1_h2_internal.goose - Pooled H1/H2 Hop & Batch Mux Engine
-------------------------------------------------------------------------

  dispatch_pooled_h1_hop              dispatch_pooled_h2_hop
    |                                   |  (hpack_idx < MAX_POOLED_HPACK_SLOTS)
    +-> keep-alive/101/rx_buf=0         +-> encode_h2_headers_block
          |                                   | (RFC 7541 size handshake)
          v                                   v
    pool.release / defer close          recv_h2_response_loop_with_state
                                              |
  execute_h2_batch -> H2MuxBatchState         +-> g_h2_mux_*[>..] sidecars
    |                                         |   - local/peer max frame
    +-> mux_drain_rx_frames                   |   - pending_conn_wu batch
    |     +-> cont_stream_id lock (64 KiB)    |   - residual frame queue
    |     +-> conn WU credited first          |     (5 MiB/slot, 32 MiB)
    |     +-> GOAWAY -> Retryable             |
    |     +-> discard HPACK on closed sid     +-> rx_accum > rx_buf.cap
    +-> mux_queue_sending_bodies (<=65520 B)      -> demux to sidecar
    +-> next_h2_stream_id -> 0x80000001

Usage:
  let ok = client_internal::ensure_h2_mux_slot(hpack_idx);
=========================================================================
```

## client/session/h3_internal.goose

Source: [client/session/h3_internal.goose:5](../../client/session/h3_internal.goose#L5)

```text
============================================================================
HTTP/3 Datagram Helpers (client/session/h3_internal.goose, RFC 9114)
----------------------------------------------------------------------------
  resolve_h3_target_ip (SSRF-checked) -> encode_h3_request
    -> execute_cleartext_h3_datagram_hop (http:// dev/test endpoints only)
    -> populate_h3_response_from_stream

Usage:
  let ok = client_internal::populate_h3_response_from_stream(st, resp);
============================================================================
```

## client/session/h3_quic_internal.goose

Source: [client/session/h3_quic_internal.goose:5](../../client/session/h3_quic_internal.goose#L5)

```text
============================================================================
Pooled HTTP/3 QUIC Engine (client/session/h3_quic_internal.goose, RFC 9114)
----------------------------------------------------------------------------
  h3_begin_pooled_or_race -> H3PooledEndpointSlot (quic::QuicEndpoint)
    -> h3_ep_drive_handshake_until -> h3_ep_send_request_stream
    -> h3_ep_step_io / h3_ep_flush_tx -> h3_ep_exchange_on_slot
    -> h3_ep_close_slot / close_session_h3_endpoints

Usage:
  client_internal::close_session_h3_endpoints(session);
============================================================================
```

## client/session/hop_auth_internal.goose

Source: [client/session/hop_auth_internal.goose:5](../../client/session/hop_auth_internal.goose#L5)

```text
============================================================================
Hop Auth, Retry & Dict Helpers (client/session/hop_auth_internal.goose)
----------------------------------------------------------------------------
  Pre-hop: apply_client_early_data_and_dpop_headers / request_signature
    -> attach_dictionary_request_headers (RFC 9842)
  401/425: find_auth_header_from_response -> prepare_auth_retry_hop
    -> try_handle_early_data_or_dpop_challenge
  Post-hop: should_retry_request / evaluate_response_retry_after / HAR log

Usage:
  let retry = client_internal::should_retry_request(cfg, status, attempt);
============================================================================
```

## client/session/hop_context_internal.goose

Source: [client/session/hop_context_internal.goose:5](../../client/session/hop_context_internal.goose#L5)

```text
============================================================================
Hop Context & Cookie Bridge (client/session/hop_context_internal.goose)
----------------------------------------------------------------------------
  init_execution_context -> build_effective_url -> validate_hop_prerequisites
    -> format_url_origin / format_h2_request_target_path
    -> compute_hop_{samesite_context,partition_key} -> prepare_hop_cookie_header
    -> ingest_hop_response_cookies / process_redirect_hop / finalize_success

Usage:
  let ok = client_internal::format_url_origin(parsed_url, out);
============================================================================
```

## client/session/hop_dispatch_internal.goose

Source: [client/session/hop_dispatch_internal.goose:5](../../client/session/hop_dispatch_internal.goose#L5)

```text
============================================================================
Hop Dispatch & Mock Router (client/session/hop_dispatch_internal.goose)
----------------------------------------------------------------------------
  execute_mock_or_echo_hop (MockExchange routes, offline DNS/racing checks)
  execute_live_network_hop -> validate_live_hop_target
    -> build_live_hop_pool_key -> acquire_primary_pooled_connection
    -> race H3/TCP or dispatch pooled H2/H1 hop

Usage:
  let h = client_internal::hash_socket_auth_binding(session, headers);
============================================================================
```

## client/session/mock.goose

Source: [client/session/mock.goose:5](../../client/session/mock.goose#L5)

```text
============================================================================
Offline Mock Exchange (client/session/mock.goose)
----------------------------------------------------------------------------
  MockExchange -> add_mock_{set_cookie,header,resolved_ip}
    -> set_mock_quic_blocked (deterministic H1/H2 fallback simulation)

Usage:
  var mx = session.mock_route("GET", "https://example.com/", 200, "ok");
  mx.add_mock_header("Content-Type", "text/plain");
============================================================================
```

## client/session/pipeline_internal.goose

Source: [client/session/pipeline_internal.goose:5](../../client/session/pipeline_internal.goose#L5)

```text
============================================================================
L7 Client Pipeline Conveyor (client/session/pipeline_internal.goose)
----------------------------------------------------------------------------
  execute_request_inner_with_arena
    -> run_client_preflight_stages (cache lookup + user hook)
    -> execute_single_client_hop_iteration:
       run_pre_hop_stages -> auth/retry loop -> post-hop stages -> redirect

Usage:
  let resp, err = client_internal::execute_request_inner_with_arena(s, req, a);
============================================================================
```

## client/session/realtime_internal.goose

Source: [client/session/realtime_internal.goose:5](../../client/session/realtime_internal.goose#L5)

```text
============================================================================
Realtime Protocol Internals (client/session/realtime_internal.goose)
----------------------------------------------------------------------------
  WebSocket (RFC 6455/8441): prepare_ws_upgrade_request -> ws_perform_handshake
    -> ws_live_{send_op,recv_op,close_op}
  SSE: sse_perform_connect -> sse_live_{read_events,close}
  MASQUE/WT (RFC 9298/9484): execute_masque_connect / wt_live_connect

Usage:
  let ok = client_internal::encode_masque_target_host(host, out);
============================================================================
```

## client/session/response_stream_internal.goose

Source: [client/session/response_stream_internal.goose:5](../../client/session/response_stream_internal.goose#L5)

```text
============================================================================
Response Stream Internals (client/session/response_stream_internal.goose)
----------------------------------------------------------------------------
  open_stream_with_pipeline -> prepare_stream_url_and_proxy
    -> open_{h1,h2,h3}_response_stream (AbortSignal-aware header wait)
    -> read_h1_{fixed,chunked,eof}_chunk / read_{h2,h3}_body_chunk
    -> stream_drain_decoded_buf / send_h2_rst_cancel / close_h3_response_stream

Usage:
  let n = client_internal::stream_drain_decoded_buf(stream, dst);
============================================================================
```

## client/session/ssrf.goose

Source: [client/session/ssrf.goose:5](../../client/session/ssrf.goose#L5)

```text
============================================================================
Session SSRF URL Guard (client/session/ssrf.goose)
----------------------------------------------------------------------------
  core::Url + SsrfGuardPolicy -> validate_url_against_ssrf -> RedirectError

Usage:
  let err = client::validate_url_against_ssrf(parsed_url, session.ssrf_policy);
============================================================================
```

## client/session/stage_bricks_internal.goose

Source: [client/session/stage_bricks_internal.goose:5](../../client/session/stage_bricks_internal.goose#L5)

```text
============================================================================
L7 Client Stage Bricks (client/session/stage_bricks_internal.goose)
----------------------------------------------------------------------------
  Ingress: stage_cache_lookup / stage_cookie_load / stage_client_ssrf_guard
    -> stage_client_dict_negotiate / stage_client_auth_header
  Egress: stage_client_cookie_store / stage_client_alt_svc / CORS+CORP+Sig
    -> run_client_decompress_and_limit_stage -> auth_challenge / redirect / cache

Usage:
  let ok = client_internal::prepare_unframed_h2_h3_request(req, out_headers, out_body);
============================================================================
```

## client/session/stages.goose

Source: [client/session/stages.goose:5](../../client/session/stages.goose#L5)

```text
============================================================================
Programmable Client Stages (client/session/stages.goose)
----------------------------------------------------------------------------
  NoOpStage | UserStage
    -> is_noop_stage / on_stage / invoke_stage_hook / on_custom_slot
    -> execute_pipeline_with_stage{,_and_arena}

Usage:
  let resp, err = client::execute_pipeline_with_stage(session, req, stage);
============================================================================
```

## client/session/tls_hop_internal.goose

Source: [client/session/tls_hop_internal.goose:5](../../client/session/tls_hop_internal.goose#L5)

```text
============================================================================
TLS Hop & Policy Internals (client/session/tls_hop_internal.goose)
----------------------------------------------------------------------------
  Config: prepare_client_knob_init / sync_session_pool_knobs / build_pool
  Creds: load_client_mtls_pem_files / load_crl_handle_from_file / encode_alpn
  Handshake: prepare_pure_tls_client_config -> establish_https{,_proxy}_transport
    -> stage_client_url_hsts / lookup_cached_ech_config

Usage:
  let ok = client_internal::encode_alpn_csv_to_wire("h2,http/1.1", out_wire);
============================================================================
```

## client/session/verbs.goose

Source: [client/session/verbs.goose:5](../../client/session/verbs.goose#L5)

```text
============================================================================
Client HTTP Verbs & Realtime Facade (client/session/verbs.goose)
----------------------------------------------------------------------------
  HTTP: do / do_with_arena / do_intercepted / get / post / put / delete / query
  Streaming: post_chunked / execute_file_upload / download_stream
  Realtime: ws / sse / connect_{udp,ip,webtransport} (+ send/recv/close ops)

Usage:
  let resp, err = session.get("/v1/health");
============================================================================
```

## client/stream.goose

Source: [client/stream.goose:6](../../client/stream.goose#L6)

```text
============================================================================
Client Streaming & Chunked Codec (client/stream.goose, RFC 9112 §7.1)
----------------------------------------------------------------------------
  Upload: ChunkWriter -> write_chunk / add_trailer / finish_chunk_writer
  Download: ChunkedStreamDecoder -> feed_chunked_stream -> is_complete/has_error
    -> StreamReader -> read_chunk / read_all / trailer / stream_progress
  Flow & cancel: ClientStreamWindow / AbortSignal (trigger_abort, reset_abort)

Usage:
  var reader = client::new_stream_reader(resp);
  let prog = reader.stream_progress();
============================================================================
```

## client/stream_facade_internal.goose

Source: [client/stream_facade_internal.goose:5](../../client/stream_facade_internal.goose#L5)

```text
============================================================================
Stream & Facade Internals (client/stream_facade_internal.goose)
----------------------------------------------------------------------------
  Chunked FSM: step_chunk_{size_line,data_crlf,trailer} / read_chunk_{chunked,identity}
  Contracts & profiles: expand_contract_path / apply_contract_query / apply_profile
  DNS/ECH/Dict: doh_query / discover_{and_cache_}ech_config / decode_dict_body

Usage:
  let ok = client_internal::is_secure_dict_origin(origin);
============================================================================
```

## client/telemetry.goose

Source: [client/telemetry.goose:7](../../client/telemetry.goose#L7)

```text
============================================================================
Waterfall Timings & HAR 1.2 Telemetry (client/telemetry.goose)
----------------------------------------------------------------------------
  RequestTimings -> compute_total_timing_us
  HarEntry -> try_serialize_har_entry_json / serialize_har_entry_json

Usage:
  let total_us = client::compute_total_timing_us(timings);
  client::serialize_har_entry_json(entry, out);
============================================================================
```

## cookie/canonical.goose

Source: [cookie/canonical.goose:5](../../cookie/canonical.goose#L5)

```text
============================================================================
Canonical Cookie Model & Delta Jar (cookie/canonical.goose, RFC 6265bis)
----------------------------------------------------------------------------
  CanonicalCookie (name/value/domain/path/timestamps/SameSite/CHIPS flags)
    -> builder helpers (with_*) -> matches_domain / matches_path / format
  ServerCookieDeltaJar -> add_original / add / remove -> flush_deltas

Usage:
  var c = cookie::new_canonical_cookie("sid", "abc");
  let _ = c.with_domain("example.com").with_secure(true);
============================================================================
```

## cookie/constants.goose

Source: [cookie/constants.goose:5](../../cookie/constants.goose#L5)

```text
============================================================================
Cookie Enumerations & Attribute Parsers (cookie/constants.goose)
----------------------------------------------------------------------------
  SameSite / Priority / SourceScheme / DeleteCause
    -> parse_same_site / parse_priority / same_site_to_string

Usage:
  let mode = cookie::parse_same_site("Lax");
  let prio = cookie::parse_priority("High");
============================================================================
```

## cookie/engine.goose

Source: [cookie/engine.goose:6](../../cookie/engine.goose#L6)

```text
============================================================================
In-Memory Cookie Jar Engine (cookie/engine.goose, RFC 6265bis, CHIPS)
----------------------------------------------------------------------------
  CanonicalCookieJar.cookies[>..]
    -> set_cookie_header / set_canonical_cookie -> domain/global/CHIPS GC
    -> get_canonical_cookies_for_request (longest path, earliest creation)
    -> build_cookie_header / encode_cookie_header_to_map

Usage:
  var jar = cookie::CanonicalCookieJar { .. };
  let _ = jar.set_cookie_header("https://example.com/", "a=1; Secure", now_us);
============================================================================
```

## cookie/limits.goose

Source: [cookie/limits.goose:6](../../cookie/limits.goose#L6)

```text
============================================================================
Internal Cookie Limits & Syntax Validators (cookie/limits.goose)
----------------------------------------------------------------------------
  Quotas/windows: 400d Max-Age, 4096 B name+val, 180/150 domain, 3300 global
  Validators: has_prohibited_ctl / is_cookie_octet / is_valid_cookie_{name,val,pair}
              is_valid_domain_attr / normalize_match_domain / remove_ordered_at

Usage:
  let ok = cookie_internal::is_valid_cookie_pair(name, val);
============================================================================
```

## cookie/parser.goose

Source: [cookie/parser.goose:5](../../cookie/parser.goose#L5)

```text
============================================================================
Set-Cookie & Cookie Header Parser (cookie/parser.goose, RFC 6265bis §5.5)
----------------------------------------------------------------------------
  Set-Cookie header -> parse_canonical_set_cookie -> (CanonicalCookie, DeleteCause, ok)
  Cookie header     -> next_span -> zero-copy (span_name, span_value)
  Date / URL / %xx  -> parse_date_us / parse_canonical_cookie_url / {de,en}code_percent

Usage:
  let c, cause, ok = cookie::parse_canonical_set_cookie(hdr, "example.com", "/", now_us);
============================================================================
```

## cookie/policy.goose

Source: [cookie/policy.goose:6](../../cookie/policy.goose#L6)

```text
============================================================================
Cookie Security & SameSite Policy (cookie/policy.goose, RFC 6265bis)
----------------------------------------------------------------------------
  validate_security (__Secure-/__Host-/__Http-/Secure)
  is_schemeful_same_site / is_sendable_for_samesite / can_set_for_context
  site_for_cookies_from_url -> compute_site_for_cookies_with_ancestors

Usage:
  let ok = cookie::validate_security(c, cookie::SourceOptions { .. });
============================================================================
```

## cookie/psl.goose

Source: [cookie/psl.goose:5](../../cookie/psl.goose#L5)

```text
============================================================================
Public Suffix List & Domain/Path Matching (cookie/psl.goose, RFC 6265 §5.1)
----------------------------------------------------------------------------
  PslDatabase (DAFSA + dynamic PslRule[..64])
    -> normalize_domain -> find_public_suffix / extract_etld_plus_one
    -> domain_match / compute_default_path / path_match

Usage:
  var etld: u8[..256] = [];
  cookie::extract_etld_plus_one("app.example.com", etld);
============================================================================
```

## cookie/store.goose

Source: [cookie/store.goose:6](../../cookie/store.goose#L6)

```text
============================================================================
Cookie Persistence & Batch Writer (cookie/store.goose, RFC 6265bis §5.4)
----------------------------------------------------------------------------
  WriteBackBatcher.ops[..256] -> queue_{insert,delete} -> SQLite v24 SQL
  Serialization: {export,import}_netscape / {export,import}_json
  Request header: parse_server_cookie_header / get_server_cookie

Usage:
  var out: u8[..4096] = [];
  let ok = cookie::export_netscape(jar, out);
============================================================================
```

## core/compress/deflate.goose

Source: [core/compress/deflate.goose:6](../../core/compress/deflate.goose#L6)

```text
============================================================================
 Inflate: BitReader -> [BFINAL(1) | BTYPE(2)]
   00 stored  -> align, check LEN == ~NLEN, copy raw bytes
   01 fixed   -> FIXED_{LIT,DIST}_FAST -> decode_block_codes
   10 dynamic -> 7-bit code-len LUT -> 2-level lit/dist LUTs -> fast/tail
   Fast path: 64-bit refill + 2-level LUT while src_rem >= 8 B, room >= 260 B
 Deflate: level 0 stored | level 1 pure-Goose SWAR single-pass | 2..9 LZ77
   Chunks capped at 16 MiB (`DEFLATE_MAX_LZ77_BLOCK_BYTES`) with 32 KiB window
============================================================================
```

## core/compress/stream.goose

Source: [core/compress/stream.goose:6](../../core/compress/stream.goose#L6)

```text
============================================================================
 ZStreamCompressor:   chunk -> header (Zlib/Gzip) -> codec -> flush/trailer
 ZStreamDecompressor: chunk -> in_buf (<= in_cap) -> parse_stream_header
   -> codec step (Zstd | Brotli | Deflate) -> validate_zstream_trailer
   -> optional multi-member Gzip resume (<= 1024 consecutive empty members)
 Auto-detect magic:   Zstd 0xFD2FB528 | Gzip 1F 8B | Zlib (cm=8, %31==0)
============================================================================
```

## core/crypto/blake3.goose

Source: [core/crypto/blake3.goose:7](../../core/crypto/blake3.goose#L7)

```text
============================================================================
 Input bytes -> 64 B blocks -> 1024 B chunks -> binary Merkle parent merges
 - Unkeyed hash: IV, flags = 0
 - Keyed MAC:    key_words, flags |= KEYED_HASH (16)
 - Derive key:   phase 1 hashes context with DERIVE_KEY_CONTEXT (32) into
                 ctx_key; phase 2 hashes IKM with DERIVE_KEY_MATERIAL (64)
 - Domain bits:  CHUNK_START (1), CHUNK_END (2), PARENT (4), ROOT (8)
============================================================================
```

## core/crypto/ed25519.goose

Source: [core/crypto/ed25519.goose:7](../../core/crypto/ed25519.goose#L7)

```text
=== Ed25519 Signature Engine (core/crypto/ed25519.goose, RFC 8032) ===

  seed -> ed25519_public_key / ed25519_sign / ed25519_sign_with_pub (CT Fe9 comb)
  (pub, msg, sig) -> ed25519_verify (Straus wNAF + strict canonical/E[8] rejection)

Usage:
  let pk = core::ed25519_public_key(seed);
  let sig = core::ed25519_sign_with_pub(seed, pk, msg);
  let ok = core::ed25519_verify(pk, msg, sig);
===
```

## core/crypto/fe25519_internal.goose

Source: [core/crypto/fe25519_internal.goose:6](../../core/crypto/fe25519_internal.goose#L6)

```text
=== Pure-Goose Curve25519 Fe9 Engine (core/crypto/fe25519_internal.goose) ===

  Fe9 (9 limbs: 29,28,28 x 3 = 255 bits; 3-way Karatsuba: 54M mul, 36M sqr)
    -> GeP2 / GeP3 / GeP1P1 / GeCached / GePrecomp
    -> CT 32x8 radix-16 signed comb (ed25519_public_key, ed25519_sign*, x25519_base)
    -> Straus wNAF w=8/w=5 double-scalar mult (ed25519_verify, strict E[8] reject)
    -> CT 16-bit Montgomery scalar arithmetic mod L (sc_reduce, sc_muladd)

Usage:
  let pk = ed25519_public_key_fe9(seed);
===
```

## core/crypto/x25519.goose

Source: [core/crypto/x25519.goose:6](../../core/crypto/x25519.goose#L6)

```text
=== X25519 Key Exchange (core/crypto/x25519.goose, RFC 7748) ===

  scalar -> x25519_base_scalarmult (pure-Goose CT Fe9 comb, u = (Z+Y)/(Z-Y))
  (scalar, point) -> x25519_scalarmult / x25519_shared_secret (rejects all-zero)

Usage:
  let pk = core::x25519_base_scalarmult(sk);
  let ss, ok = core::x25519_shared_secret(sk, peer_pk);
===
```

## core/io/molt.goose

Source: [core/io/molt.goose:4](../../core/io/molt.goose#L4)

```text
============================================================================
Molt Quarantine & In-Flight Operation Gate (core/io/molt.goose)
----------------------------------------------------------------------------
  Free --(molt_arm)--> Live --(molt_begin_drain, pending > 0)--> Draining
   ^                    |                                           |
   |          (drain, pending == 0)                   (last finish_op / bit)
   |                    v                                           v
   `--(molt_reclaim)-- Ready <--------------------------------------'
        (gen = next)

Invariant(molt-quarantine):
  * `generation` stays non-zero across all states (wraps U64_MAX -> 1, U16_MAX -> 1)
    and advances on reclaim so stale handles and late CQEs fail even while Free.
  * New ops and op bits are accepted only while Live; Draining rejects admission
    immediately and waits until both `inflight_ops == 0` and `ops_mask == 0`.
  * `ops_mask` packs mutually exclusive backend flags (RIO rx_inflight / io_uring
    rx_armed share bit 0) plus NOTIF, PBUF, ACCEPT, POLL, CONNECT, and TLS into 1 byte.

Usage:
  var m = core::MoltSlot { .. };
  let gen, ok = core::molt_arm(m);
  let _ = core::molt_begin_op(m); let _ = core::molt_begin_drain(m);
  let _ = core::molt_finish_op(m); let _ = core::molt_reclaim(m);

Non-goals: slot storage, locks, destructors, global counters, crypto imports.
============================================================================
```

## core/io/nest.goose

Source: [core/io/nest.goose:4](../../core/io/nest.goose#L4)

```text
============================================================================
Nest O(1) Intrusive Generational Pool (core/io/nest.goose)
----------------------------------------------------------------------------
  NestSlot<T>[:] + NestFreeState (lazy hw_mark / O(1) free_head stack)
    -> nest_acquire{,_with<T, F>} / nest_arena_acquire{,_with<T, F>} -> NestHandle
    -> nest_lookup / nest_begin_op{,_bit} / nest_begin_drain
    -> nest_finish_op{,_bit} -> nest_reclaim{,_with<T, F>} -> free_head
    -> nest_release{,_with<T, F>} (1-step Live -> Free when inflight == 0 && mask == 0)
    -> nest_arena_trim (drop trailing Free slots, preserve next_gen, rebuild free_head)

  NestFifo intrusive queue sharing `next_idx`:
    -> nest_fifo_push / nest_fifo_pop / nest_fifo_unlink / nest_fifo_unlink_if<T, F>

  next_idx dual use (disjoint by phase):
    Free  -> singly-linked intrusive freelist rooted at NestFreeState.free_head
    Live/Draining/Ready -> -1 (detached), -2 (FIFO tail), >= 0 (FIFO next node)

Invariant(nest-aba-safety):
  * Every handle op verifies `h.generation != 0`, bounds on `h.slot_idx`, and
    `slot.molt.generation == h.generation` before touching slot state.
  * Reclaim runs `molt_reclaim` (advancing `slot.molt.generation`) and rejects
    slots whose `next_idx != -1` (including queued FIFO tails marked `-2`),
    then runs `F(&slot.value)` or `default<T>()` before pushing onto `free_head`.

Usage:
  var slots = [core::NestSlot<i64> { .. }; 16];
  var fs = core::NestFreeState { .. };
  let h, ok = core::nest_acquire(slots[..], fs, 42);
  let _ = core::nest_begin_drain(slots[..], h); let _ = core::nest_reclaim(slots[..], fs, h);

Non-goals: locking, crypto imports, global `root struct` instances.
============================================================================
```

## dns/cache.goose

Source: [dns/cache.goose:6](../../dns/cache.goose#L6)

```text
============================================================================
DNS Cache with TTL, Negative Caching, and SWR (dns/cache.goose)
----------------------------------------------------------------------------
  Cache.entries[..128] + intrusive doubly-linked LRU (lru_head <-> lru_tail)
    -> insert: invalidate conflicts -> find/alloc/evict slot -> place at tail
    -> lookup: scan/match (domain, qtype) -> Fresh / Stale / Expired

Usage:
  var cache = dns::Cache { .. };
  cache.insert(entry);
  let hit, status = cache.lookup("example.com", rfc::DNS_QTYPE_A, now_sec);
============================================================================
```

## dns/doh.goose

Source: [dns/doh.goose:6](../../dns/doh.goose#L6)

```text
============================================================================
DNS over HTTPS Wire Helpers (dns/doh.goose, RFC 8484)
----------------------------------------------------------------------------
  POST: build_query -> application/dns-message body in `out`
  GET:  build_query -> Base64URL encode -> "<server_url>?dns=<b64url>"

Usage:
  var body: u8[..512] = [];
  let ok = dns::build_doh_post_body("example.com", rfc::DNS_QTYPE_A, 1, body);
============================================================================
```

## dns/dot.goose

Source: [dns/dot.goose:7](../../dns/dot.goose#L7)

```text
============================================================================
DNS over TLS Wire Framing & Stream Exchange (dns/dot.goose, RFC 7858)
----------------------------------------------------------------------------
  [u16 BE len][DNS message] <-> encode_dot_frame / decode_dot_frame
  dot_exchange_stream<Io>: build_dot_query -> send -> recv frame -> parse

Usage:
  var frame: u8[..514] = [];
  let ok = dns::build_dot_query("example.com", rfc::DNS_QTYPE_A, 1, frame);
============================================================================
```

## dns/internal.goose

Source: [dns/internal.goose:5](../../dns/internal.goose#L5)

```text
============================================================================
DNS Internal Wire, SVCB & LRU Mechanics (dns/internal.goose)
----------------------------------------------------------------------------
  Wire:   strip_trailing_dot / is_valid_wire_domain / encode_clean_name
          decode_name_with_budget (<=127 hops) / serialize_{header,question}
          parse_{questions,answers,trailing_sections} / skip_*
  SVCB:   parse_https_svc_params_status (ascending SvcParamKey + mandatory)
  Cache:  find_cache_slot / detach_lru / place_entry_at_tail / init_slot

Usage:
  let clean = dns_internal::strip_trailing_dot("example.com.");
  let ok = dns_internal::is_valid_wire_domain(clean);
============================================================================
```

## dns/svcb.goose

Source: [dns/svcb.goose:6](../../dns/svcb.goose#L6)

```text
============================================================================
RFC 9460 HTTPS/SVCB Resource Records (dns/svcb.goose, Type 65)
----------------------------------------------------------------------------
  rdata -> [u16 key][u16 len][value]* (strictly ascending SvcParamKey)
    -> parse_mandatory_svc_param / parse_https_svc_params -> HttpsRecord

Usage:
  var rec = dns::HttpsRecord { .. };
  let ok = rec.parse_https_svc_params(rdata);
============================================================================
```

## dns/wire.goose

Source: [dns/wire.goose:6](../../dns/wire.goose#L6)

```text
============================================================================
RFC 1035 DNS Wire Codec (dns/wire.goose)
----------------------------------------------------------------------------
  [12 B header][questions][answers][authority][additional / EDNS0 OPT]
    -> encode_name / decode_name / build_query{,_edns} / parse_response

Usage:
  var q: u8[..512] = [];
  let ok = dns::build_query("example.com", rfc::DNS_QTYPE_A, 0x1234, q);
============================================================================
```

## grpc/server_dispatch_internal.goose

Source: [grpc/server_dispatch_internal.goose:47](../../grpc/server_dispatch_internal.goose#L47)

```text
=========================================================================
grpc/server_dispatch_internal.goose - gRPC / Connect / gRPC-Web Dispatch
-------------------------------------------------------------------------

  serve_transport_{fn,stage}
    +-> 24 B H2 preface -> serve_h2_mux_transport_{fn,stage}
    |     |
    |     +-> drain_h2_mux_frames -> process_one_mux_frame
    |     |     +-> await_cont lock (cont_buf <= 64 KiB)
    |     |     +-> HEADERS -> odd sid & !goaway_sent & <= 16 streams
    |     |     +-> DATA    -> refund pending_conn_wu on drop/overflow
    |     |     +-> CTRL    -> SETTINGS / PING / WINDOW_UPDATE / GOAWAY
    |     +-> step_ready_mux_streams_{fn,stage}
    |     |     +-> deadline check -> bidi (64-msg budget) / unary
    |     +-> flush_mux_outbound_streams (DATA <= 16384 B)
    |
    +-> H1 request -> serve_web_http1_transport_{fn,stage}
          (legacy GET /shutdown gated by server.allow_shutdown_route)

  GrpcH2MuxState owns per-conn slabs (rx_slabs, tx_slabs, 32 KiB each,
  GRPC_H2_MAX_CONN_RX_BYTES = 16 MiB) with zero global mutable state.

=========================================================================
```

## http/altsvc.goose

Source: [http/altsvc.goose:9](../../http/altsvc.goose#L9)

```text
=== Alt-Svc Parser and Origin Cache (http/altsvc.goose, RFC 7838) ===

  Alt-Svc field -> parse_altsvc_header -> AltSvcEndpoint[]
    -> AltSvcCache.update / lookup_proto / lookup_h3
    -> record_failure / record_success / is_broken (backoff)
    -> format_altsvc_header

Usage:
  var eps: http::AltSvcEndpoint[..8] = [];
  let ok, clear = http::parse_altsvc_header("h3=\":443\"; ma=86400", eps);
===
```

## http/bhttp.goose

Source: [http/bhttp.goose:6](../../http/bhttp.goose#L6)

```text
=== Binary HTTP Codec (http/bhttp.goose, RFC 9292) ===

  known-length (0/1) & indeterminate-length (2/3) framing
    -> bhttp_encode_{request,response}{,_indeterminate}
    -> bhttp_decode_{request,response} (+ 1xx info & trailers)

Usage:
  var wire: u8[..8192] = [];
  let n = http::bhttp_encode_request(req, wire);
===
```

## http/bind.goose

Source: [http/bind.goose:5](../../http/bind.goose#L5)

```text
=== Declarative Request Binding (http/bind.goose) ===

  Request -> bind_{query,headers,params,cookies,json{,_strict}}
    -> ingest_dto (const for over dto::* field wrappers)
    -> validate / validate_code -> ValidationProblem

Usage:
  var dto_val = MyQuery { .. };
  let ok = http::bind_query(req, dto_val);
===
```

## http/cache/cache_control.goose

Source: [http/cache/cache_control.goose:6](../../http/cache/cache_control.goose#L6)

```text
=== Cache-Control & Pragma Parser (http/cache/cache_control.goose, RFC 9111) ===

  HeaderMap / field text -> parse_cache_control_{str,headers{,_spill}}
    -> CacheControl (bitmask flags + delta-seconds)
    -> is_* / has_* / is_private_field / is_no_cache_field

Usage:
  let cc = http::parse_cache_control_headers(resp.headers);
  let no_store = http::is_no_store(cc);
===
```

## http/cache/cache_groups.goose

Source: [http/cache/cache_groups.goose:8](../../http/cache/cache_groups.goose#L8)

```text
=== HTTP Cache Groups (http/cache/cache_groups.goose, RFC 9875) ===

  Cache-Groups / Cache-Group-Invalidation
    -> parse_cache_group_list -> CacheGroupTag[..32]
    -> entry_has_group / invalidate_group / serialize_cache_group_list

Usage:
  var tags: http::CacheGroupTag[..32] = [];
  let ok = http::parse_cache_group_list("\"assets\"", tags);
===
```

## http/cache/engine.goose

Source: [http/cache/engine.goose:7](../../http/cache/engine.goose#L7)

```text
=== HTTP Cache Engine (http/cache/engine.goose, RFC 9111) ===

  Request -> lookup -> LookupDecision (Hit / Revalidate / Miss)
  Response -> on_response -> store / freshen 304 / invalidate
  CacheWriters coordinates single-flight collapsing and lock expiry

Usage:
  let dec = cache.lookup(req, now_sec);
  let rdec = cache.on_response(req, resp, ts);
===
```

## http/cache/freshness.goose

Source: [http/cache/freshness.goose:7](../../http/cache/freshness.goose#L7)

```text
=== Cache Freshness Calculator (http/cache/freshness.goose, RFC 9111) ===

  CacheTimestamps + CacheControl + HeaderMap
    -> parse_age_header -> compute_{apparent,current}_age
    -> compute_freshness_lifetime -> evaluate_freshness

Usage:
  let m = http::evaluate_freshness(resp_cc, req_cc, resp.headers, ts);
===
```

## http/cache/internal.goose

Source: [http/cache/internal.goose:5](../../http/cache/internal.goose#L5)

```text
=== Cache Internal Helpers (http/cache/internal.goose) ===

  Shared helpers for wing_http cache modules (wing_http_internal):
    directive parsing, LRU list ops, URL canonicalization,
    range slicing, Vary matching, and header strip checks

Usage:
  let h = http_internal::hash_fnv1a(canon_url);
===
```

## http/cache/store_internal.goose

Source: [http/cache/store_internal.goose:5](../../http/cache/store_internal.goose#L5)

```text
=== Cache Store Internal Helpers (http/cache/store_internal.goose) ===

  Cache and ScalableCache mutation helpers (wing_http_internal):
    writer lock acquisition, cacheability checks, 304 freshening,
    stale-if-error fallback, upsert, and unsafe-method invalidation

Usage:
  let ok = http_internal::is_response_cacheable(opts, req_cc, req.headers, resp, rcc);
===
```

## http/cache/validators.goose

Source: [http/cache/validators.goose:7](../../http/cache/validators.goose#L7)

```text
=== Conditional Validators & Vary (http/cache/validators.goose, RFC 9110/9111) ===

  ETag -> parse_etag -> {weak,strong}_eq / match_if_{,none_}match
  If-Range -> evaluate_cache_if_range
  Vary -> record_vary_snapshot -> matches_vary / sanitize_for_storage

Usage:
  let tag = http::parse_etag("\"abc\"");
  let matched = http::match_if_none_match("\"abc\"", tag);
===
```

## http/client_cert.goose

Source: [http/client_cert.goose:7](../../http/client_cert.goose#L7)

```text
=== Client-Cert Header Codec (http/client_cert.goose, RFC 9440) ===

  SFV Byte Sequence <-> parse_client_cert / encode_client_cert
  SFV List -> parse_client_cert_chain (up to 4 DER certs, <= 4096 B each)

Usage:
  var der: u8[..4096] = [];
  let ok = http::parse_client_cert(":aGVsbG8=:", der);
===
```

## http/codec_internal.goose

Source: [http/codec_internal.goose:5](../../http/codec_internal.goose#L5)

```text
=== Codec Internal Helpers (http/codec_internal.goose) ===

  Shared helpers for bhttp, client_cert, compression_dict,
  digest_fields, and ohttp (namespace wing_http_internal)

Usage:
  let digest, ok = http_internal::compute_digest_bytes(body, "sha-256");
===
```

## http/compression_dict.goose

Source: [http/compression_dict.goose:11](../../http/compression_dict.goose#L11)

```text
=== Compression Dictionary Transport (http/compression_dict.goose, RFC 9842) ===

  Use-As-Dictionary -> parse_use_as_dictionary_header -> DictionaryCache
  lookup -> format_{available_dictionary,dictionary_id}_header
  body <-> {encode,decode}_{dcz,dcb}_{frame,header}

Usage:
  let params, ok = http::parse_use_as_dictionary_header(hdr_val);
===
```

## http/contract.goose

Source: [http/contract.goose:6](../../http/contract.goose#L6)

```text
=========================================================================
Endpoint Contract Flow (shared across http, server, and client)

  endpoint / query_endpoint / body_endpoint
    -> EndpointSpec<Params, Query, ReqBody, ResBody>
         +-> server/app.goose: handle_{empty,json,query}, {empty,query,json}_route
         +-> client/contract.goose: build_contract_request, call_{endpoint,get,query,body}
=========================================================================
```

## http/digest_fields.goose

Source: [http/digest_fields.goose:7](../../http/digest_fields.goose#L7)

```text
=== HTTP Digest Fields (http/digest_fields.goose, RFC 9530) ===

  Request/Response body -> set_{content,repr}_digest / format_digest_field_value
  Wire headers -> verify_{request,response}_{content,repr}_digest
  Chunked stream -> begin/update/finish_streaming_digest & HashingSink

Usage:
  let ok = http::set_content_digest(req, "sha-256");
  let valid = http::verify_request_content_digest(req);
===
```

## http/dto.goose

Source: [http/dto.goose:6](../../http/dto.goose#L6)

```text
=== DTO Extractor Wrappers (http/dto.goose, namespace wing_dto) ===

  Field wrappers inspected via const for in http/bind.goose:
    Path / Query / Header / Cookie / Bearer / ClientIp / NonEmpty / Positive

Usage:
  struct GetUser { id: dto::Path<i64> = default<dto::Path<i64>>(), }
===
```

## http/early_hints.goose

Source: [http/early_hints.goose:9](../../http/early_hints.goose#L9)

```text
=== 103 Early Hints & CASPER (http/early_hints.goose, RFC 8297) ===

  Link header -> parse_link_header / parse_early_hints -> format_early_hints_http1
  Asset cache -> CasperSet -> casper_lookup_and_insert / {encode,decode}_casper_cookie

Usage:
  let hints, ok = http::parse_early_hints(103, link_val);
===
```

## http/ext_internal.goose

Source: [http/ext_internal.goose:5](../../http/ext_internal.goose#L5)

```text
=== HTTP Extension Internal Helpers (http/ext_internal.goose) ===

  Shared helpers for altsvc, early_hints (CASPER), and targeted_cache
  (namespace wing_http_internal)

Usage:
  let ok = http_internal::parse_named_cache_control(map, "cdn-cache-control", cc);
===
```

## http/forwarded.goose

Source: [http/forwarded.goose:7](../../http/forwarded.goose#L7)

```text
=== Forwarded Header Codec (http/forwarded.goose, RFC 7239) ===

  wire header -> parse_forwarded_{element,header} -> ForwardedElement[..8]
  ForwardedElement -> format_forwarded_element / append_forwarded_header

Usage:
  var hops: http::ForwardedElement[..8] = [];
  let n = http::parse_forwarded_header("for=192.0.2.60;proto=https", hops);
===
```

## http/headers.goose

Source: [http/headers.goose:8](../../http/headers.goose#L8)

```text
=== HTTP header storage and overflow layout ===

  HeaderMap (value; caller-owned)                OverflowArena (root; per-connection)
  +--------------------------------------+       +-------------------------------------+
  | raw_buf: u8[..8192]                  |       | spill_raw: u8[>..]                  |
  |   name/value bytes for STACK entries |       |   name/value bytes for ARENA        |
  | entries: HeaderEntry[..128]          |       |   entries                           |
  |   reserved selects raw_buf/spill_raw |       | spill_entries: HeaderEntry[>..]     |
  |   next_idx chains duplicate names    |       |   reserved = HEADER_SRC_ARENA       |
  | inline_slots[64] -> first entry index|       | spill_url: u8[>..] (URL parse)      |
  |   0xFF = absent; chain heads         |       +-------------------------------------+
  | header_contains_comma[] mirrors flags|                        ^
  | bloom: negative pre-filter           |                        |
  +--------------------------------------+                        |
      | STACK offsets index raw_buf                              |
      +-- ARENA entries (in entries or spill_entries) -----------+

Ownership and lifetime: no heap. HeaderMap and OverflowArena are values
whose capacities persist across keep-alive resets. ARENA offsets always
index arena.spill_raw even when the HeaderEntry sits in map.entries, so pass
the matching arena to spill-aware accessors and keep it alive while any view
is used. reset_for_keep_alive clears entries and zeroizes raw_buf;
reset_overflow_arena zeroizes spill_raw and spill_url before clearing.

Usage:
  var headers = http::HeaderMap { .. };
  let err = http::parse_request_headers(raw_wire, headers);
===
```

## http/headers/chunked.goose

Source: [http/headers/chunked.goose:5](../../http/headers/chunked.goose#L5)

```text
=== Chunked Transfer Coding (http/headers/chunked.goose, RFC 9112) ===

  wire bytes -> parse_chunk_size_hex -> parse_chunk_extensions
    -> decode_chunked_body{,_with_trailers} -> body + trailers
  payload -> encode_chunk / encode_chunk_end / encode_chunked_payload

Usage:
  var body: u8[>..] = [];
  let consumed, err = http::decode_chunked_body(wire, body);
===
```

## http/headers/chunked_fsm.goose

Source: [http/headers/chunked_fsm.goose:8](../../http/headers/chunked_fsm.goose#L8)

```text
=== Streaming Chunked FSM (http/headers/chunked_fsm.goose, RFC 9112) ===

  64-bit state register: hex size -> extensions -> data -> CRLF -> trailers
    -> new_chunk_fsm_decoder -> chunk_fsm_feed -> YieldChunk / Done / Error

Usage:
  var dec = http_internal::new_chunk_fsm_decoder();
  let status, used, slice = http_internal::chunk_fsm_feed(dec, buf);
===
```

## http/headers/internal.goose

Source: [http/headers/internal.goose:5](../../http/headers/internal.goose#L5)

```text
=== Header Storage Internal Helpers (http/headers/internal.goose) ===

  Shared helpers for http/headers.goose (namespace wing_http_internal):
    SipHash Bloom hash, status/header line parsing, chain rebuild,
    in-place overwrite, 304 merge checks, and header byte sanitization

Usage:
  let h = http_internal::bloom_hash("host");
===
```

## http/headers/lexical.goose

Source: [http/headers/lexical.goose:5](../../http/headers/lexical.goose#L5)

```text
=== Header Lexical Validation (http/headers/lexical.goose, RFC 9110/9112/9113) ===

  SWAR scans -> swar_to_lower_64 / is_valid_token_swar / scan_header_field_*
  validators -> is_valid_header_{name,name_h2,value}
    / validate_{content_length,transfer_encoding}_value

Usage:
  let ok = http::is_valid_header_name("Content-Type");
===
```

## http/headers/perfect_hash.goose

Source: [http/headers/perfect_hash.goose:7](../../http/headers/perfect_hash.goose#L7)

```text
=== Well-Known Header Dispatch (http/headers/perfect_hash.goose) ===

  (name.len, lowercase name[0]) -> identify_known_header -> KnownHeaderId
    -> header_id_to_bit (32-bit presence mask flag)

Usage:
  let id = http::identify_known_header("Content-Length");
  let bit = http::header_id_to_bit(id);
===
```

## http/headers/wire_internal.goose

Source: [http/headers/wire_internal.goose:5](../../http/headers/wire_internal.goose#L5)

```text
=== Header Wire Internal Helpers (http/headers/wire_internal.goose) ===

  Low-level helpers for chunked decoding and HeaderMap (wing_http_internal):
    chunk hex/ext scanners, obs-fold handling, entry chaining, well-known LUTs

Usage:
  let ok = http_internal::has_embedded_nulls(raw_line);
===
```

## http/hsts.goose

Source: [http/hsts.goose:11](../../http/hsts.goose#L11)

```text
=== HSTS Engine & Preload Cache (http/hsts.goose, RFC 6797) ===

  Strict-Transport-Security -> parse_hsts_header -> HstsCache
  http:// URL -> is_hsts_host -> hsts_upgrade_url -> https:// URL
  persistence -> save_hsts_cache / load_hsts_cache

Usage:
  let d, ok = http::parse_hsts_header("max-age=31536000; includeSubDomains");
===
```

## http/hsts_nvs_internal.goose

Source: [http/hsts_nvs_internal.goose:5](../../http/hsts_nvs_internal.goose#L5)

```text
=== HSTS & No-Vary-Search Internal Helpers (http/hsts_nvs_internal.goose) ===

  Shared helpers for http/hsts.goose and http/novarysearch.goose
  (namespace wing_http_internal): preload match, arena compaction,
  authority splitting, SFV dict member parse, and query normalization

Usage:
  let ok = http_internal::is_valid_hsts_hostname("example.com");
===
```

## http/incremental.goose

Source: [http/incremental.goose:7](../../http/incremental.goose#L7)

```text
=== Incremental Forwarding Header (http/incremental.goose, RFC 10036) ===

  SFV boolean -> parse_incremental_header / is_incremental_requested
  output -> append_incremental_header / format_incremental_*_proxy_status

Usage:
  let inc, ok = http::parse_incremental_header("?1");
===
```

## http/internal.goose

Source: [http/internal.goose:5](../../http/internal.goose#L5)

```text
=== Multipart & Range Internal Helpers (http/internal.goose) ===

  Shared helpers for http/multipart.goose (namespace wing_http_internal):
    boundary validation/scanning, part metadata parsing,
    range normalization, coalescing, bounds checks, and multipart ranges

Usage:
  let ok = http_internal::validate_raw_boundary_chars("----bound");
===
```

## http/json_codec.goose

Source: [http/json_codec.goose:6](../../http/json_codec.goose#L6)

```text
=== Reflective JSON & Query Codec (http/json_codec.goose) ===

  value -> to_json / encode_json_struct (const for + UFCS)
  JSON -> prevalidate_json_document -> from_json / decode_json_struct
  query -> query_parse / query_bind_field / query_format

Usage:
  var out: u8[>..] = [];
  http::to_json(item, out);
===
```

## http/json_helpers.goose

Source: [http/json_helpers.goose:6](../../http/json_helpers.goose#L6)

```text
=== Application JSON Helpers (http/json_helpers.goose) ===

  DOM paths -> json_path / json_{str_or,str_into,i64_or,bool_or}
  lenient decode -> from_json_lenient
  streaming write -> json_writer -> begin_obj / field_* / end_obj

Usage:
  var w = http::json_writer(out);
  w.begin_obj(); w.field_str("ok", "true"); w.end_obj();
===
```

## http/layers.goose

Source: [http/layers.goose:6](../../http/layers.goose#L6)

```text
=== HTTP Middleware Layers (http/layers.goose) ===

  DefaultHeaderLayer: on_request injects missing static header
  HstsUpgradeLayer: on_request upgrades http://, on_response updates cache
  is_retryable_request: checks safe/idempotent retry eligibility

Usage:
  var layer = http::DefaultHeaderLayer { name: "X-App", value: "wing" };
  let verdict = http::on_request(layer, req, res);
===
```

## http/message_internal.goose

Source: [http/message_internal.goose:5](../../http/message_internal.goose#L5)

```text
=== Message & Codec Internal Helpers (http/message_internal.goose) ===

  Shared helpers for bind, mime, problem, request, response, and
  compression_dict (namespace wing_http_internal)

Usage:
  let tok, ok = http_internal::extract_bearer_token("Bearer abc");
===
```

## http/meta_internal.goose

Source: [http/meta_internal.goose:5](../../http/meta_internal.goose#L5)

```text
=== Metadata Header Internal Helpers (http/meta_internal.goose) ===

  Shared helpers for forwarded, priority, security_txt, server_timing,
  status_diagnostics, and trace (namespace wing_http_internal)

Usage:
  let ok = http_internal::is_valid_tracestate_key("vendor@tenant");
===
```

## http/mime.goose

Source: [http/mime.goose:7](../../http/mime.goose#L7)

```text
=== Media Types & Content-Disposition (http/mime.goose, RFC 9110/6266/7578) ===

  header value -> parse_{media_type,content_disposition} -> MediaType
    -> param / has_param / is_multipart / boundary / charset / filename
  quoted-string -> strict_unquote / decode_rfc5987_ext_value

Usage:
  let mt, ok = http::parse_media_type("text/plain; charset=utf-8");
===
```

## http/multipart.goose

Source: [http/multipart.goose:6](../../http/multipart.goose#L6)

```text
=== Multipart Form-Data & Byte Ranges (http/multipart.goose, RFC 7578/9110) ===

  upload -> new_multipart_writer -> write_{field,file} -> finish
  parse -> parse_multipart / {init,feed,finish}_multipart_stream
  ranges -> parse_range_header / evaluate_if_range / serve_range_request

Usage:
  let msg, err = http::parse_multipart(body, boundary);
===
```

## http/negotiate.goose

Source: [http/negotiate.goose:5](../../http/negotiate.goose#L5)

```text
=== Content Negotiation (http/negotiate.goose, RFC 9110 Section 12.5) ===

  qvalue -> parse_qvalue_{token,milliths}
  headers -> negotiate_{accept,encoding,language} -> selected offer

Usage:
  let q, ok = http::parse_qvalue_token("0.8");
===
```

## http/novarysearch.goose

Source: [http/novarysearch.goose:8](../../http/novarysearch.goose#L8)

```text
=== No-Vary-Search Normalization (http/novarysearch.goose, W3C NVS) ===

  header -> parse_no_vary_search -> NoVarySearch
  query -> is_param_ignored / normalize_query_for_cache
  compare -> are_urls_nvs_equivalent

Usage:
  let nvs, ok = http::parse_no_vary_search("params=(\"utm_source\")");
===
```

## http/ohttp.goose

Source: [http/ohttp.goose:7](../../http/ohttp.goose#L7)

```text
=== Oblivious HTTP (http/ohttp.goose, RFC 9458) ===

  keys -> parse_ohttp_key_config{,s} -> OhttpKeyConfig
  req/res -> ohttp_{seal,open}_{request,response} (+ replay/strike checks)
  bhttp helpers -> ohttp_{seal,open}_bhttp_{request,response}

Usage:
  var cfg = http::OhttpKeyConfig { .. };
  let ok = http::parse_ohttp_key_config(raw_key_cfg, cfg);
===
```

## http/priority.goose

Source: [http/priority.goose:7](../../http/priority.goose#L7)

```text
=== Extensible HTTP Priority (http/priority.goose, RFC 9218) ===

  header -> parse_priority -> PriorityParam (urgency 0..7, incremental)
  PriorityParam -> serialize_priority / priority_default / priority_is_default

Usage:
  let prio, ok = http::parse_priority("u=1, i");
===
```

## http/problem.goose

Source: [http/problem.goose:6](../../http/problem.goose#L6)

```text
=== Problem Details & Validation (http/problem.goose, RFC 9457) ===

  ProblemDetails <-> parse_problem_details / serialize_problem_details
  Response -> {new,write}_problem_response / respond_problem
  ValidationProblem -> check_field / serialize_validation_problem

Usage:
  http::respond_problem(res, 404, "Not Found", "Item missing");
===
```

## http/range_resume.goose

Source: [http/range_resume.goose:5](../../http/range_resume.goose#L5)

```text
=== Conditional Range Resumption (http/range_resume.goose, RFC 9110) ===

  strong ETag -> is_strong_etag_validator -> arm_range_resume
    -> RangeResumeTracker -> build_range_resume_headers (Range + If-Match)

Usage:
  var tr = http::RangeResumeTracker { .. };
  let ok = http::arm_range_resume(tr, "\"v1\"", 1024);
===
```

## http/request.goose

Source: [http/request.goose:6](../../http/request.goose#L6)

```text
=== HTTP Request Model (http/request.goose, RFC 9110) ===

  builders -> new_{request,get,post} / bearer / query / json / basic_auth
  headers -> header / set_header / try_set_header / remove_header
  helpers -> path_slice / query_param / rewind_body / reset_request

Usage:
  let req = http::new_get("https://example.com/items");
  let host = req.header("Host");
===
```

## http/response.goose

Source: [http/response.goose:5](../../http/response.goose#L5)

```text
=== HTTP Response Model (http/response.goose, RFC 9110) ===

  inspectors -> status / is_success / is_redirect / header / has_header
  decoding -> decode_body{,_with_dictionary} / json / decode_json
  builders -> respond_{text,json,html,bytes,no_content,not_found,redirect}

Usage:
  var res = http::Response { .. };
  http::respond_text(res, 200, "ok");
===
```

## http/resumable_upload.goose

Source: [http/resumable_upload.goose:7](../../http/resumable_upload.goose#L7)

```text
=== Resumable Uploads (http/resumable_upload.goose, draft-14) ===

  init_resumable_upload -> format_upload_creation_request
    -> handle_creation_response -> format_upload_chunk_request
    -> handle_chunk_response / offset query / cancel request

Usage:
  let st = http::init_resumable_upload(4096, 1024);
===
```

## http/secret.goose

Source: [http/secret.goose:5](../../http/secret.goose#L5)

```text
=== Secret Redaction & Zeroization Hooks (http/secret.goose) ===

  core::Secret<B> overloads for http/json_codec.goose:
    zeroize_if_secret / encode_json_field_unredacted / decode / query hooks

Usage:
  http::zeroize_if_secret(secret_field);
===
```

## http/security_txt.goose

Source: [http/security_txt.goose:6](../../http/security_txt.goose#L6)

```text
=== security.txt Codec (http/security_txt.goose, RFC 9116) ===

  path check -> is_security_txt_path
  document <-> parse_security_txt / format_security_txt -> SecurityTxt

Usage:
  let sec = http::parse_security_txt(raw_doc, now_epoch);
===
```

## http/server_timing.goose

Source: [http/server_timing.goose:5](../../http/server_timing.goose#L5)

```text
=== W3C Server-Timing Recorder (http/server_timing.goose) ===

  ServerTimingRecorder -> start_span / end_span / record_duration_ns
    -> format_server_timing / emit_server_timing

Usage:
  var rec = http::ServerTimingRecorder { .. };
  let idx = rec.start_span("db", 1000);
===
```

## http/sfv.goose

Source: [http/sfv.goose:7](../../http/sfv.goose#L7)

```text
=== Structured Field Values (http/sfv.goose, RFC 8941/9651) ===

  decode -> parse_sf_{item,list,dict} / parse_sfv_{key,item,list,dict}
  encode -> sf_serialize_{item,parameters,inner_list,dict_entry,list,dict}
  inspect -> sf_dict_get_{int,bool,token,string} / sf_dict_has_key

Usage:
  let item, ok = http::parse_sf_item("?1;foo=bar");
===
```

## http/sfv_sig_internal.goose

Source: [http/sfv_sig_internal.goose:5](../../http/sfv_sig_internal.goose#L5)

```text
=== SFV Parser Internal Helpers (http/sfv_sig_internal.goose) ===

  Low-level SFV lexical parsers for http/sfv.goose and signatures
  (namespace wing_http_internal): bare items, keys, params, UTF-8 DFA

Usage:
  let pos = http_internal::sf_skip_ws(raw, 0);
===
```

## http/sfv_wire_internal.goose

Source: [http/sfv_wire_internal.goose:5](../../http/sfv_wire_internal.goose#L5)

```text
=== SFV Wire Internal Helpers (http/sfv_wire_internal.goose) ===

  Sfv* typed parser and serializer helpers for http/sfv.goose
  (namespace wing_http_internal): params, inner lists, dict upserts

Usage:
  let ok = http_internal::skip_sfv_parameters(raw, cursor);
===
```

## http/sig_internal.goose

Source: [http/sig_internal.goose:5](../../http/sig_internal.goose#L5)

```text
=== HTTP Signatures Internal Helpers (http/sig_internal.goose, RFC 9421) ===

  Signature base, component parsing, timestamp checks, header attach,
  and SFV wire parameter checks (namespace wing_http_internal)

Usage:
  let spec = http_internal::parse_sig_component_spec("\"@method\"");
===
```

## http/signatures.goose

Source: [http/signatures.goose:9](../../http/signatures.goose#L9)

```text
=== HTTP Message Signatures (http/signatures.goose, RFC 9421) ===

  base -> build_signature_base -> compute_raw_signature
  sign -> sign_{request,response}{,_with,_ed25519}
  verify -> verify_{signature,response_signature}{,_with,_ed25519}

Usage:
  let ok = http::sign_request_ed25519(req, "k1", priv_key);
===
```

## http/status_diagnostics.goose

Source: [http/status_diagnostics.goose:7](../../http/status_diagnostics.goose#L7)

```text
=== Cache-Status & Proxy-Status (http/status_diagnostics.goose, RFC 9211/9209) ===

  Cache-Status <-> parse_cache_status_header / format_cache_status
  Proxy-Status <-> parse_proxy_status_header / format_proxy_status

Usage:
  var entries: http::CacheStatusEntry[..8] = [];
  let n = http::parse_cache_status_header("edge; hit", entries);
===
```

## http/targeted_cache.goose

Source: [http/targeted_cache.goose:6](../../http/targeted_cache.goose#L6)

```text
=== Targeted Cache-Control (http/targeted_cache.goose, RFC 9213) ===

  <target>-Cache-Control > CDN-Cache-Control > Cache-Control
    -> check_target_cache_control / parse_targeted_cache_control_headers

Usage:
  let cc = http::parse_targeted_cache_control_headers(resp.headers, "cdn");
===
```

## http/trace.goose

Source: [http/trace.goose:7](../../http/trace.goose#L7)

```text
=== W3C Trace Context Codec (http/trace.goose) ===

  traceparent <-> parse_traceparent / format_traceparent / new_traceparent
  tracestate <-> parse_tracestate / format_tracestate / tracestate_{get,set}

Usage:
  let tp, ok = http::parse_traceparent(raw_tp);
===
```

## http2/connection.goose

Source: [http2/connection.goose:6](../../http2/connection.goose#L6)

```text
============================================================================
HTTP/2 Connection & RFC 9218 Scheduler (http2/connection.goose)
----------------------------------------------------------------------------
  Connection (streams, flow-control windows, TokenBucket flood defenses)
    -> on_ingress_frame_header / on_data_frame_received / apply_*
    -> enqueue_stream_send_bytes -> schedule_next_write (urgency 0..7)

Usage:
  var conn = http2::new_h2_connection(now_ms, 8192, false);
  let err = conn.on_ingress_frame_header(hdr, now_ms);
============================================================================
```

## http2/edge_session_frames.goose

Source: [http2/edge_session_frames.goose:4](../../http2/edge_session_frames.goose#L4)

```text
============================================================================
HTTP/2 edge framing and header/pseudo-header materialization helpers.
----------------------------------------------------------------------------
  Split by protocol concern; shares the parent module namespace and imports.

Usage:
  Internal helpers are resolved through the parent package namespace.
============================================================================
```

## http2/edge_session_ingress.goose

Source: [http2/edge_session_ingress.goose:4](../../http2/edge_session_ingress.goose#L4)

```text
============================================================================
HTTP/2 edge frame ingress handlers and preface/partial-frame reassembly.
----------------------------------------------------------------------------
  Split by protocol concern; shares the parent module namespace and imports.

Usage:
  Internal helpers are resolved through the parent package namespace.
============================================================================
```

## http2/edge_session_outbound.goose

Source: [http2/edge_session_outbound.goose:4](../../http2/edge_session_outbound.goose#L4)

```text
============================================================================
HTTP/2 edge outbound HPACK response helpers and data transmission scheduling.
----------------------------------------------------------------------------
  Split by protocol concern; shares the parent module namespace and imports.

Usage:
  Internal helpers are resolved through the parent package namespace.
============================================================================
```

## http2/edge_session_state.goose

Source: [http2/edge_session_state.goose:4](../../http2/edge_session_state.goose#L4)

```text
============================================================================
HTTP/2 edge session slot, arena, and pool lifecycle helpers.
----------------------------------------------------------------------------
  Split by protocol concern; shares the parent module namespace and imports.

Usage:
  Internal helpers are resolved through the parent package namespace.
============================================================================
```

## http2/frames.goose

Source: [http2/frames.goose:8](../../http2/frames.goose#L8)

```text
============================================================================
HTTP/2 Extension Frames (http2/frames.goose, RFC 8336, RFC 7838)
----------------------------------------------------------------------------
  ORIGIN (0x0C, stream 0): [u16 len][ASCII origin]*
  ALTSVC (0x0A):           [u16 origin_len][origin][alt-svc field value]

Usage:
  let frame, err = http2::parse_altsvc_frame(payload, stream_id);
============================================================================
```

## http2/frames_internal.goose

Source: [http2/frames_internal.goose:5](../../http2/frames_internal.goose#L5)

```text
============================================================================
Internal HTTP/2 Frame Codecs & Checks (http2/frames_internal.goose)
----------------------------------------------------------------------------
  BE readers: h2_read_be_{u16,u24,u32}
  ORIGIN:     decode_origin_slice / is_valid_h2_origin_entry / {sum,encode}_origin*
  ALTSVC:     calc_altsvc_payload_len / encode_altsvc_payload
  Framing:    validate_frame_type_length

Usage:
  let len = h2_internal::h2_read_be_u24(buf);
============================================================================
```

## http2/framing.goose

Source: [http2/framing.goose:6](../../http2/framing.goose#L6)

```text
============================================================================
HTTP/2 9-Byte Framing & Priority (http2/framing.goose, RFC 9113, RFC 9218)
----------------------------------------------------------------------------
  [24-bit len][u8 type][u8 flags][R:1 | 31-bit stream_id]
    -> parse_frame_header / encode_frame_header{,_to} / validate_*
    -> extract_{padded,headers}_frame_payload / {parse,encode}_priority_update_payload

Usage:
  let hdr, err = http2::parse_frame_header(wire_buf, 16384);
============================================================================
```

## http2/hpack.goose

Source: [http2/hpack.goose:26](../../http2/hpack.goose#L26)

```text
=========================================================================
http2/hpack.goose - HPACK Codec, Dynamic Table & Slot Pool (RFC 7541)
-------------------------------------------------------------------------

  DynamicTable (FIFO ring, 2048 entries, 65536 B arena)
    entries[head] (oldest) ... entries[(head+count-1) & 2047] (newest)
    arena:   [... compact_hpack_arena shifts left: dst_off < src_off ...]
    hash:    HpackHashTable { slots: u16[256], generations: u8[256] }
             lookup checks entry_ref, dist < count, !never_index, ct_eq
    gen:     u8 skips 0, wraps 255 -> 1 (hpack_internal.goose)

  decode_hpack_to_map_impl
    +-> decode_hpack_to_map_loop (<=16 size updates at block start only)
    |     +-> insert_header mutates dt (kept synced on stream PROTOCOL_ERROR)
    |     +-> cookie join sets HEADER_FLAG_SENSITIVE + secure_zeroize
    +-> defer restores dt on COMPRESSION_ERROR/ENHANCE_YOUR_CALM and clears
        out_pseudo/out_headers/out_arena on every error exit

  encode_hpack_field
    +-> NeverIndexed disables Huffman (eff_huffman = false)

  g_hpack_slots (grow-only core::NestSlot<PooledHpackState>[>..], cap 4096)
    +-> g_hpack_free (core::NestFreeState O(1) freelist & generation counter)

Usage:
  var dt = http2::new_dynamic_table(4096);
  let err = http2::decode_hpack_to_map(dt, block, pseudo, headers);
=========================================================================
```

## http2/hpack_internal.goose

Source: [http2/hpack_internal.goose:5](../../http2/hpack_internal.goose#L5)

```text
============================================================================
Internal HPACK Table & Field Validators (http2/hpack_internal.goose)
----------------------------------------------------------------------------
  Table:     compute_hpack_hash_slot / next_hpack_generation / pack_header_into_arena
             compact_hpack_arena / evict_oldest_entry / hpack_hash_lookup / find_*
  Decode:    decode_hpack_field_step_{impl,with_scratch} / join_existing_cookie_impl
  Validate:  validate_{h2_field_*,pseudo_*,regular_header_slices} / is_{forbidden,valid}_*
  Usage:     let ok = h2_internal::validate_h2_field_name(name);
============================================================================
```

## http2/hpack_tables_internal.goose

Source: [http2/hpack_tables_internal.goose:5](../../http2/hpack_tables_internal.goose#L5)

```text
============================================================================
Internal HPACK Static Table & Ring Constants (http2/hpack_tables_internal.goose)
----------------------------------------------------------------------------
  HPACK_STATIC_TABLE[62] (RFC 7541 Appendix A)
    -> get_hpack_static_field(idx) / find_hpack_static_field(name, val)

Usage:
  let field, ok = h2_internal::get_hpack_static_field(2);
============================================================================
```

## http2/internal.goose

Source: [http2/internal.goose:5](../../http2/internal.goose#L5)

```text
============================================================================
Internal HTTP/2 Connection & Scheduler Helpers (http2/internal.goose)
----------------------------------------------------------------------------
  Ingress:   validate_h2_{continuation_state,empty_frame_streak}
             check_h2_control_frame_flood / handle_h2_{headers,push_promise,rst_stream}_*
  Scheduler: {link,unlink}_stream_to_urgency_bucket / refresh_active_urgency_buckets
             apply_urgency_anti_starvation / scan_urgency_mask_for_write / idle prio

Usage:
  let closed = h2_internal::is_closed_stream_id(conn, stream_id);
============================================================================
```

## http2/server_session.goose

Source: [http2/server_session.goose:6](../../http2/server_session.goose#L6)

```text
============================================================================
Sans-IO HTTP/2 Edge Server Session (http2/server_session.goose)
----------------------------------------------------------------------------
  H2EdgeSession (wire_in 16 KiB, wire_out 144 KiB, pooled 64 KiB header blocks)
    -> feed bytes -> h2_edge_poll_event{,_spill,_view}
    -> h2_edge_send_headers{,_spill} (HEADERS + CONTINUATION)

Usage:
  var ev = http2::H2EdgeEvent { .. };
  let has_ev = http2::h2_edge_poll_event(sess, ev);
============================================================================
```

## http3/edge_session_events.goose

Source: [http3/edge_session_events.goose:4](../../http3/edge_session_events.goose#L4)

```text
============================================================================
HTTP/3 edge QPACK stream handling and event queue delivery.
----------------------------------------------------------------------------
  Split by protocol concern; shares the parent module namespace and imports.

Usage:
  Internal helpers are resolved through the parent package namespace.
============================================================================
```

## http3/edge_session_response.goose

Source: [http3/edge_session_response.goose:4](../../http3/edge_session_response.goose#L4)

```text
============================================================================
HTTP/3 edge response header/trailer encoding and QPACK control helpers.
----------------------------------------------------------------------------
  Split by protocol concern; shares the parent module namespace and imports.

Usage:
  Internal helpers are resolved through the parent package namespace.
============================================================================
```

## http3/edge_session_state.goose

Source: [http3/edge_session_state.goose:4](../../http3/edge_session_state.goose#L4)

```text
============================================================================
HTTP/3 edge session slot, pool, and unidirectional-stream state helpers.
----------------------------------------------------------------------------
  Split by protocol concern; shares the parent module namespace and imports.

Usage:
  Internal helpers are resolved through the parent package namespace.
============================================================================
```

## http3/edge_session_streams.goose

Source: [http3/edge_session_streams.goose:4](../../http3/edge_session_streams.goose#L4)

```text
============================================================================
HTTP/3 edge request header validation, decoding, and bidirectional stream handling.
----------------------------------------------------------------------------
  Split by protocol concern; shares the parent module namespace and imports.

Usage:
  Internal helpers are resolved through the parent package namespace.
============================================================================
```

## net/accel.goose

Source: [net/accel.goose:8](../../net/accel.goose#L8)

```text
============================================================================
Reactor Accelerator Runtime (net/accel.goose)
----------------------------------------------------------------------------
  ReactorAccelMode (Auto -> IoUring | Rio | Kqueue | PollFallback)
    -> listen_accelerated_tcp / reactor_init_accel / reactor_close_accel
    -> slab TX pools + SQE staging + slot gen quarantine

Usage:
  var accel = net::ReactorAccelRuntime { .. };
  let ok = net::reactor_init_accel(accel, net::ReactorAccelMode.Auto, fd);
============================================================================
```

## net/driver.goose

Source: [net/driver.goose:10](../../net/driver.goose#L10)

```text
============================================================================
Layer 4 Transport Driver Umbrella (net/driver.goose)
----------------------------------------------------------------------------
  types -> rio / rio_hs_internal / uring / kqueue
        -> l2_frame / af_xdp / dpdk / smartnic -> manager

Usage:
  import net.driver;
  let cfg = net_internal::auto_transport_driver_config();
============================================================================
```

## net/driver/af_xdp.goose

Source: [net/driver/af_xdp.goose:6](../../net/driver/af_xdp.goose#L6)

```text
============================================================================
AF_XDP Zero-Copy Driver (net/driver/af_xdp.goose)
----------------------------------------------------------------------------
  UMEM chunk runs -> fill ring -> NIC RX ring -> tx submit / complete pop
  native shim/af_xdp.c bindings + in-memory XskLoopbackTable fallback

Usage:
  let code = net_internal::native_af_xdp_probe();
  let sock = net_internal::new_af_xdp_socket();
============================================================================
```

## net/driver/dpdk.goose

Source: [net/driver/dpdk.goose:6](../../net/driver/dpdk.goose#L6)

```text
============================================================================
DPDK Poll Mode Driver (net/driver/dpdk.goose)
----------------------------------------------------------------------------
  EAL init -> mempool -> configure/start port -> rx_burst / tx_burst
  native shim/dpdk.c bindings + DpdkLoopbackPort fallback

Usage:
  let code = net_internal::native_dpdk_probe();
  let dev = net_internal::new_dpdk_device();
============================================================================
```

## net/driver/kqueue.goose

Source: [net/driver/kqueue.goose:5](../../net/driver/kqueue.goose#L5)

```text
============================================================================
Darwin kqueue Driver (net/driver/kqueue.goose)
----------------------------------------------------------------------------
  Kevent prep (EVFILT_READ / EVFILT_WRITE / EVFILT_TIMER)
    -> kqueue_poll_slice -> native_kqueue_kevent_slice

Usage:
  var ev = net_internal::Kevent { .. };
  net_internal::kevent_prep_read(ev, fd, tag, false);
  let n = net_internal::kqueue_poll_slice(kq, changes, out, timeout_ns);
============================================================================
```

## net/driver/l2_frame.goose

Source: [net/driver/l2_frame.goose:6](../../net/driver/l2_frame.goose#L6)

```text
============================================================================
L2/L3/L4 Ethernet Packet Codec (net/driver/l2_frame.goose)
----------------------------------------------------------------------------
  [Eth II / optional 802.1Q VLAN][IPv4 or IPv6][UDP or ICMP] | [ARP]
    -> decode_l2_{udp,arp,icmp}_frame / encode_l2_{udp,udp_vlan,arp,icmp}_frame

Usage:
  let parsed, ok = net_internal::decode_l2_udp_frame(frame_bytes);
============================================================================
```

## net/driver/manager.goose

Source: [net/driver/manager.goose:5](../../net/driver/manager.goose#L5)

```text
============================================================================
Transport Driver Manager (net/driver/manager.goose)
----------------------------------------------------------------------------
  TargetPlatform -> probe_transport_driver -> DriverProbeResult
    -> init_transport_driver / auto_transport_driver_config

Usage:
  var cfg = net_internal::auto_transport_driver_config();
  let ok = net_internal::init_transport_driver(cfg);
============================================================================
```

## net/driver/rio.goose

Source: [net/driver/rio.goose:5](../../net/driver/rio.goose#L5)

```text
============================================================================
Windows Registered I/O Driver (net/driver/rio.goose)
----------------------------------------------------------------------------
  page-locked slab -> native_rio_register_slice -> CQ / RQ context
    -> post_recv / post_send / dequeue / rio_listen / rio_wait_cq

Usage:
  let lst = net_internal::rio_listen("127.0.0.1", 8080, 128);
  let rc = net_internal::rio_wait_cq(cq_id, 50);
============================================================================
```

## net/driver/rio_hs_internal.goose

Source: [net/driver/rio_hs_internal.goose:7](../../net/driver/rio_hs_internal.goose#L7)

```text
============================================================================
TLS-over-RIO Handshake Bridge (net/driver/rio_hs_internal.goose)
----------------------------------------------------------------------------
  rio_hs_begin -> 8 KB registered slab -> rio_hs_send / rio_hs_recv
    -> defer non-handshake CQEs into RioDeferredItem queue -> rio_hs_end

Usage:
  let n = net_internal::rio_hs_recv(sock_fd, dst[..], 5000);
  let got = net_internal::rio_drain_completions(cq_id, out_results);
============================================================================
```

## net/driver/smartnic.goose

Source: [net/driver/smartnic.goose:7](../../net/driver/smartnic.goose#L7)

```text
============================================================================
SmartNIC & kTLS Offload Driver (net/driver/smartnic.goose)
----------------------------------------------------------------------------
  probe_ktls / has_device_offload -> SmartNicSession
    -> attach_hardware_tls / recv_record / send_record

Usage:
  let has_ktls = net_internal::smartnic_probe_ktls();
  let n, rt = net_internal::smartnic_recv_record(fd, dst[..]);
============================================================================
```

## net/driver/types.goose

Source: [net/driver/types.goose:5](../../net/driver/types.goose#L5)

```text
============================================================================
Transport Driver Types & Platform Info (net/driver/types.goose)
----------------------------------------------------------------------------
  TransportDriverKind + CAP_* flags + TargetPlatform + DriverProbeResult
    -> detect_target_platform / driver_kind_name / timeout_ms_to_ns

Usage:
  let plat = net_internal::detect_target_platform();
  let t_ns = net_internal::timeout_ms_to_ns(100);
============================================================================
```

## net/driver/uring.goose

Source: [net/driver/uring.goose:5](../../net/driver/uring.goose#L5)

```text
============================================================================
Linux io_uring Driver (net/driver/uring.goose)
----------------------------------------------------------------------------
  UringSqe prep (accept/recv/send/poll/cancel) -> submit_sqes -> wait_cqes
  provided-buffer ring -> alloc / read / recycle / free

Usage:
  var sqe = net_internal::UringSqe { .. };
  net_internal::uring_prep_poll_add(sqe, fd, mask, tag);
  let rc = net_internal::uring_submit_sqes(ring_fd, sqes[..]);
============================================================================
```

## net/dst.goose

Source: [net/dst.goose:7](../../net/dst.goose#L7)

```text
============================================================================
Deterministic Simulation Testing API (net/dst.goose)
----------------------------------------------------------------------------
  DstWorld (single u64 seed) -> endpoints / TCP & UDP links / fault configs
    -> dst_tcp_send / dst_udp_send / dst_schedule_timer -> dst_step / run

Usage:
  var world = net::DstWorld { .. };
  net::dst_init(world, 0xC0FFEE_2026, 1700000000000000000);
  let _ = net::dst_run_until(world, world.now_ns + 500000000);
============================================================================
```

## net/dst_internal.goose

Source: [net/dst_internal.goose:5](../../net/dst_internal.goose#L5)

```text
============================================================================
DST Event Queue & Fault Internals (net/dst_internal.goose)
----------------------------------------------------------------------------
  DstEvent arena -> pop earliest (deliver_ns, seq) -> sync virtual clock
    -> dispatch tcp_data / tcp_fin / tcp_rst / udp_dgram + trace digest

Usage:
  let ev, ok = net_internal::dst_pop_earliest_event(world);
  let _ = net_internal::dst_dispatch_tcp_data(world, ev);
============================================================================
```

## net/event_loop.goose

Source: [net/event_loop.goose:5](../../net/event_loop.goose#L5)

```text
============================================================================
Buffered Event Loop over Poller (net/event_loop.goose)
----------------------------------------------------------------------------
  EventLoop = Poller + ConnectionBuffer[..64] + DeferredTask queue
    -> bind_connection / queue_write / run_loop_once / drain_deferred_tasks

Usage:
  var ev = net::new_event_loop(net_internal::auto_transport_driver_config());
  defer net::close_event_loop(ev);
============================================================================
```

## net/goose_io.goose

Source: [net/goose_io.goose:7](../../net/goose_io.goose#L7)

```text
============================================================================
goose-io v0.1 Adapter over net::Host (net/goose_io.goose)
----------------------------------------------------------------------------
  Link / Listener / Address / Event / parse_address
    -> Host loop adapter, pool spans, pause/resume RX, half-close, abort

Usage:
  let ep, ok = goose_io::parse_address("127.0.0.1:8080");
============================================================================
```

## net/happy_eyeballs.goose

Source: [net/happy_eyeballs.goose:6](../../net/happy_eyeballs.goose#L6)

```text
============================================================================
Happy Eyeballs v2/v3 Racing (net/happy_eyeballs.goose)
----------------------------------------------------------------------------
  DnsRaceTask (AAAA/A + HTTPS SVCB) -> interleave_candidates_he / hev3
    -> AttemptManager (CAD floor >= 10 ms) -> tcp_connect_happy_eyeballs

Usage:
  var mgr = net::new_attempt_manager(rfc::HE_DEFAULT_CAD_MS);
  net::start_attempt_race(mgr, candidates, now_ms);
============================================================================
```

## net/http_connect.goose

Source: [net/http_connect.goose:5](../../net/http_connect.goose#L5)

```text
============================================================================
HTTP CONNECT Tunnel Codec (net/http_connect.goose, RFC 9110 §9.3.6)
----------------------------------------------------------------------------
  authority + proxy_auth -> build_http_connect_request -> send
    -> verify_connect_tunnel_response (rejects trailing smuggled bytes)

Usage:
  let err = net::http_connect_client_handshake(fd, "example.com", 443, "", "", 5000);
============================================================================
```

## net/internal.goose

Source: [net/internal.goose:5](../../net/internal.goose#L5)

```text
============================================================================
Native C Shims & Internal Net Helpers (net/internal.goose)
----------------------------------------------------------------------------
  shim/tcp.c externs (TCP, Unix, epoll, splice, signals, UDP batching)
    + IPv4 parser, sendv helpers, backpressure/cork, UDP arena packers

Usage:
  let ip4, ok = net_internal::parse_ipv4_literal("127.0.0.1");
  let n = net_internal::epoll_wait_direct(epfd, fds, udata, 100);
============================================================================
```

## net/io_host.goose

Source: [net/io_host.goose:8](../../net/io_host.goose#L8)

```text
============================================================================
Unified Async I/O Host (net/io_host.goose)
----------------------------------------------------------------------------
  Host -> link_listen / link_connect / open_virtual_pair
       -> link_send{,2} / link_close / link_abort / timers / wakes
       -> link_poll_dispatch (epoll, io_uring, kqueue, RIO, virtual)

Usage:
  var host = net::new_host(net_internal::auto_transport_driver_config());
  defer net::close_host(host);
============================================================================
```

## net/io_host_internal.goose

Source: [net/io_host_internal.goose:6](../../net/io_host_internal.goose#L6)

```text
============================================================================
IoLink / io_uring Tag Bit Layout and IoLinkSlot Quarantine Lifecycle

  IoLink.raw (core/io/types.goose):
    bits 48..63  owner (u16)
    bits 32..47  gen   (u16, non-zero, wraps 65535 -> 1)
    bits  0..31  slot  (u32)

  host_uring_tag user_data:
    bits 48..63  op    (1=ACCEPT, 2=CONNECT, 3=RECV, 4=SEND, 5=POLL_W)
    bits 32..47  gen   (u16, non-zero, wraps 65535 -> 1)
    bits  0..31  slot  (u32)
    0xFFFFFFFFFFFFFFFF reserved for HOST_URING_CANCEL_TAG

  IoLinkSlot quarantine state machine:
    [Connecting/Listening/Open: in_use=true]
       |
       | release_host_slot (non-virtual)
       v
    in_use=false, state=Closing, cancel backend ops, tcp_close(fd)
       |
       |-- (uring/RIO && any of 7 inflight flags true) --> stay Closing
       |      until handle_closing_uring_cqe / RIO drain clears all 7 flags
       v
    finalize_host_slot: gen = next_link_gen(gen), push to free_link_head

Usage:
  let slot, ok = net_internal::host_match_link(host, link);
  net_internal::release_host_slot(host, slot);
============================================================================
```

## net/io_host_loop_internal.goose

Source: [net/io_host_loop_internal.goose:6](../../net/io_host_loop_internal.goose#L6)

```text
============================================================================
net::Host Event Loop Ordering, Re-Entrancy, and Completion Ownership

  1. dispatch_host_wakes   snapshot pending=len; emit [0..pending];
                           shift [pending..len] left (keeps re-entrant wakes)
  2. dispatch_host_timers  reschedule/retire slot BEFORE callback runs
  3. dispatch_virtual_links
       snapshot virt_head list -> batch[]
       drain_virtual_slot: emit Writable -> re-check slot (slot, gen) -> RX
  4. backend poll (epoll shards / kqueue / RIO / io_uring)
       epoll shards: drain all with timeout 0, else wait <= 5 ms on shard 0
       io_uring CQE -> host_match_any_uring_tag (reject CANCEL_TAG, gen==0)
         |-- Closing -> handle_closing_uring_cqe (close stray accept fd,
         |              finalize only once all 7 inflight flags clear)
         |-- RECV    -> recycle pbuf bid on EVERY exit; re-arm if F_MORE==0
         +-- SEND    -> F_MORE sets tx_notif_pending; partial re-arm and
                        Writable wait until !tx_inflight && !tx_notif_pending

Usage:
  net_internal::dispatch_host_wakes(host, driver, a, b, count);
  net_internal::poll_uring_backend(host, driver, a, b, rx, timeout_ms, count);
============================================================================
```

## net/isolation.goose

Source: [net/isolation.goose:9](../../net/isolation.goose#L9)

```text
============================================================================
Network Isolation & Anonymization Keys (net/isolation.goose)
----------------------------------------------------------------------------
  (top_frame_site, cross_site, nonce, partition, worker_id) -> NAK
  (top_level, frame) -> NIK -> nik_to_anonymization_key / format_partitioned_key

Usage:
  let nak = net::new_network_anonymization_key("https://example.com");
  let same = net::network_anonymization_key_equals(nak, nak);
============================================================================
```

## net/masque.goose

Source: [net/masque.goose:6](../../net/masque.goose#L6)

```text
============================================================================
HTTP Capsules & MASQUE Tunnels (net/masque.goose, RFC 9297/9298/9484)
----------------------------------------------------------------------------
  [type varint][len varint][payload] -> parse/encode_http_capsule
  connect-udp / connect-ip -> request headers, datagrams, IP/route capsules

Usage:
  var tun = net::new_connect_udp_tunnel("https://proxy.example:443", "1.1.1.1", 53);
  let ok = net::send_packet(tun, pkt, wire_out);
============================================================================
```

## net/poller.goose

Source: [net/poller.goose:7](../../net/poller.goose#L7)

```text
============================================================================
Non-Blocking I/O Poller & UringPoller (net/poller.goose)
----------------------------------------------------------------------------
  register / modify / deregister socket + coarse 4s timers + wake tags
    -> poll_events across io_uring, RIO, kqueue, epoll, and sim state

Usage:
  var p = net::new_poller(net_internal::auto_transport_driver_config());
  defer p.close_poller();
  let ready = p.poll_events(100, now_ns, events);
============================================================================
```

## net/poller_internal.goose

Source: [net/poller_internal.goose:5](../../net/poller_internal.goose#L5)

```text
============================================================================
Poller & Reactor Accelerator Internals (net/poller_internal.goose)
----------------------------------------------------------------------------
  reactor_try_open_{uring,rio,kqueue} + reactor_submit_rio_tx
  interest masks, native bind/mod/del, timer/wake/coarse timeout collectors

Usage:
  let ok = net_internal::reactor_try_open_uring(accel, listener_fd);
  net_internal::poller_poll_native_drivers(poller, timeout_ms, out_events);
============================================================================
```

## net/pool.goose

Source: [net/pool.goose:6](../../net/pool.goose#L6)

```text
============================================================================
Partitioned Client Connection Pool (net/pool.goose)
----------------------------------------------------------------------------
  PoolKey (scheme, origin, proxy, NAK, TLS/DNS policy) -> ConnectionGroup
    -> acquire_pooled_connection / h2 coalescing / release_connection

Usage:
  var pool = net::new_stream_pool();
  let id, hit = net::acquire_pooled_connection(pool, key, ip, now_ns);
============================================================================
```

## net/pool_internal.goose

Source: [net/pool_internal.goose:5](../../net/pool_internal.goose#L5)

```text
============================================================================
Pool, Upstream, Happy Eyeballs & Retry Helpers (net/pool_internal.goose)
----------------------------------------------------------------------------
  WantQueue compaction + UpstreamPool RDHUP eviction + SVCB/NAT64 helpers
  StreamPool slot/quota/eviction/coalescing + Retry-After parsers

Usage:
  let ok = net_internal::try_handoff_to_group_waiter(pool, conn, waiter);
  let ms, valid = net_internal::try_parse_retry_after_seconds("120");
============================================================================
```

## net/proxy.goose

Source: [net/proxy.goose:5](../../net/proxy.goose#L5)

```text
============================================================================
Proxy Chain & NO_PROXY Rules (net/proxy.goose)
----------------------------------------------------------------------------
  ProxyScheme + ProxyServer -> ProxyChain (Direct or ordered hops)
    -> proxy_chain_equals / matches_no_proxy_rule / should_bypass_proxy

Usage:
  let chain = net::new_direct_proxy_chain();
  let bypass = net::should_bypass_proxy("localhost", 80, "localhost,127.0.0.1");
============================================================================
```

## net/proxy_protocol.goose

Source: [net/proxy_protocol.goose:7](../../net/proxy_protocol.goose#L7)

```text
============================================================================
HAProxy PROXY Protocol v1/v2 Codec (net/proxy_protocol.goose)
----------------------------------------------------------------------------
  wire bytes -> detect_proxy_protocol -> parse_proxy_{v1,v2,header}
  ProxyHeader -> format_proxy_{v1,v2} / append_proxy_v2_crc32c

Usage:
  var hdr = net::ProxyHeader { .. };
  let payload, has_proxy = net::detect_and_strip_proxy_header(wire, hdr);
============================================================================
```

## net/proxy_protocol_internal.goose

Source: [net/proxy_protocol_internal.goose:6](../../net/proxy_protocol_internal.goose#L6)

```text
============================================================================
PROXY Protocol v1/v2 Wire Helpers (net/proxy_protocol_internal.goose)
----------------------------------------------------------------------------
  v1 span tokenizer + IPv4/IPv6/port codecs
  v2 preamble/cmd/family/addr parsers + TLV codec + CRC32c checksum

Usage:
  let ok = net_internal::validate_proxy_v2_preamble(wire);
  let crc = net_internal::compute_proxy_v2_crc32c(frame, tlv_limit, zero_off);
============================================================================
```

## net/retry.goose

Source: [net/retry.goose:7](../../net/retry.goose#L7)

```text
============================================================================
Retry Policy, Backoff & Circuit Breaker (net/retry.goose)
----------------------------------------------------------------------------
  Tier 1: stale keep-alive recovery + QUIC fallback
  Tier 2: jittered backoff + Retry-After + HostCircuitBreaker + retry budget

Usage:
  let cfg = net::new_backoff_config(100, 10000, net::JitterStrategy.FullJitter);
  let wait_ms = net::compute_backoff_jitter_ms(cfg, 1, prev, seed);
============================================================================
```

## net/slowloris.goose

Source: [net/slowloris.goose:6](../../net/slowloris.goose#L6)

```text
============================================================================
Slowloris Header-Rate Defense (net/slowloris.goose)
----------------------------------------------------------------------------
  SlowlorisDefenseConfig -> HeaderReader -> feed_header_bytes
    -> header deadline / 100-continue / max bytes / min bps / max count

Usage:
  var r = net::new_header_reader(net::SlowlorisDefenseConfig { .. }, now_ns);
  let v = net::feed_header_bytes(r, chunk, now_ns);
============================================================================
```

## net/sockopt.goose

Source: [net/sockopt.goose:7](../../net/sockopt.goose#L7)

```text
============================================================================
OS Socket Options & p0f Profiles (net/sockopt.goose)
----------------------------------------------------------------------------
  SocketP0fKind -> p0f_socket_config / validate_p0f_socket_invariants
  SocketOptions -> apply_socket_options (keepalive, buffers, tuning)

Usage:
  let prof = net_internal::p0f_socket_config(net_internal::SocketP0fKind.Wing);
  let ok = net_internal::validate_p0f_socket_invariants(prof);
============================================================================
```

## net/socks5.goose

Source: [net/socks5.goose:5](../../net/socks5.goose#L5)

```text
============================================================================
SOCKS4/5 Wire Codecs & Handshake (net/socks5.goose, RFC 1928/1929)
----------------------------------------------------------------------------
  client: greeting -> optional user/pass auth -> CONNECT -> reply parse
  server: parse greeting/auth/request + encode reply + UDP header codec

Usage:
  let err = net::socks5_client_handshake(fd, scheme, host, port, "", "", 5000);
============================================================================
```

## net/tcp.goose

Source: [net/tcp.goose:7](../../net/tcp.goose#L7)

```text
============================================================================
Cross-Platform TCP & Unix Socket Engine (net/tcp.goose)
----------------------------------------------------------------------------
  listen / accept / resolve_host_ips / connect_ip / connect_resolved
    -> send{,2,v} / recv / epoll_* / sockopt / BackPressure async corking

Usage:
  let fd = net::tcp_connect("93.184.216.34", 80, 5000);
  defer net::tcp_close(fd);
============================================================================
```

## net/transport.goose

Source: [net/transport.goose:7](../../net/transport.goose#L7)

```text
============================================================================
Unified Transport & Virtual Pipes (net/transport.goose)
----------------------------------------------------------------------------
  Transport (Tcp | Unix | Tls | TlsBackend | Udp | Mock | Virtual)
    -> send / recv_slice / close / open_virtual_pipe_pair / alloc_tunnel_fd

Usage:
  var a, b, ok = net::open_virtual_pipe_pair();
  defer a.close();
  defer b.close();
============================================================================
```

## net/tunnel_internal.goose

Source: [net/tunnel_internal.goose:5](../../net/tunnel_internal.goose#L5)

```text
============================================================================
Proxy, Slowloris & MASQUE Internals (net/tunnel_internal.goose)
----------------------------------------------------------------------------
  Slowloris deadlines + HTTP CONNECT host/response validators
  SOCKS4/5 target/reply helpers + MASQUE URI, CIDR, IP, and route decoders

Usage:
  let code, end, err = net_internal::parse_connect_response_block(buf);
  let ok = net_internal::decode_connect_udp_target_host(raw_host, out_host);
============================================================================
```

## net/udp.goose

Source: [net/udp.goose:6](../../net/udp.goose#L6)

```text
============================================================================
Batched UDP & GSO Engine (net/udp.goose, RFC 9000 Section 14)
----------------------------------------------------------------------------
  UdpDatagram[..32] + 47104 B arena -> batch_send_messages / batch_recv_messages
    -> sendmmsg / recvmmsg with pure-Goose fallback + ECN/GSO/GRO options

Usage:
  let dgram, ok = net::build_udp_datagram("ping", 0x7F000001, 9000);
  let _, _ = net::enqueue_udp_datagram(queue, fd as i32, dgram);
============================================================================
```

## net/upstream_pool.goose

Source: [net/upstream_pool.goose:5](../../net/upstream_pool.goose#L5)

```text
============================================================================
Server-Side Upstream Pool (net/upstream_pool.goose)
----------------------------------------------------------------------------
  (OriginEndpoint, tls_fingerprint, nik) -> UpstreamConnEntry[..64]
    -> register / acquire / release + EPOLLRDHUP health eviction

Usage:
  let fd, hit = net::acquire_upstream_conn(pool, endpoint, tls_fp, nik);
  let _ = net::release_upstream_conn(pool, fd, events);
============================================================================
```

## net/want_queue.goose

Source: [net/want_queue.goose:6](../../net/want_queue.goose#L6)

```text
============================================================================
Dual-Slice Connection Waiter Queue (net/want_queue.goose)
----------------------------------------------------------------------------
  consumer [head, head_pos] | 56 B pad | producer [tail]
    -> push_want / pop_want / cancel_want / is_queue_empty

Usage:
  let ok = net::push_want(q, net::WantConn { req_id: 1, .. });
  let item, popped = net::pop_want(q);
============================================================================
```

## net/wasm_loopback_internal.goose

Source: [net/wasm_loopback_internal.goose:7](../../net/wasm_loopback_internal.goose#L7)

```text
============================================================================
Pure-Goose WASM Loopback Sockets (net/wasm_loopback_internal.goose)
----------------------------------------------------------------------------
  lazy 512 KB slab -> 32 WasmSocket rings + 8 WasmEpollSlot multiplexers
    -> wasm_tcp_{listen,accept,connect,send,recv,close} / wasm_epoll_*

Usage:
  let lst = net_internal::wasm_tcp_listen("127.0.0.1", 0, 16);
  let n = net_internal::wasm_epoll_wait(epfd, fds, udata, events);
============================================================================
```

## proxy/h2_upstream.goose

Source: [proxy/h2_upstream.goose:7](../../proxy/h2_upstream.goose#L7)

```text
============================================================================
HTTP/2 Upstream Client & Pool (proxy/h2_upstream.goose, RFC 9113, RFC 7541)
----------------------------------------------------------------------------
  H2UpstreamConfig -> h2_upstream_open -> H2UpstreamSession
    -> h2_upstream_open_stream / send_data / send_trailers / drain_wire
    <- h2_upstream_feed <- h2_upstream_poll_event (Response* / GoAway)
  H2UpstreamPool: h2_pool_bind_or_acquire -> release_stream / close / drain

Usage:
  var sess = proxy::h2_upstream_open(cfg);
  defer proxy::h2_upstream_close(sess);
============================================================================
```

## proxy/headers_internal.goose

Source: [proxy/headers_internal.goose:5](../../proxy/headers_internal.goose#L5)

```text
============================================================================
Proxy Header Internals (proxy/headers_internal.goose, RFC 9110, RFC 7239)
----------------------------------------------------------------------------
  Request headers -> scan_proxy_request_headers -> copy_filtered_entries_stack_fast /
    copy_filtered_headers_spill_scanned -> inject_via_header_* -> inject_forwarded_metadata_*
    -> ensure_forwarded_head_framing_spill -> apply_max_forwards_policy
  Response headers -> filter_single_upstream_response_header_with_conn / accel checks

Usage:
  let ok = proxy_internal::has_consistent_framing_headers(in_headers);
============================================================================
```

## proxy/health_check.goose

Source: [proxy/health_check.goose:8](../../proxy/health_check.goose#L8)

```text
============================================================================
Active Health Checker (proxy/health_check.goose, RFC 9110)
----------------------------------------------------------------------------
  Down --(healthy_threshold passes)--> Up
  Up --(unhealthy_threshold fails/timeouts)--> Down
  Down / Up -> enter_probing_state -> Probing -> on_probe_{success,failure}
  ClusterHealthChecker: sync_cluster_targets -> step_async_health_probes

Usage:
  var hc = proxy::new_cluster_health_checker();
  let _ = hc.register_target_for_probing(0);
============================================================================
```

## proxy/internal.goose

Source: [proxy/internal.goose:5](../../proxy/internal.goose#L5)

```text
============================================================================
Proxy Shared Internals (proxy/internal.goose)
----------------------------------------------------------------------------
  LB helpers: select_{round_robin,weighted_rr_dynamic,least_connections,p2c}
    -> evaluate_circuit_breaker / Ketama insert & lookup / GCD WRR step
  Probe helpers: find/init/clear_in_flight / run_active_probe_io / async TLS
  Upstream IO: acquire_or_dial_upstream_conn -> exchange_prepared_wire_impl
    -> finalize_proxy_upstream_conn / drain_warm_upstream_pool

Usage:
  let ok = proxy_internal::is_valid_upstream_host(host);
============================================================================
```

## proxy/load_balancer.goose

Source: [proxy/load_balancer.goose:6](../../proxy/load_balancer.goose#L6)

```text
============================================================================
Upstream Load Balancer & Circuit Breaker (proxy/load_balancer.goose)
----------------------------------------------------------------------------
  UpstreamCluster (<= 16 targets)
    -> select_upstream{,_with_key} / select_untried_upstream_with_key
    -> record_upstream_{success,failure} / record_probe_result
  KetamaRing (<= 1024 vnodes): build_ketama_ring -> select_consistent_backend
  DynamicWeightBalancer: recompute_balancer_ratios -> select_weighted_upstream

Usage:
  var cluster = proxy::new_upstream_cluster(proxy::LbPolicy.RoundRobin);
  let _ = cluster.add_upstream_target("10.0.0.1", 8080, 1);
============================================================================
```

## proxy/reverse_proxy.goose

Source: [proxy/reverse_proxy.goose:7](../../proxy/reverse_proxy.goose#L7)

```text
============================================================================
Reverse Proxy Gateway (proxy/reverse_proxy.goose, RFC 9110 §7.6, RFC 8297)
----------------------------------------------------------------------------
  in_headers -> filter_and_forward_headers{,_spill} -> serialize_upstream_request
    -> prepare_proxy_request{,_at} -> acquire upstream -> exchange_prepared_wire
    -> process_and_filter_upstream_response_headers + capture_upstream_early_hints
    -> complete_upstream_exchange / abort_proxy_request / StreamRing (16 KiB)

Usage:
  var rp = proxy::new_reverse_proxy(proxy::LbPolicy.RoundRobin);
  let _ = rp.cluster.add_upstream_target("10.0.0.1", 8080, 1);
============================================================================
```

## proxy/stream_relay.goose

Source: [proxy/stream_relay.goose:6](../../proxy/stream_relay.goose#L6)

```text
============================================================================
Bidirectional Stream Relay (proxy/stream_relay.goose, RFC 9112 §7.1)
----------------------------------------------------------------------------
  upstream wire -> parse_upstream_response_head_with_rewrite (1xx/101/SSE)
  relay_init -> StreamRelayState (c2u & u2c 16 KiB rings + ChunkFsmDecoder)
    -> relay_feed_{client,upstream} <-> relay_drain_to_{upstream,client}
    -> relay_step_nonblocking / relay_run_bidirectional (rate-limited)

Usage:
  var st = proxy::StreamRelayState { .. };
  proxy::relay_init(st, framing, is_sse);
============================================================================
```

## quic/AckFrame.goose

Source: [quic/AckFrame.goose:7](../../quic/AckFrame.goose#L7)

```text
============================================================================
ACK, Loss Recovery & PTO (quic/AckFrame.goose, RFC 9000 §19.3, RFC 9002)
----------------------------------------------------------------------------
  PnSpaceState: install_keys{,_with_secret} / record_skipped_pn (OACK guard)
  ACK codec: build_ack_frame -> encode_ack_frame / decode_ack_frame
    -> parse_and_validate_ack{,_bounds} -> record_tracked_received_pn
  Recovery: update_rtt / validate_ecn / detect_lost_packets / evaluate_pto_timer

Usage:
  let ack, ok = quic::build_ack_frame(ranges, 0, false);
============================================================================
```

## quic/bbr.goose

Source: [quic/bbr.goose:8](../../quic/bbr.goose#L8)

```text
============================================================================
Congestion Control & Pacer (quic/bbr.goose, BBRv3, RFC 9438 CUBIC)
----------------------------------------------------------------------------
  BbrState: Startup -> Drain -> ProbeBw{Down,Cruise,Refill,Up} <-> ProbeRtt
    -> record_bw_sample / step_bbr_on_ack / on_congestion_signal / advance_cycle
  CubicState: on_ack / on_loss (app-limited epoch freeze)
  Pacer: new_pacer -> can_send(now_us, packet_bytes)

Usage:
  var pacer = quic::new_pacer(10000000);
  let wait_us, ok = pacer.can_send(now_us, 1200);
============================================================================
```

## quic/conn_crypto_internal.goose

Source: [quic/conn_crypto_internal.goose:6](../../quic/conn_crypto_internal.goose#L6)

```text
============================================================================
QUIC Packet Crypto Internals (quic/conn_crypto_internal.goose, RFC 9001)
----------------------------------------------------------------------------
  Keys: quic_derive_initial_space_keys / quic_derive_and_install_keys
    -> quic_ratchet_space_keys / quic_aead_confidentiality_limit
  Seal/Open: quic_compute_hp_mask / quic_aead_seal_payload_inplace
    -> process_single_coalesced_packet{,_with_plain}
    -> is_stateless_reset_datagram / verify_closing_datagram_authentic

Usage:
  let ok = quic_internal::quic_derive_initial_space_keys(conn, dcid, ver);
============================================================================
```

## quic/conn_internal.goose

Source: [quic/conn_internal.goose:5](../../quic/conn_internal.goose#L5)

```text
============================================================================
Connection Recovery & Dispatch (quic/conn_internal.goose, RFC 9000/9002)
----------------------------------------------------------------------------
  Amplification: calc_amplification_limit / is_within_amplification_budget
  ACK/TX: record_space_sent_packet / calc_encoded_ack_delay / process_space_ack
  Dispatch: dispatch_packet_type -> dispatch_inbound_{frame,ack_frame,path_ack}
    -> CID rotation / peer reset tokens / header_type_to_space_id

Usage:
  let limit = quic_internal::calc_amplification_limit(rx_bytes);
============================================================================
```

## quic/connection.goose

Source: [quic/connection.goose:6](../../quic/connection.goose#L6)

```text
============================================================================
QUIC Connection Engine (quic/connection.goose, RFC 9000, RFC 9001, RFC 9002)
----------------------------------------------------------------------------
  new_{client,server}_connection -> install_{initial,tls_secret,zero_rtt}_keys
    -> process_datagram -> process_coalesced_packet{,_on_path} -> process_payload
    -> seal_packet{,_tracked} / on_ack / record_sent / initiate_key_update
    -> discard_expired_prev_keys / zeroize_connection_secrets / close

Usage:
  var conn = quic::new_client_connection(server_dcid, client_scid);
  let ok = conn.install_initial_keys(server_dcid);
============================================================================
```

## quic/dplpmtud.goose

Source: [quic/dplpmtud.goose:7](../../quic/dplpmtud.goose#L7)

```text
============================================================================
DPLPMTUD Probe Engine (quic/dplpmtud.goose, RFC 8899)
----------------------------------------------------------------------------
  Base -> Search (calc_dplpmtud_probe_payload_size / generate_*_probe)
    -> on_probe_acked (step up) / on_probe_lost (fallback / Error)
    -> SearchComplete <-> on_search_timer

Usage:
  let size = quic::calc_dplpmtud_probe_payload_size(target_mtu, overhead);
============================================================================
```

## quic/endpoint.goose

Source: [quic/endpoint.goose:42](../../quic/endpoint.goose#L42)

```text
=========================================================================
quic/endpoint.goose - Bidirectional Sans-IO QUIC Endpoint (RFC 9000/9001)
-------------------------------------------------------------------------

  QuicEpEndpointSlot (Nest, <= 256)    QuicEpConnSlot (Nest, O(1) conn_id/CID maps)
    +-> retry_secret / reset_secret      +-> 8 enum/mask fields + 13 bool flags
    +-> retry_seen_hashes[..64]          +-> role: Client | Server
    +-> stateless_tx[..4]                +-> CID demux: O(1) open-addressed map
    +-> NestFifo (<= 4096 global)        +-> stream arena + slab freelist
        addr <= 16, dgram <= 32/conn + explicit drop telemetry

  Key Discard & Handshake Latches:
    Initial --(cli: 1st HS TX, srv: 1st HS RX)--> init_keys_discarded=true
    HS --(confirmed && !needs_ack_hs && tx done)--> hs_keys_discarded=true
    Client: vn_processed (1-shot VN/Retry), client_dcid_locked (1st Init)
    Server: handshake_confirmed + handshake_done_sent_or_queued on Est.

  Path / Probe / Close Gates:
    PATH_RESPONSE -> clamped to 3x anti-amplification budget
    try_emit_ep_app_packet -> snapshots 24 fields, defer rollback on fail
    Closing -> CONNECTION_CLOSE backoff: 5 ms << min(count, 6) (320 ms)
    Teardown -> zeroize keys, crypto bufs, reset tokens, dgrams, paths

Usage:
  let stats = quic::quic_endpoint_drop_stats(ep);
  let _ = quic::quic_endpoint_trim_arenas();
=========================================================================
```

## quic/endpoint_api.goose

Source: [quic/endpoint_api.goose:4](../../quic/endpoint_api.goose#L4)

```text
============================================================================
Public Sans-IO bidirectional QuicEndpoint API.
----------------------------------------------------------------------------
  Split by protocol concern; shares the parent module namespace and imports.

Usage:
  Internal helpers are resolved through the parent package namespace.
============================================================================
```

## quic/endpoint_conn.goose

Source: [quic/endpoint_conn.goose:4](../../quic/endpoint_conn.goose#L4)

```text
============================================================================
QUIC endpoint CID demultiplexing, connection slot initialization, and TLS CRYPTO pumping.
----------------------------------------------------------------------------
  Split by protocol concern; shares the parent module namespace and imports.

Usage:
  Internal helpers are resolved through the parent package namespace.
============================================================================
```

## quic/endpoint_core_internal.goose

Source: [quic/endpoint_core_internal.goose:6](../../quic/endpoint_core_internal.goose#L6)

```text
============================================================================
Endpoint Transport Core (quic/endpoint_core_internal.goose, RFC 9000/9002)
----------------------------------------------------------------------------
  Slabs/Streams: ep_slab_pool_trim / ep_stream_{find_or_alloc,arena_trim}
    -> ep_{read,write,ingest}_stream_bytes / ep_apply_{reset,stop_sending}_frame
  TX/Recovery: ep_encode_app_* / ep_seal_and_track_packet / ep_run_loss_detection
    -> ep_retire_acked_chunks_in_space / ep_mark_lost_chunks_in_space / PTO
  Index maps: ep_{conn_id,cid}_map_{find,insert,remove,clear}

Usage:
  let n = quic_internal::ep_calc_total_in_flight_bytes(conn);
============================================================================
```

## quic/endpoint_rx.goose

Source: [quic/endpoint_rx.goose:4](../../quic/endpoint_rx.goose#L4)

```text
============================================================================
QUIC endpoint stream reclamation and inbound plaintext frame handlers.
----------------------------------------------------------------------------
  Split by protocol concern; shares the parent module namespace and imports.

Usage:
  Internal helpers are resolved through the parent package namespace.
============================================================================
```

## quic/endpoint_tx.goose

Source: [quic/endpoint_tx.goose:4](../../quic/endpoint_tx.goose#L4)

```text
============================================================================
QUIC endpoint outbound packet assembly, retransmission, probing, and TX scheduling.
----------------------------------------------------------------------------
  Split by protocol concern; shares the parent module namespace and imports.

Usage:
  Internal helpers are resolved through the parent package namespace.
============================================================================
```

## quic/flow_control.goose

Source: [quic/flow_control.goose:7](../../quic/flow_control.goose#L7)

```text
============================================================================
QUIC Flow Control (quic/flow_control.goose, RFC 9000 §4)
----------------------------------------------------------------------------
  new_flow_control -> remaining_{conn,stream}_credit -> can_send
    -> record_send / record_recv_{stream,reset} / on_app_read
    -> update_{remote,send}_max_data -> check_{conn,stream}_window_update

Usage:
  var fc = quic::new_flow_control(1048576, 65536);
  let rem = fc.remaining_conn_credit();
============================================================================
```

## quic/frames.goose

Source: [quic/frames.goose:7](../../quic/frames.goose#L7)

```text
============================================================================
QUIC Frames & Transport Params (quic/frames.goose, RFC 9000 §18-19)
----------------------------------------------------------------------------
  decode_frame{,_cursor} -> demux (core / ext / multipath / NAT discovery)
  encode_*_frame -> STREAM, CRYPTO, RESET, STOP_SENDING, MAX_*, NEW_TOKEN,
    NEW_CID, PATH_*, HANDSHAKE_DONE, ACK_FREQUENCY, CLOSE, DATAGRAM
  TransportParams: {encode,decode}_transport_params

Usage:
  let frame, next_off, ok = quic::decode_frame(src, 0);
============================================================================
```

## quic/frames_demux_internal.goose

Source: [quic/frames_demux_internal.goose:5](../../quic/frames_demux_internal.goose#L5)

```text
============================================================================
Frame Demux Dispatchers (quic/frames_demux_internal.goose, RFC 9000 §19)
----------------------------------------------------------------------------
  ftype -> demux_core_frame / demux_streams_limit_frame / demux_blocked_frame
    -> demux_session_frame / is_nat_discovery_frame_type -> decode_nat_*
    -> is_multipath_frame_type -> demux_multipath_frame

Usage:
  let ok = quic_internal::is_multipath_frame_type(ftype);
============================================================================
```

## quic/frames_internal.goose

Source: [quic/frames_internal.goose:5](../../quic/frames_internal.goose#L5)

```text
============================================================================
Frame Sub-Decoders (quic/frames_internal.goose, RFC 9000 §19)
----------------------------------------------------------------------------
  Bounds: quic_valid_offset_len (62-bit VarInt sum <= 2^62 - 1)
  Encode: encode_stream_frame_explicit
  Decode: decode_{ack,new_token,reset_stream,stop_sending,crypto,stream}_frame
    -> decode_{max_data,max_stream_data,new_conn_id,retire_conn_id}_frame
    -> demux_{datagram,ack_frequency}_frame

Usage:
  let ok = quic_internal::quic_valid_offset_len(offset, len);
============================================================================
```

## quic/internal.goose

Source: [quic/internal.goose:5](../../quic/internal.goose#L5)

```text
============================================================================
QUIC Shared Internals (quic/internal.goose)
----------------------------------------------------------------------------
  ACK/PTO: step_descending_ack_range / decode_ack_frame_ranges / loss & PTO
  CC/PMTU/Path: pacer_set_rate / cubic_compute_k / get_candidate_pmtu / 3x AA
  Flow/Stream: unspent credit / window renewal / stream limits / evicted IDs
  Secret wipe: zeroize_clear_buf

Usage:
  let ok = quic_internal::is_within_limit(offset, len, limit);
============================================================================
```

## quic/migration.goose

Source: [quic/migration.goose:7](../../quic/migration.goose#L7)

```text
============================================================================
Connection Migration & Path Probe (quic/migration.goose, RFC 9000 §8.2, §9)
----------------------------------------------------------------------------
  Initiated -> start_probing (PATH_CHALLENGE) -> Validating
    -> on_path_response (CT verify) -> Validated -> complete()
    -> fail_probing / retry_probe (bounded anti-amplification path state)
  Preferred address: decode_preferred_address -> probe_preferred_address

Usage:
  let addr = quic::new_endpoint_addr("203.0.113.10", 443);
  var mgr = quic::new_migration_manager(addr);
============================================================================
```

## quic/multipath.goose

Source: [quic/multipath.goose:6](../../quic/multipath.goose#L6)

```text
============================================================================
Multipath QUIC (quic/multipath.goose, draft-ietf-quic-multipath-21)
----------------------------------------------------------------------------
  Nonce: compute_multipath_nonce (IV XOR path_id + 0b00 + pn)
  Codecs: encode_{path_ack,path_abandon,path_status,path_*_conn_id}_frame
    -> encode_{max_path_id,paths_blocked,path_cids_blocked}_frame
  Slots: mp_{ensure,find}_path_slot / mp_record_path_{rx_pn,tx_packet}
    -> mp_apply_path_{ack,status} / mp_detect_lost_path_packets / abandon

Usage:
  let nonce = quic::compute_multipath_nonce(iv, path_id, pn);
============================================================================
```

## quic/nat_discovery.goose

Source: [quic/nat_discovery.goose:6](../../quic/nat_discovery.goose#L6)

```text
============================================================================
Address Discovery & NAT Codecs (quic/nat_discovery.goose)
----------------------------------------------------------------------------
  encode_observed_address_frame (0x9f81a6 / 0x9f81a7, IPv4/IPv6 + port)
  encode_add_address_frame (0x3d7f90 / 0x3d7f91)
  encode_reach_out_frame (0x3d7f92 / 0x3d7f93)
  encode_remove_address_frame (0x3d7f94, sequence id)

Usage:
  let ok = quic::encode_remove_address_frame(seq, out);
============================================================================
```

## quic/packet.goose

Source: [quic/packet.goose:7](../../quic/packet.goose#L7)

```text
============================================================================
Packet Framing, HP & Reassembly (quic/packet.goose, RFC 9000 §17, RFC 9001)
----------------------------------------------------------------------------
  Stream bits: is_{client,server,bidi,uni}_stream
  Headers: parse_header / encode_header / encode_stateless_reset_packet
  HP & PN: compute_hp_masks_batch / {apply,remove}_header_protection / decode_pn
  Path & Arena: PathState (3x AA) / ReassemblyBuffer (16 KiB SegmentedArena)

Usage:
  let hdr, ok = quic::parse_header(src, 8);
============================================================================
```

## quic/packet_internal.goose

Source: [quic/packet_internal.goose:5](../../quic/packet_internal.goose#L5)

```text
============================================================================
Packet & Arena Internals (quic/packet_internal.goose, RFC 9000/9001)
----------------------------------------------------------------------------
  Headers: parse_quic_{long,short}_header / encode_quic_long_header / BE u16/u32
  HP masks: {aes128,aes256,chacha20}_header_protect_mask / batch AES masks
  Arena: arena_{ensure_bytes,consume_front,write_uncovered_gaps}
    -> merge_reassembly_interval / validate_fin_constraints / shift_remove_at

Usage:
  let v = quic_internal::quic_read_be_u32(src);
============================================================================
```

## quic/server_endpoint.goose

Source: [quic/server_endpoint.goose:7](../../quic/server_endpoint.goose#L7)

```text
============================================================================
QUIC Server Endpoint (quic/server_endpoint.goose, RFC 9000/9001/9002)
----------------------------------------------------------------------------
  Initial DCID demux -> Retry token issue/open -> accept_new_initial_conn
    -> pump_conn_tls_crypto -> discard Initial/HS keys -> established streams
    -> 3x anti-amplification / PTO recovery / path validation / closing retry
    -> quic_server_drop_stats / quic_server_trim_arenas

Usage:
  let stats = quic::quic_server_drop_stats(ep);
  let _ = quic::quic_server_trim_arenas();
============================================================================
```

## quic/stream.goose

Source: [quic/stream.goose:7](../../quic/stream.goose#L7)

```text
============================================================================
QUIC Stream State Machine (quic/stream.goose, RFC 9000 §3-4)
----------------------------------------------------------------------------
  Send: Ready -> Send -> DataSent -> DataRecvd | ResetSent -> ResetRecvd
  Recv: Receive -> SizeKnown -> DataRecvd -> DataRead | ResetRecvd -> ResetRead
  QuicStreamTable: get_or_open_stream / open_local_stream / evicted ID tracking

Usage:
  var tbl = quic::new_stream_table(quic::QuicRole.Client);
  let sid, idx, ok = tbl.open_local_stream(true);
============================================================================
```

## quic/transport_params_internal.goose

Source: [quic/transport_params_internal.goose:5](../../quic/transport_params_internal.goose#L5)

```text
============================================================================
Transport Params Internals (quic/transport_params_internal.goose, RFC 9000)
----------------------------------------------------------------------------
  Encode: encode_tp_{bytes,flow_data,streams_and_ack,extensions}
    -> encode_tp_{version_info,cids_and_server}
  Decode: decode_single_tp (duplicate bitmask + role checks + preferred addr)

Usage:
  let ok = quic_internal::encode_tp_bytes(id, slice, out);
============================================================================
```

## server/app.goose

Source: [server/app.goose:5](../../server/app.goose#L5)

```text
============================================================================
Typed Route Enum Registration & Reply Dispatch (server/app.goose)
----------------------------------------------------------------------------
  EmptyRoute / QueryRoute / JsonRoute + route_enum_id<E> -> RadixRouter
    -> route_get / route_post / route_put / route_delete / route_method
    -> dispatch via Reply<T> (transport-free domain reply values)

Usage:
  server::route_get(srv, "/healthz", AppRoute.Health);
  let route = server::route_from_id<AppRoute>(ctx.handler_id);
============================================================================
```

## server/async_reactor.goose

Source: [server/async_reactor.goose:7](../../server/async_reactor.goose#L7)

```text
============================================================================
Async Server Reactor over core::host_* Push Links (server/async_reactor.goose)
----------------------------------------------------------------------------
  NetHost push events -> AsyncServerReactor -> StageDriverBridge<Stage, Driver>
    -> suspend route handler -> WakeToken -> LinkEventKind.Wake -> resume egress

Usage:
  let ok = server::async_reactor_listen_http(host, reactor, addr);
  let n = server::async_reactor_step(host, srv, reactor, app, 10, now_ns);
============================================================================
```

## server/cache.goose

Source: [server/cache.goose:10](../../server/cache.goose#L10)

```text
============================================================================
Coalescing HTTP Route Cache with Dual-Expiry Windows (server/cache.goose)
----------------------------------------------------------------------------
  HttpRouteCache (LRU list + nest slots, lower_expiry_ms / upper_expiry_ms)
    -> cache_lookup: HitFresh | HitStaleNeedsUpdate | Miss
    -> cache_store / cache_invalidate

Usage:
  var cache = server::new_http_route_cache(1000, 5000);
  let hit = server::cache_lookup(cache, now_ms, 10, "/items");
============================================================================
```

## server/cork.goose

Source: [server/cork.goose:7](../../server/cork.goose#L7)

```text
============================================================================
Outbound 16 KiB ServerCork Buffer Manager (server/cork.goose)
----------------------------------------------------------------------------
  headers + frames + chunks -> ServerCork (16384-byte buffer)
    -> cork_send_raw / server_cork_flush (single socket write)

Usage:
  var sc = server::new_server_cork(client_fd);
  let _ = server::cork_begin_http1_chunked(sc, res, "goose-wing");
  let _ = server::cork_write_sse_chunk(sc, "hello", "message", "1");
============================================================================
```

## server/edge_filter.goose

Source: [server/edge_filter.goose:7](../../server/edge_filter.goose#L7)

```text
============================================================================
Zero-Allocation L7 Edge Filter (server/edge_filter.goose)
----------------------------------------------------------------------------
  (method, path, HeaderMap) -> EdgeFilterRule[] (scope + constraints)
    -> EdgeFilterVerdict: Pass | BlockForbidden | ThrottleRate | DropConnection

Usage:
  let rule = server::make_edge_filter_rule("deny", "/admin",
      server::EdgeFilterVerdict.BlockForbidden);
  let _ = server::add_edge_filter_rule(filter, rule);
============================================================================
```

## server/h1_codec.goose

Source: [server/h1_codec.goose:5](../../server/h1_codec.goose#L5)

```text
============================================================================
HTTP/1.1 Wire Parser & Response Serializer (server/h1_codec.goose)
----------------------------------------------------------------------------
  wire bytes -> parse_http1_request_line -> parse_http1_headers_stream
    -> parse_http1_wire_request_with_limits (RFC 9110 / RFC 9112 checks)
  response + CachedHttpDate -> serialize_http1_response / error serializers

Usage:
  let st = server::parse_http1_wire_request_with_limits(wire, req, 16384, 65536);
  let ok = server::is_h2_client_preface(wire);
============================================================================
```

## server/h1_codec_internal.goose

Source: [server/h1_codec_internal.goose:5](../../server/h1_codec_internal.goose#L5)

```text
============================================================================
Internal HTTP/1.1 Lexical & Framing Helpers (server/h1_codec_internal.goose)
----------------------------------------------------------------------------
  SWAR space/method scan -> request-target/host/TE checks
    -> header-pair parse + H1HeaderParseCache -> chunked/framing validation

Usage:
  let pos = server_internal::swar_find_space(line, 0);
  let ok = server_internal::parse_http1_request_headers(wire, req, end);
============================================================================
```

## server/h1_serialize_internal.goose

Source: [server/h1_serialize_internal.goose:5](../../server/h1_serialize_internal.goose#L5)

```text
============================================================================
Internal HTTP/1.1 Response & Date Serializers (server/h1_serialize_internal.goose)
----------------------------------------------------------------------------
  wire_buf_* traits + ResponseHeaderFilter + ServerHeaderPolicy
    -> update_server_cached_date -> try_serialize_http1_{headers,response,chunked}

Usage:
  let ok = server_internal::try_serialize_http1_headers(res, "srv", out);
  let mask = server_internal::detect_response_presence_mask(res.headers);
============================================================================
```

## server/h2_mux_frames_internal.goose

Source: [server/h2_mux_frames_internal.goose:5](../../server/h2_mux_frames_internal.goose#L5)

```text
============================================================================
Internal HTTP/2 Inbound Frame Decoders (server/h2_mux_frames_internal.goose)
----------------------------------------------------------------------------
  SETTINGS / WINDOW_UPDATE / HEADERS / CONTINUATION / DATA frames
    -> pseudo-header & flow-control checks -> spill slabs / RST_STREAM

Usage:
  let err = server_internal::process_ingress_headers(sess, hdr, pay, out);
  server_internal::flush_pending_ingress_windows(sess, out);
============================================================================
```

## server/h2_mux_streams_internal.goose

Source: [server/h2_mux_streams_internal.goose:5](../../server/h2_mux_streams_internal.goose#L5)

```text
============================================================================
Internal HTTP/2 Stream Dispatch & Ingress (server/h2_mux_streams_internal.goose)
----------------------------------------------------------------------------
  ingest_h2_server_frames -> next_ready_h2_stream -> execute_h2_stream_async
    -> complete_pending_h2_stream_response -> emit_h2_stream_response / tails
  H1 upgrade probe -> try_upgrade_h1_to_h2c

Usage:
  let ok = server_internal::handle_h2_server_ingress(sess, in_wire, out, stage);
  let idx = server_internal::next_ready_h2_stream(sess);
============================================================================
```

## server/h2_mux_types_internal.goose

Source: [server/h2_mux_types_internal.goose:5](../../server/h2_mux_types_internal.goose#L5)

```text
============================================================================
Internal HTTP/2 Session & Stream Types (server/h2_mux_types_internal.goose)
----------------------------------------------------------------------------
  H2ServerSession -> H2ServerStream (+ lazy H2ServerStreamExtra & SpillSlab)
    -> emit_server_settings / emit_response_data / try_emit_response_headers
    -> initiate_graceful_shutdown / terminate_server_stream / cleanup

Usage:
  let sid, ok = server_internal::find_or_alloc_stream(sess, stream_id);
  let _ = server_internal::emit_rst_stream(stream_id, code, out);
============================================================================
```

## server/internal.goose

Source: [server/internal.goose:5](../../server/internal.goose#L5)

```text
============================================================================
Shared Internal Server Helpers (server/internal.goose)
----------------------------------------------------------------------------
  cache LRU list helpers | cork chunked writer | SNI pattern checks
  SoAConnTable timer-wheel & free-slot helpers | fixed/chunked stream readers

Usage:
  server_internal::touch_cache_lru(cache, idx);
  let valid = server_internal::is_active_slot(table, slot);
============================================================================
```

## server/packed_router.goose

Source: [server/packed_router.goose:7](../../server/packed_router.goose#L7)

```text
============================================================================
Self-Relative Packed Radix Route Arena (server/packed_router.goose)
----------------------------------------------------------------------------
  RadixTree -> compile_packed_route_tree (bottom-up) -> PackedRoute..[>..]
    -> find_packed_route_root -> match_packed_route (backward varint links)

Usage:
  var arena: server::PackedRoute..[>..] = [];
  let ok = server::compile_packed_route_tree(tree, arena);
  let m = server::match_packed_route(arena, "/users/42", params);
============================================================================
```

## server/pipeline.goose

Source: [server/pipeline.goose:6](../../server/pipeline.goose#L6)

```text
============================================================================
Server L7 Execution Pipeline & Stage Context (server/pipeline.goose)
----------------------------------------------------------------------------
  req -> ServerPipelineConfig (tiers, router, auth, cache, filters)
    -> execute_server_pipeline_with_stage / execute_server_pipeline_async
    -> suspend_server_request -> resume_server_pipeline_egress -> PipelineOutcome

Usage:
  var cfg = server::new_default_server_pipeline_config("127.0.0.1");
  let outcome = server::execute_pipeline(cfg, timer, ip, req, now, res, fut);
============================================================================
```

## server/pipeline_egress_internal.goose

Source: [server/pipeline_egress_internal.goose:5](../../server/pipeline_egress_internal.goose#L5)

```text
============================================================================
Internal Pipeline Egress Stages (server/pipeline_egress_internal.goose)
----------------------------------------------------------------------------
  route cache lookup/store -> ETag + Content-Digest -> body stream decompress
    -> compression + Vary + security headers -> dispatch_egress_pipeline

Usage:
  let key, ok = server_internal::build_route_cache_key(req, hid, out);
  let st = server_internal::dispatch_egress_pipeline(cfg, req, ctx, res, now);
============================================================================
```

## server/pipeline_ingress_internal.goose

Source: [server/pipeline_ingress_internal.goose:5](../../server/pipeline_ingress_internal.goose#L5)

```text
============================================================================
Internal Pipeline Ingress Stages (server/pipeline_ingress_internal.goose)
----------------------------------------------------------------------------
  Forwarded/CIDR IP checks -> slowloris -> expect-100 -> edge filter
    -> rate limit (IP/route/subject) -> route match -> CORS/CSRF -> cookie/JWT

Usage:
  let ip = server_internal::normalize_forwarded_ip(raw_val);
  let ok = server_internal::is_ip_in_cidr_list(ip_str, cidrs);
============================================================================
```

## server/pipeline_internal.goose

Source: [server/pipeline_internal.goose:5](../../server/pipeline_internal.goose#L5)

```text
============================================================================
Internal Pipeline Dispatch & Orchestration (server/pipeline_internal.goose)
----------------------------------------------------------------------------
  resolve_pipeline_route_match -> dispatch_ingress_pipeline
    -> finalize_post_auth_and_egress -> complete_pipeline_egress_and_hooks
    -> handle_head_method_suppression / maybe_store_server_route_cache

Usage:
  let pso = server_internal::resolve_route_effective_pso(match_res, caps);
  server_internal::handle_head_method_suppression(req.method[..], res);
============================================================================
```

## server/pool.goose

Source: [server/pool.goose:5](../../server/pool.goose#L5)

```text
============================================================================
Pooled Request State, Slabs & Timers (server/pool.goose)
----------------------------------------------------------------------------
  HeaderMapPool | ExtensionsPool | SpillSlabPool (linked body slabs)
  ReactorConnectionPool | ConnectionTimer | InlineHandlerFuture

Usage:
  let idx = server_internal::acquire_spill_slab(pool);
  server_internal::release_spill_slab_chain(pool, idx);
============================================================================
```

## server/prof_hooks.goose

Source: [server/prof_hooks.goose:5](../../server/prof_hooks.goose#L5)

```text
============================================================================
Weak-Linked Native Profiler Hooks (server/prof_hooks.goose)
----------------------------------------------------------------------------
  extern fn lit_prof_enter / lit_prof_leave / lit_rdtsc -> shim/profiler.c

Usage:
  let tok = wing_server_prof::lit_prof_enter("stage");
  wing_server_prof::lit_prof_leave(tok);
============================================================================
```

## server/reactor.goose

Source: [server/reactor.goose:8](../../server/reactor.goose#L8)

```text
============================================================================
Non-Blocking Reactor, TLS Multiplexer & HTTP/3 UDP (server/reactor.goose)
----------------------------------------------------------------------------
  HttpServer + listener -> SoAConnTable + worker H2 session pool
    -> serve_reactor / serve_reactor_tls / serve_h3 / serve_h3_l2

Usage:
  let lfd = server::reactor_listen_accelerated(srv);
  let _ = server::serve_reactor(srv, lfd);
============================================================================
```

## server/reactor_accel_internal.goose

Source: [server/reactor_accel_internal.goose:6](../../server/reactor_accel_internal.goose#L6)

```text
============================================================================
Accelerated Slot Quarantine, CQE Tag Layout, and Zero-Copy SEND Ownership

  [Active: slot_accel=true] --(close / error)--> reactor_quarantine_or_reset
      |                                                |
      | (no inflight ops)            (RX/TX/F_NOTIF inflight on RIO/uring)
      v                                                v
  reset + slot_gen++                 [Quarantined: slot_quarantined=true]
  free_reactor_conn_slot               |-- uring: cancel slot SQEs
      ^                                |-- wait for RX, TX, F_NOTIF CQEs
      |                                v
      +--- reactor_finalize_quarantined_slot (all inflight flags false)

  io_uring user_data (net/accel.goose):
    bits 32..35  kind (1=ACCEPT, 2=RECV, 3=SEND, 4=POLL, 5=EPOLL)
    bits 16..31  slot_gen (non-zero, wraps 65535 -> 1)
    bits  0..15  slot (< REACTOR_ACCEL_SLOTS = 2048)

  RIO tokens (net/accel.goose):
    socket_context   bits 16..31 slot_gen | bits 0..15 slot (< 256)
    request_context  bits  8..23 tx bid (when rio_tx_cq == 0) | bits 0..7 tag
                     (1=RX, 2=TX)

  Zero-copy SEND lifetime:
    SEND CQE -> tx_inflight = false
      |-- F_MORE set   -> tx_notif_pending = true (slab & close held)
      |-- F_NOTIF CQE  -> tx_notif_pending = false -> release slab / close

Usage:
  let n = server_internal::reactor_step_uring_completions(wk, srv, stage);
  let _ = server_internal::serve_h3_af_xdp(srv, ep, cfg, xsk, 64);
============================================================================
```

## server/reactor_async_internal.goose

Source: [server/reactor_async_internal.goose:6](../../server/reactor_async_internal.goose#L6)

```text
============================================================================
AsyncHttpConn / ParkedHttpRequest 4-Tuple Identity and Wake Ownership

  Ev(link) -> link_to_conn[lslot] -> conn_idx
                verify: conns[conn_idx].in_use && conn.link.raw == link.raw

  reserve_parked_http_slot(conn_idx, is_h2, stream_id)
    |-- parked.gen = next_non_zero_gen_u16(parked.gen)   (never 0)
    |-- parked stores 4-tuple: (conn_idx, link.raw, conn_seq, gen)
    |-- conn.parked_count++
    +-> returns WakeToken { owner=HTTP_SERVER, gen, slot, stream_id, req_seq }

  handle_http_wake_event(token)
    |-- check 1: parked.in_use && parked.gen == token.gen
    |-- check 2: conn.in_use && conn.link.raw == parked.link.raw
    |            && conn.req_seq == parked.conn_seq
    |-- mismatch -> dispatch_stale_resume (ResumeHandler) [+ release slot]
    +-- match    -> restore request -> resume H2 or H1 (unpause H1 RX)

  Close gate (close_after_tx):
    defers close_async_http_conn while tx_len > 0 || pending_h1_sync
    || parked_count > 0. Teardown clears link_to_conn only if it matches.

Usage:
  server_internal::handle_async_reactor_event(host, srv, reactor, app, ev);
  server_internal::sweep_async_reactor_timeouts(host, reactor, now_ns);
============================================================================
```

## server/reactor_conn_internal.goose

Source: [server/reactor_conn_internal.goose:5](../../server/reactor_conn_internal.goose#L5)

```text
============================================================================
Internal Reactor State, Buffers & Slot Lifecycle (server/reactor_conn_internal.goose)
----------------------------------------------------------------------------
  ReactorSlotPool + pooled_buf_* spans + TLS handshake/CT slots
    -> reactor_drain_listener -> accept/init/evict slot -> phase deadlines
    -> reactor_step_drain_gate -> reactor_cleanup_slot / reactor_cleanup_all

Usage:
  server_internal::free_reactor_conn_slot(slot_pool, slot);
  let gen = server_internal::next_non_zero_gen_u16(cur_gen);
============================================================================
```

## server/reactor_dispatch.goose

Source: [server/reactor_dispatch.goose:4](../../server/reactor_dispatch.goose#L4)

```text
============================================================================
Reactor WebSocket, H1, and H2 slot dispatch helpers.
----------------------------------------------------------------------------
  Split by protocol concern; shares the parent module namespace and imports.

Usage:
  Internal helpers are resolved through the parent package namespace.
============================================================================
```

## server/reactor_events.goose

Source: [server/reactor_events.goose:4](../../server/reactor_events.goose#L4)

```text
============================================================================
Reactor SNI wait, completed RX handling, event dispatch, and TLS accept helpers.
----------------------------------------------------------------------------
  Split by protocol concern; shares the parent module namespace and imports.

Usage:
  Internal helpers are resolved through the parent package namespace.
============================================================================
```

## server/reactor_io_internal.goose

Source: [server/reactor_io_internal.goose:5](../../server/reactor_io_internal.goose#L5)

```text
============================================================================
Internal Reactor Socket/kTLS/TLS I/O Loops (server/reactor_io_internal.goose)
----------------------------------------------------------------------------
  reactor_dispatch_events -> accept TLS / handle completed RX / flush TX
    -> reactor_handle_ingress -> reactor_process_slot_plaintext (H1/H2/WS)
    -> reactor_send_slot_wire / reactor_request_slot_close

Usage:
  server_internal::reactor_dispatch_events(wk, srv, stage, n_events);
  server_internal::reactor_request_slot_close(wk, slot);
============================================================================
```

## server/reactor_plaintext.goose

Source: [server/reactor_plaintext.goose:4](../../server/reactor_plaintext.goose#L4)

```text
============================================================================
Reactor plaintext ingress handling and TLS handshake stepping.
----------------------------------------------------------------------------
  Split by protocol concern; shares the parent module namespace and imports.

Usage:
  Internal helpers are resolved through the parent package namespace.
============================================================================
```

## server/reactor_tls.goose

Source: [server/reactor_tls.goose:4](../../server/reactor_tls.goose#L4)

```text
============================================================================
Reactor TLS ingress, sealing/unsealing, ALPN, and async handshake helpers.
----------------------------------------------------------------------------
  Split by protocol concern; shares the parent module namespace and imports.

Usage:
  Internal helpers are resolved through the parent package namespace.
============================================================================
```

## server/reply.goose

Source: [server/reply.goose:5](../../server/reply.goose#L5)

```text
============================================================================
Transport-Free Reply<T> & RFC 9457 Errors (server/reply.goose)
----------------------------------------------------------------------------
  DomainError (4xx/5xx helpers) + Reply<T> -> write_reply / write_out_reply
    -> HTTP status, headers, and RFC 9457 problem JSON body

Usage:
  let err = server::err_not_found("missing item");
  let rep = server::fail<server::EmptyBody>(err);
  server::write_reply(res, rep);
============================================================================
```

## server/router.goose

Source: [server/router.goose:5](../../server/router.goose#L5)

```text
============================================================================
Method-Segregated Radix Router & L0 Table (server/router.goose)
----------------------------------------------------------------------------
  add_route / add_static_route / RouteGroup -> L0RegisterTable + RadixTree
    -> canonicalize_route_path -> match_route -> Found | NotFound | 405

Usage:
  var r = server::new_radix_router();
  let _ = server::add_route(r, "GET", "/users/:id", 10);
  let m = server::match_route(r, "GET", "/users/42", params);
============================================================================
```

## server/router_internal.goose

Source: [server/router_internal.goose:5](../../server/router_internal.goose#L5)

```text
============================================================================
Internal Radix Trie & Path Helpers (server/router_internal.goose)
----------------------------------------------------------------------------
  PSO/ingress/egress mask codecs | path normalization & dot-dot checks
    -> traverse_or_insert_static / insert_route_dynamic_step
    -> step_route_node / pop_route_backtrack

Usage:
  let mask = server_internal::pso_mask_to_srv_ingress(pso_mask);
  let clean, ok = server_internal::extract_valid_route_path_component(raw);
============================================================================
```

## server/router_l0_internal.goose

Source: [server/router_l0_internal.goose:6](../../server/router_l0_internal.goose#L6)

```text
============================================================================
Internal L0 SWAR Table & Method Dispatch (server/router_l0_internal.goose)
----------------------------------------------------------------------------
  match_l0 (packed word lanes) | static route payload lookup
    -> custom method tree match | Allow header builder (405 resolution)

Usage:
  let idx = server_internal::find_router_method_tree_index(router, "GET");
  let ok = server_internal::match_l0(tbl, path, out_res);
============================================================================
```

## server/server.goose

Source: [server/server.goose:6](../../server/server.goose#L6)

```text
============================================================================
Core HttpServer Engine & Wire Coordinator (server/server.goose)
----------------------------------------------------------------------------
  HttpServer (routes, WS pub/sub, TLS/SNI, limits, timeouts, run state)
    -> serve / serve_tls / handle_connection_wire / handle_connection_pipe
    -> static mmap transfer | H1 readiness probes | proxy-protocol checks

Usage:
  var srv = server::new_http_server("127.0.0.1", 8080);
  server::add_static_get_route(srv, "/healthz", "text/plain", "ok");
  let lfd = server::listen_http_server(srv);
============================================================================
```

## server/server_fast_l0_internal.goose

Source: [server/server_fast_l0_internal.goose:5](../../server/server_fast_l0_internal.goose#L5)

```text
============================================================================
Internal Fast L0 Static & Pipelined Turns (server/server_fast_l0_internal.goose)
----------------------------------------------------------------------------
  is_noop_server_stage + can_try_fast_l0_static -> drain_fast_l0_static_stream
    -> drain_fast_server_req_stream | drain_pipelined_stream_turns

Usage:
  let ok = server_internal::can_try_fast_l0_static(srv, stage);
  let n = server_internal::drain_pipelined_stream_turns(srv, in_s, out, stage);
============================================================================
```

## server/server_h1_internal.goose

Source: [server/server_h1_internal.goose:5](../../server/server_h1_internal.goose#L5)

```text
============================================================================
Internal HTTP/1.1 Wire Turn Execution (server/server_h1_internal.goose)
----------------------------------------------------------------------------
  policy & timeout resolution -> SNI/TRACE/WS/Expect-100 checks
    -> execute_single_h1_wire_turn / dispatch_pipelined_request
    -> parse failure errors & Connection: close handling

Usage:
  let pol = server_internal::resolve_server_header_policy(srv);
  let closed = server_internal::check_and_apply_connection_close(req, res);
============================================================================
```

## server/server_transport_internal.goose

Source: [server/server_transport_internal.goose:5](../../server/server_transport_internal.goose#L5)

```text
============================================================================
Internal WS/TLS/H2 Transport & Accept Loops (server/server_transport_internal.goose)
----------------------------------------------------------------------------
  WS upgrade + compression | TLS backend config + SNI accept handshake
  H2 preface/pipe ingress | serve_page_ring_loop | serve_pipe_loop

Usage:
  let ok = server_internal::is_valid_alpn_wire(alpn_wire);
  server_internal::configure_accepted_tcp_conn(conn_fd, srv);
============================================================================
```

## server/sni.goose

Source: [server/sni.goose:5](../../server/sni.goose#L5)

```text
============================================================================
Dynamic Runtime SNI Multi-Cert Registry (server/sni.goose)
----------------------------------------------------------------------------
  SniRegistry (nest arena + wildcard matcher, RFC 6066 / RFC 6125)
    -> add_server_name / remove_server_name / resolve_sni_credentials
    -> resolve_sni_mtls_policy / lookup_sni_ocsp_handle

Usage:
  let _ = server::add_server_name(srv, "*.example.com", cert_pem, key_pem);
  let creds, ok = server::resolve_sni_credentials(srv, "api.example.com");
============================================================================
```

## server/soa_timer.goose

Source: [server/soa_timer.goose:9](../../server/soa_timer.goose#L9)

```text
============================================================================
Structure-of-Arrays Connection & Timer Table (server/soa_timer.goose)
----------------------------------------------------------------------------
  root struct SoAConnTable (hot fd/tick/wheel + packed meta/peers + sparse sni)
    -> soa_table_alloc / soa_table_touch / soa_table_free
    -> soa_table_sweep_expired (1-byte tick wheel sweep)

Usage:
  let slot = server::soa_table_alloc(table, fd, tick);
  server::soa_table_touch(table, slot, next_tick);
  let n = server::soa_table_sweep_expired(table, wheel, out_expired);
============================================================================
```

## server/stream.goose

Source: [server/stream.goose:6](../../server/stream.goose#L6)

```text
============================================================================
Unified Streaming Response API (server/stream.goose)
----------------------------------------------------------------------------
  ResponseStream (Http1 | Http2 | Http3 flow-control backpressure)
    -> stream_begin -> stream_write / stream_flush -> stream_end
    -> stream_on_window_update / stream_on_quic_max_data

Usage:
  var s = server::make_http1_response_stream(sock_fd);
  let _ = server::stream_begin(s, res);
  let _, _ = server::stream_write(s, payload);
============================================================================
```

## server/stream_consumer.goose

Source: [server/stream_consumer.goose:6](../../server/stream_consumer.goose#L6)

```text
============================================================================
Streaming Request Body Consumer & Flow Windows (server/stream_consumer.goose)
----------------------------------------------------------------------------
  HttpStreamConsumer: begin_http_stream_request -> feed_http_stream_chunk
  RequestStreamWindow: ingress -> consume -> WindowReplenishment (H2/QUIC)

Usage:
  var win = server::make_request_stream_window(server::WindowProtocol.Http2, 1);
  let ok = server::request_window_on_ingress(win, recv_len);
  let avail = server::request_window_available(win);
============================================================================
```

## server/stream_internal.goose

Source: [server/stream_internal.goose:6](../../server/stream_internal.goose#L6)

```text
============================================================================
Internal Protocol Streaming Emitters (server/stream_internal.goose)
----------------------------------------------------------------------------
  stream_begin_http{1,2,3} | stream_write_http{1,2,3} | stream_end_http1
    -> stream_emit_h2_frame | stream_flush_pending_ctrl | replenish_single_window

Usage:
  let st = server_internal::stream_flush_pending_ctrl(stream);
  let rc = server_internal::cork_flush_error_code(flushed, false);
============================================================================
```

## server/workers.goose

Source: [server/workers.goose:15](../../server/workers.goose#L15)

```text
============================================================================
Opt-In SO_REUSEPORT Multi-Worker Launcher (server/workers.goose)
----------------------------------------------------------------------------
  ReactorWorkerPoolConfig -> spawn worker threads (goose build only)
    -> per-worker reactor loop -> destroy_http_server + trim pools on exit

Usage:
  let cfg = server::ReactorWorkerPoolConfig { worker_count: 4, .. };
  let _ = server::serve_workers(srv, cfg);
============================================================================
```

## spar/effect.goose

Source: [spar/effect.goose:13](../../spar/effect.goose#L13)

```text
=========================================================================
Single-loop Sans-IO symmetry (Client, Server, Proxy share one Effect loop)

  Caller owns: rx_buf (const u8[:]), out (u8[:]), clock (now_ns: u64)
  Signature:   step(conn, input, consumed: i64&, out: u8[:], now_ns: u64)
                 -> Effect

  Client:  SendHead -> Send -> Bytes -> Deliver(Headers/Data/Trailers)
  Server:  Bytes -> Deliver(Headers/Data/Trailers) -> SendHead -> Send
  Proxy:   H2 Deliver(Headers { head })
             -> H1 Input.SendHead { view: head }  (same frame, 0 copy)
             -> H1 Effect.Send { data: out[..n] }

  Ownership & lifetime:
    * Effect.Deliver borrows input.data or codec scratch/quill.entries;
      valid only until the next step() call on that codec.
    * Effect.Send borrows caller-owned out[..written]; caller drains or
      copies it before reusing out for the next step().
    * If out.len cannot fit the outbound frame/head, step() emits
      Effect.Close { err: ProtoError.OutputFull, ... } without truncating.
    * consumed advances strictly by decoded bytes for the emitted Effect.

  Error-then-close sequencing (pending_close):
    1. Fatal wire error requiring a reply stores pending_close + wire code
       and returns Effect.Send (H1 4xx response or H2 GOAWAY).
    2. Next Input.Flush (or step entry) calls effect_close_pending(),
       clearing both pending fields and returning Effect.Close.
=========================================================================
```

## spar/h1.goose

Source: [spar/h1.goose:8](../../spar/h1.goose#L8)

```text
============================================================================
HTTP/1.1 Sans-IO State Machine (zero globals, zero [>..], ~1.7 KiB H1Conn)
----------------------------------------------------------------------------
  Inbound:
    StartLine --(CL == 0 / no req body / 1xx,204,304)--> keep_alive ? StartLine : Done
    StartLine --(CL > 0 or close-delim resp)-----------> FixedBody --(done)--> StartLine/Done
    StartLine --(TE: chunked)--------------------------> ChunkSize <-> ChunkData -> ChunkCrlf
                                                            |
                                                         (size==0)
                                                            v
                                                        ChunkTrailer -(CRLFCRLF)-> StartLine/Done
  Error-then-close (Role.Server):
    any phase --(syntax/smuggle/limit/timeout)--> write 4xx -> pending_close -> Flush -> Close

  Outbound (orthogonal tx_chunked / tx_body_rem):
    SendHead -> optional auto Host + CL/TE framing -> SendData (raw or chunked) -> 0\r\n\r\n
============================================================================
```

## spar/h2.goose

Source: [spar/h2.goose:4](../../spar/h2.goose#L4)

```text
============================================================================
Module map:
  Input.Bytes -> parse_h2_frame_header -> h2_handle_* -> H2Conn.streams
              -> Effect.{NeedBytes, Send, Deliver, Timer, Close}
  Input.{SendHead, SendData, SendDataHeader, ResetStream, GoAway, Flush}
              -> hpack_encode_block / frame writer -> Effect.Send

State diagram:
  NeedClientPreface --(24B PRI preface)--> NeedInitialSettings
                    --(peer SETTINGS)---> Ready
                    --(GOAWAY / err)----> GoAwaySent -> Closed

Frame header layout (RFC 9113 Section 4.1, 9 bytes big-endian):
  +------------------+------+-------+---+-----------------------+
  |    Length (24)   | Type | Flags | R | Stream Identifier(31) |
  +------------------+------+-------+---+-----------------------+

Usage:
  var h2 = H2Conn { role: Role.Server, .. };
  var consumed: i64 = 0;
  let eff = h2_step(h2, Input.Bytes { data: wire, eof: false }, consumed, out[..], now_ns);

Non-goals: server push, RFC 7540 priorities, TLS, socket I/O.
============================================================================
```

## spar/proxy.goose

Source: [spar/proxy.goose:17](../../spar/proxy.goose#L17)

```text
============================================================================
Zero-Copy QuillView Bridge (single call frame, zero header byte buffering)
----------------------------------------------------------------------------
  C2P -> h2_step(p.h2) -> Deliver(Headers { head: QuillView })
                            | (same frame; head borrows p.h2.scratch)
                            v
                          h1_step(p.h1, SendHead { view: head }) -> P2S

  S2P -> h1_step(p.h1) -> Deliver(Headers { head: QuillView })
                            | (same frame; head borrows S2P wire)
                            v
                          h2_step(p.h2, SendHead { view: head }) -> P2C

  Serialization: when active_h2_stream != 0, proxy_should_defer_h2 peeks the
    9-byte frame header and enqueues non-active stream IDs while leaving
    their raw frames in C2P until the active H1 exchange completes.
============================================================================
```

## spar/quill.goose

Source: [spar/quill.goose:12](../../spar/quill.goose#L12)

```text
============================================================================
Quill Zero-Copy Offset Layout
----------------------------------------------------------------------------
  wire:    const u8[:]     (caller RX buffer; H1 headers & raw H2 literals)
  scratch: u8[..16384]     (decoded HPACK dynamic/Huffman strings only)
  static:  HPACK_STATIC_*  (RFC 7541 Appendix A, indices 1..61)

  QuillEntry (12 B packed, max 128 = 1,536 B):
    +----------+----------+----------+----------+---------+-------+-----+-------+
    | name_off | name_len | val_off  | val_len  | name_id | s_idx | src | flags |
    |   u16    |   u16    |   u16    |   u16    |   u8    |  u8   |  u8 |  u8   |
    +----------+----------+----------+----------+---------+-------+-----+-------+
  src_kind: 0=wire, 1=scratch, 2=static name + scratch val, 3=static both
  known_mask: bit (name_id) for KnownId 0..37; bloom: 2-bit folded FNV-1a
============================================================================
```

## spar/tunnel.goose

Source: [spar/tunnel.goose:12](../../spar/tunnel.goose#L12)

```text
============================================================================
Deterministic Simulation Tunnel (zero globals, zero [>..], ~690 KiB stack)
----------------------------------------------------------------------------
  +--------------+  c2p  +-------------+  p2s  +--------------+
  | H2Conn       | ----> | ProxyBridge | ----> | H1Conn       |
  | (Client)     | <---- | (H2S + H1C) | <---- | (Server)     |
  +--------------+  p2c  +-------------+  s2p  +--------------+

  Each pipe stores 64 fixed TunnelPackets (data: u8[..2048], deliver_at_ns).
  Deliver times stay monotonic per pipe so jitter coalesces bursts without
  reordering bytes; max_chunk = 1 splits reads at 1 byte on receive.
============================================================================
```

## tls/asn1.goose

Source: [tls/asn1.goose:6](../../tls/asn1.goose#L6)

```text
============================================================================
Strict ASN.1 DER and Time Parser (tls/asn1.goose, X.690, RFC 5280)
----------------------------------------------------------------------------
  ByteCursor -> get_asn1_element / get_any_asn1_element / get_asn1_integer
  BIT STRING -> get_asn1_bit_string / validate_asn1_bit_string
  Span16     -> span_from_end / span_slice (zero-copy DER sub-slices)
  time bytes -> parse_asn1_time / parse_generalized_time -> Unix seconds

Usage:
  var elem = core::make_byte_cursor("");
  let ok = get_asn1_element(c, 0x30, elem);
============================================================================
```

## tls/backend.goose

Source: [tls/backend.goose:6](../../tls/backend.goose#L6)

```text
============================================================================
Pluggable Sans-IO TLS Backend (tls/backend.goose, RFC 8446)
----------------------------------------------------------------------------
  TlsBackendConfig -> tls_endpoint_open -> TlsEndpoint handle
  wire bytes <-> feed_wire / step_handshake / drain_wire
  app bytes  <-> write_app / read_app / shutdown / close

Usage:
  let ep, st = tls::tls_endpoint_open(cfg);
  let step = tls::tls_endpoint_step_handshake(ep);
============================================================================
```

## tls/backend_native_internal.goose

Source: [tls/backend_native_internal.goose:5](../../tls/backend_native_internal.goose#L5)

```text
============================================================================
Native TLS C-Shim Bindings (tls/backend_native_internal.goose)
----------------------------------------------------------------------------
  TlsBackendKind / TlsMinVersion -> kind/status/flag i32 codecs
  resolve_native_open_kind -> OpenSSL / Schannel / SecureTransport FFI
  wing_tls_backend_* / wing_tls_client_ctx_* / wing_tls_server_ctx_*

Usage:
  let code, ok = resolve_native_open_kind(cfg, false);
  let avail = native_tls_backend_available(code);
============================================================================
```

## tls/backend_net_transport.goose

Source: [tls/backend_net_transport.goose:5](../../tls/backend_net_transport.goose#L5)

```text
============================================================================
Blocking FD Bridge for TlsEndpoint (tls/backend_net_transport.goose)
----------------------------------------------------------------------------
  fd + TlsBackendConfig -> endpoint_client/server_handshake_fd -> slot_id
  slot_id -> endpoint_transport_send / recv_slice / close / active_kind

Usage:
  let slot_id, alpn, st = tls::endpoint_client_handshake_fd(fd, cfg, 5000);
  let n = tls::endpoint_transport_recv_slice(fd, slot_id, buf[..], 5000);
============================================================================
```

## tls/backend_pure_hs_internal.goose

Source: [tls/backend_pure_hs_internal.goose:5](../../tls/backend_pure_hs_internal.goose#L5)

```text
============================================================================
PureGoose Handshake Engine (tls/backend_pure_hs_internal.goose, RFC 8446)
----------------------------------------------------------------------------
  TlsBackendConfig -> open_endpoint_with_role -> PureTlsSlot
  PureTlsSlot -> pure_step_handshake_loop (client and server FSM)
  0-RTT ticket_id -> pure_check_zero_rtt_replay (strike register)

Usage:
  let ep, st = open_endpoint_with_role(cfg, false);
  let next_st = pure_step_handshake_loop(slot);
============================================================================
```

## tls/backend_pure_internal.goose

Source: [tls/backend_pure_internal.goose:5](../../tls/backend_pure_internal.goose#L5)

```text
============================================================================
PureGoose Endpoint Slots and I/O (tls/backend_pure_internal.goose)
----------------------------------------------------------------------------
  PureTlsSlot arena -> alloc_pure_tls_slot / reset_and_wipe_pure_slot_locked
  wire_in/wire_out  -> pure_endpoint_feed_wire / drain_wire / read / write
  key setup         -> pure_derive_hs_traffic_keys / pure_install_app_keys

Usage:
  let n, st = pure_endpoint_feed_wire(ep, ciphertext);
  let m, out_st = pure_endpoint_drain_wire(ep, dst[..]);
============================================================================
```

## tls/backend_transport_internal.goose

Source: [tls/backend_transport_internal.goose:5](../../tls/backend_transport_internal.goose#L5)

```text
============================================================================
Endpoint Transport Slot Loops (tls/backend_transport_internal.goose)
----------------------------------------------------------------------------
  slot_id -> get/set/release_backend_transport_ep (generation checked)
  fd + ep -> endpoint_run_handshake_fd -> tls_drive_blocking_endpoint_handshake
  pure    -> pure_open_blocking_client/server_endpoint

Usage:
  let ep, gen, ok = get_backend_transport_ep(slot_id);
  let st = endpoint_run_handshake_fd(ep, fd, 5000);
============================================================================
```

## tls/cert_compression.goose

Source: [tls/cert_compression.goose:6](../../tls/cert_compression.goose#L6)

```text
============================================================================
TLS Certificate Compression (tls/cert_compression.goose, RFC 8879)
----------------------------------------------------------------------------
  raw msg -> parse_compressed_certificate_msg -> CompressedCertificate
  payload -> decompress_certificate_payload (Brotli / Zstd quota check)
  bytes   -> encode_compressed_certificate -> handshake body

Usage:
  let msg, ok = parse_compressed_certificate_msg(payload);
  let ok2 = decompress_certificate_payload(msg, out);
============================================================================
```

## tls/client_handshake.goose

Source: [tls/client_handshake.goose:5](../../tls/client_handshake.goose#L5)

```text
============================================================================
Blocking TLS 1.3 Client Handshake (tls/client_handshake.goose, RFC 8446)
----------------------------------------------------------------------------
  fd + ClientHandshakeConfig -> client_handshake
    -> TlsEndpoint client handshake -> CipherSlot handle

Usage:
  let slot, ok = tls::client_handshake(fd, cfg);
  if ok { tls::transport_close(fd, slot); }
============================================================================
```

## tls/crl.goose

Source: [tls/crl.goose:5](../../tls/crl.goose#L5)

```text
============================================================================
X.509 CRL API and Handle Pool (tls/crl.goose, RFC 5280 Section 5)
----------------------------------------------------------------------------
  CRL DER  -> parse_x509_crl -> ParsedCrl -> crl_is_revoked (binary search)
  raw CRL  -> check_crl_der_revocation / x509_verify_crl_signature
  CrlHandle -> crl_alloc / crl_retain / crl_release / crl_len

Usage:
  var crl = tls::ParsedCrl { .. };
  let ok = tls::parse_x509_crl(raw_crl, crl);
============================================================================
```

## tls/csr.goose

Source: [tls/csr.goose:5](../../tls/csr.goose#L5)

```text
============================================================================
PKCS#10 ECDSA P-256 CSR Builder (tls/csr.goose, RFC 2986)
----------------------------------------------------------------------------
  domain + SANs + P-256 pub/priv -> csr_validate_inputs
    -> csr_encode_p256_spki / csr_encode_san_attributes -> DER CSR

Usage:
  var der: u8[>..] = [];
  let ok = tls::build_pkcs10_csr_p256_der(cn, sans, pub_xy, priv_d, der);
============================================================================
```

## tls/ech.goose

Source: [tls/ech.goose:6](../../tls/ech.goose#L6)

```text
============================================================================
Encrypted Client Hello API (tls/ech.goose, RFC 9849)
----------------------------------------------------------------------------
  HTTPS RR bytes -> parse_ech_config_list -> select_ech_config
  inner CH       -> seal_ech_inner (HPKE RFC 9180)
  ServerHello/EE -> verify_ech_acceptance_confirmation / retry configs

Usage:
  var list = tls::EchConfigList { .. };
  let ok = tls::parse_ech_config_list(raw, list);
============================================================================
```

## tls/ech_internal.goose

Source: [tls/ech_internal.goose:5](../../tls/ech_internal.goose#L5)

```text
============================================================================
Internal ECH Parsing and FSM (tls/ech_internal.goose, RFC 9849)
----------------------------------------------------------------------------
  ECHConfig bytes -> parse_ech_config_entry / parse_ech_config_list_syntax
  inner/outer CH  -> build_encoded_client_hello_inner / outer extension
  SH/HRR confirm  -> compute_ech_confirm_from_transcript / ech_fsm_on_server_hello

Usage:
  let st = parse_ech_config_entry(raw, cfg);
  zeroize_ech_client_state(ech_state);
============================================================================
```

## tls/handshake.goose

Source: [tls/handshake.goose:6](../../tls/handshake.goose#L6)

```text
============================================================================
TLS 1.3 Handshake Codecs (tls/handshake.goose, RFC 8446 Section 4)
----------------------------------------------------------------------------
  header/body -> parse_handshake_header / parse_extensions_block
  SH / HRR    -> parse_live_server_hello / validate_server_random_downgrade
  auth / NST  -> parse/encode CertificateRequest, CV, KeyUpdate, ticket

Usage:
  let msg_type, msg_len, ok = parse_handshake_header(data);
  let ext, found = find_extension(entries, 0x0010);
============================================================================
```

## tls/handshake_internal.goose

Source: [tls/handshake_internal.goose:5](../../tls/handshake_internal.goose#L5)

```text
============================================================================
Internal Handshake FSM and Parsers (tls/handshake_internal.goose)
----------------------------------------------------------------------------
  client/server HsState -> client_wait_* / server_wait_* transitions
  extensions            -> check_and_add_extension / SNI / ALPN / key_share
  NewSessionTicket      -> read_ticket_* / validate_ticket_tls_flags

Usage:
  let next_st, ok = client_wait_pre_transition(st, msg_type, is_hrr);
  let valid = validate_sni_host_bytes(host);
============================================================================
```

## tls/handshake_io_client_internal.goose

Source: [tls/handshake_io_client_internal.goose:5](../../tls/handshake_io_client_internal.goose#L5)

```text
============================================================================
Internal Client Handshake Helpers (tls/handshake_io_client_internal.goose)
----------------------------------------------------------------------------
  ECH client -> build_ech_sealed_client_hello / GREASE / SH confirm
  HRR / PSK  -> regenerate_client_hrr_keyshare / patch_client_hello_psk_binder
  verify     -> verify_server_cert_and_signature / tls_setup_client_cipher_slot

Usage:
  let alert = classify_sh_failure_alert(sh_msg);
  let ok = is_group_offered_in_client_hello(sel, offered, pq);
============================================================================
```

## tls/handshake_io_server_internal.goose

Source: [tls/handshake_io_server_internal.goose:5](../../tls/handshake_io_server_internal.goose#L5)

```text
============================================================================
Internal Server Handshake Helpers (tls/handshake_io_server_internal.goose)
----------------------------------------------------------------------------
  CH bytes -> parse_server_client_hello / try_decrypt_ech_ch1/ch2_with_ctx
  keygen   -> generate_server_handshake_keys_for_group
  mTLS/key -> verify_client_cert_and_signature / tls_setup_server_cipher_slot

Usage:
  let ok = parse_server_client_hello(ch_msg, cfg, choice);
  zeroize_server_ch_choice(choice);
============================================================================
```

## tls/handshake_wire_internal.goose

Source: [tls/handshake_wire_internal.goose:5](../../tls/handshake_wire_internal.goose#L5)

```text
============================================================================
Internal Handshake Wire Codecs (tls/handshake_wire_internal.goose)
----------------------------------------------------------------------------
  SH/HRR     -> apply_hrr/regular_server_hello_exts / compress_hrr_transcript
  extensions -> encode/parse supported_groups, versions, key_share, quic_tp
  post-HS    -> encode_new_session_ticket / KeyUpdate / early_data / CV verify

Usage:
  let ok = encode_handshake_header(msg_type, body_len, hdr);
  let ver, ok2 = parse_server_supported_versions(ext_bytes);
============================================================================
```

## tls/internal.goose

Source: [tls/internal.goose:5](../../tls/internal.goose#L5)

```text
============================================================================
TLS Internal Leaf Helpers (tls/internal.goose)
----------------------------------------------------------------------------
  locks / time -> native_tls_state_lock / unlock / parse_2digit / epoch math
  PKI / PEM    -> crl_find_serial_slot / pem_find_* / rsa and p256 checks
  constants    -> ASN.1 mask LUT, revocation age limit, SHA-512 RSA OID

Usage:
  let val, ok = parse_2digit(buf, 0);
  let idx, found = crl_find_serial_slot(serials, serial);
============================================================================
```

## tls/io_stream.goose

Source: [tls/io_stream.goose:6](../../tls/io_stream.goose#L6)

```text
============================================================================
Generic TLS <Io> Stream Adapter (tls/io_stream.goose)
----------------------------------------------------------------------------
  <Io> + TlsEndpoint -> TlsIoStream<Io>
  stream ops         -> tls_io_open / handshake / send / recv_slice / close

Usage:
  var s, st = tls::tls_io_open(io, cfg);
  let hs_st = tls::tls_io_handshake(s);
============================================================================
```

## tls/key_schedule.goose

Source: [tls/key_schedule.goose:6](../../tls/key_schedule.goose#L6)

```text
============================================================================
TLS 1.3 Key Schedule (tls/key_schedule.goose, RFC 8446 Section 7)
----------------------------------------------------------------------------
  PSK -> ks_init_early_secret -> ks_derive_early_traffic
  ECDHE -> ks_advance_to_handshake -> ks_derive_handshake_traffic
  transcript -> ks_advance_to_master -> resumption / exporter / Finished
  0-RTT -> strike_register_init / strike_register_check_and_insert

Usage:
  var ks, ok = ks_init(0x1301);
  let ok2 = ks_init_early_secret(ks, "");
============================================================================
```

## tls/ocsp.goose

Source: [tls/ocsp.goose:5](../../tls/ocsp.goose#L5)

```text
============================================================================
OCSP Stapling API and Handle Pool (tls/ocsp.goose, RFC 6960)
----------------------------------------------------------------------------
  OCSP DER -> parse_ocsp_response / validate_ocsp_stapling / verify signature
  ext data -> unwrap_ocsp_response
  handle   -> tls_ocsp_staple_retain / release / len / is_valid / read_into

Usage:
  let alert = tls::validate_ocsp_stapling(der, leaf, leaf_der, now, issuer);
  let ok = tls_ocsp_staple_read_into(h, out);
============================================================================
```

## tls/pem.goose

Source: [tls/pem.goose:5](../../tls/pem.goose#L5)

```text
============================================================================
PEM Decoder and Credential Loader (tls/pem.goose, RFC 7468)
----------------------------------------------------------------------------
  PEM text -> pem_next_block -> DER certificate or private key bytes
  anchors  -> add_trust_anchors_pem / trust_store_add_pem / load_pem_file
  server   -> parse_private_key_pem / load_server_credentials_pem

Usage:
  var label: u8[..64] = [];
  let ok = tls::pem_next_block(pem, idx, label, der);
============================================================================
```

## tls/pki_crl_internal.goose

Source: [tls/pki_crl_internal.goose:5](../../tls/pki_crl_internal.goose#L5)

```text
============================================================================
Internal X.509 CRL Engine (tls/pki_crl_internal.goose, RFC 5280 Section 5)
----------------------------------------------------------------------------
  raw CRL -> crl_peek_issuer_dn / x509_crl_read_outer_sig
  entries -> parse_crl_revoked_entries (sorted serial array)
  verify  -> crl_check_der_revocation_core / x509_verify_crl_signature_with_pubkey

Usage:
  let dn, ok = crl_peek_issuer_dn(raw_crl);
  let ok2 = parse_crl_revoked_entries(revoked_raw, true, out_crl);
============================================================================
```

## tls/pki_nc_san_internal.goose

Source: [tls/pki_nc_san_internal.goose:5](../../tls/pki_nc_san_internal.goose#L5)

```text
============================================================================
Internal SAN and Name Constraints (tls/pki_nc_san_internal.goose, RFC 5280)
----------------------------------------------------------------------------
  SAN ext -> x509_open_san_sequence / x509_next_san_entry / x509_parse_single_san
  match   -> match_ip_san_text / x509_match_dns_* / uri and email 3-state
  DN / NC -> x509_dn_equal_canonical / check_cert_sans_against_nc

Usage:
  let eq = x509_dn_equal_canonical(a_dn, b_dn);
  let ok = match_ip_san_text(san_ip, host);
============================================================================
```

## tls/pki_ocsp_internal.goose

Source: [tls/pki_ocsp_internal.goose:5](../../tls/pki_ocsp_internal.goose#L5)

```text
============================================================================
Internal OCSP Response Verifier (tls/pki_ocsp_internal.goose, RFC 6960)
----------------------------------------------------------------------------
  request  -> x509_encode_ocsp_request_core / encode_der_name_tlv
  response -> parse_ocsp_response_for_serial / x509_validate_ocsp_temporal
  binding  -> verify_delegated_ocsp_responder / cert_id / signature checks

Usage:
  let ok = parse_ocsp_response_for_serial(raw, serial, true, out);
  let alert = x509_validate_ocsp_temporal(out, now_unix);
============================================================================
```

## tls/pki_sig_internal.goose

Source: [tls/pki_sig_internal.goose:5](../../tls/pki_sig_internal.goose#L5)

```text
============================================================================
Internal X.509 Signature and Key Parsers (tls/pki_sig_internal.goose)
----------------------------------------------------------------------------
  SPKI / alg -> validate_x509_sig_alg_params / extract_spki_pubkey_material
  priv keys  -> parse_pkcs8_* / parse_rsa_pkcs1_* / parse_sec1_ec_*
  verify     -> x509_verify_signature_by_oid

Usage:
  var pk: u8[..600] = [];
  let ok = extract_spki_pubkey_material(spki_raw, pk);
============================================================================
```

## tls/pki_slot_internal.goose

Source: [tls/pki_slot_internal.goose:6](../../tls/pki_slot_internal.goose#L6)

```text
============================================================================
Pooled PKI Handle Arenas (tls/pki_slot_internal.goose)
----------------------------------------------------------------------------
  TrustAnchorStore -> trust_store_*_slot_locked / policy_hash_locked
  CRL DER blobs    -> crl_*_slot_locked / pki_crl_retain_index / release
  OCSP staples     -> ocsp_staple_*_slot_locked (generational refcounts)

Usage:
  let idx, ok = pki_trust_store_retain_index(h);
  if ok { pki_trust_store_release(h); }
============================================================================
```

## tls/pki_x509_ext_internal.goose

Source: [tls/pki_x509_ext_internal.goose:5](../../tls/pki_x509_ext_internal.goose#L5)

```text
============================================================================
Internal X.509 TBS and Extension Parsers (tls/pki_x509_ext_internal.goose)
----------------------------------------------------------------------------
  raw cert -> x509_read_outer_sequence -> x509_read_tbs_components
  outer    -> x509_read_outer_signature
  exts     -> x509_check_ext_critical / is_known_pki_extension_oid

Usage:
  var seq = core::make_byte_cursor("");
  let ok = x509_read_outer_sequence(raw_cert, seq);
============================================================================
```

## tls/pq_mlkem_internal.goose

Source: [tls/pq_mlkem_internal.goose:5](../../tls/pq_mlkem_internal.goose#L5)

```text
============================================================================
Hybrid Post-Quantum ML-KEM-768 (tls/pq_mlkem_internal.goose, FIPS 203)
----------------------------------------------------------------------------
  keypair  -> mlkem768_keygen_checked (PCT verified)
  KEM ops  -> mlkem768_encapsulate / mlkem768_decapsulate / verify_ek768
  wire     -> format_hybrid_key_share / parse_hybrid_server_key_share

Usage:
  let ek, dk, ok = mlkem768_keygen_checked(d_seed, z_seed);
  let valid = verify_ek768_poly_modulus(ek[..]);
============================================================================
```

## tls/pq_ntt_internal.goose

Source: [tls/pq_ntt_internal.goose:5](../../tls/pq_ntt_internal.goose#L5)

```text
============================================================================
Post-Quantum SHA3 and Poly256 Helpers (tls/pq_ntt_internal.goose, FIPS 202)
----------------------------------------------------------------------------
  data -> sha3_256 -> 32-byte digest (backed by SorinS/goose-crypto)
  FIPS 203 modulus constant FIPS203_Q and Poly256 layout

Usage:
  let digest = sha3_256(msg);
============================================================================
```

## tls/quic_handshake.goose

Source: [tls/quic_handshake.goose:5](../../tls/quic_handshake.goose#L5)

```text
============================================================================
TLS 1.3 over QUIC CRYPTO (tls/quic_handshake.goose, RFC 9001)
----------------------------------------------------------------------------
  client/server slots -> lookup_live_cli/srv_slot_idx / zeroize_*_slot
  CRYPTO frames       -> 0x0039 transport params and pre-handshake SNI
  secrets queue       -> enqueue_quic_secret_pair (Initial/HS/1-RTT)

Usage:
  let idx, ok = lookup_live_srv_slot_idx(slot_id, gen);
  if !ok { quic_srv_fail(slot, alert); }
============================================================================
```

## tls/record.goose

Source: [tls/record.goose:6](../../tls/record.goose#L6)

```text
============================================================================
TLS 1.3 Record Layer (tls/record.goose, RFC 8446 Section 5, RFC 9001)
----------------------------------------------------------------------------
  header  -> parse_record_header / encode_ciphertext_header
  AEAD    -> compute_record_nonce / record_seal_into / record_decrypt_into
  control -> unpack_inner_plaintext / parse_alert_message / CCS check
  QUIC    -> quic_crypto_stream_ingest / quic_extract_hp_sample

Usage:
  let ct, al, ok = parse_record_header(hdr_bytes);
  let code = alert_to_u8(tls::Alert.DecodeError);
============================================================================
```

## tls/record_internal.goose

Source: [tls/record_internal.goose:5](../../tls/record_internal.goose#L5)

```text
============================================================================
Internal Prepared-Key Records and QUIC OOO (tls/record_internal.goose)
----------------------------------------------------------------------------
  AesGcmKey -> record_seal/decrypt_prepared_into / decrypt_prepared_inplace
  QUIC OOO  -> quic_crypto_frame_end / stage_ooo / drain_ooo / buf_append
  integers  -> tls_be_u16_head / tls_be_u24_head / tls_be_u32_head

Usage:
  let end, ok = quic_crypto_frame_end(offset, data.len);
  let n = tls_be_u24_head(hdr);
============================================================================
```

## tls/sct.goose

Source: [tls/sct.goose:5](../../tls/sct.goose#L5)

```text
============================================================================
Certificate Transparency SCT API (tls/sct.goose, RFC 6962)
----------------------------------------------------------------------------
  raw bytes -> parse_sct_list -> ParsedSct[..8]
  policy    -> verify_cert_ct_policy (quorum + operator diversity)
  encoding  -> encode_sct_v1_entry / encode_sct_list / precert TBS

Usage:
  var scts: tls::ParsedSct[..8] = [];
  let ok = parse_sct_list(raw_list, scts);
============================================================================
```

## tls/sct_logs_internal.goose

Source: [tls/sct_logs_internal.goose:5](../../tls/sct_logs_internal.goose#L5)

```text
============================================================================
Built-In CT v3 Log Registry (tls/sct_logs_internal.goose, RFC 6962)
----------------------------------------------------------------------------
  log_id -> lookup_default_ct_log -> (operator_id, SPKI DER)
  idx    -> append_default_ct_log_spki (12 logs across 6 operators)
  TLV    -> append_der_tlv (canonical ASN.1 DER encoder)

Usage:
  var spki: u8[..320] = [];
  let op, ok = lookup_default_ct_log(log_id, spki);
============================================================================
```

## tls/server_handshake.goose

Source: [tls/server_handshake.goose:5](../../tls/server_handshake.goose#L5)

```text
============================================================================
Blocking TLS 1.3 Server Handshake (tls/server_handshake.goose, RFC 8446)
----------------------------------------------------------------------------
  fd -> read_client_hello -> extract_client_hello_sni
  fd + ch_msg + ServerHandshakeConfig -> server_handshake_with_ch -> slot
  fd + ServerHandshakeConfig          -> server_handshake -> slot

Usage:
  let slot, ok = tls::server_handshake(fd, srv_cfg);
  if ok { tls::transport_close(fd, slot); }
============================================================================
```

## tls/session.goose

Source: [tls/session.goose:6](../../tls/session.goose#L6)

```text
============================================================================
TLS 1.3 Session and Cipher Slot API (tls/session.goose, RFC 8446)
----------------------------------------------------------------------------
  pool  -> alloc_cipher_slot / alloc_cipher_slot_handle / free_cipher_slot
  data  -> cipher_slot_seal_app_data / unseal_records / seal_close_notify
  state -> session_alpn / session_is_resumed / session_export_keying_material

Usage:
  let h = alloc_cipher_slot_handle();
  let _ = free_cipher_slot_handle(h);
============================================================================
```

## tls/session_codec_internal.goose

Source: [tls/session_codec_internal.goose:5](../../tls/session_codec_internal.goose#L5)

```text
============================================================================
Internal Session Handshake Codecs (tls/session_codec_internal.goose)
----------------------------------------------------------------------------
  CH preamble -> decode_ch_legacy/server_preamble / select_cipher_suite
  PSK / ALPN  -> encode_psk_client_extensions / encode_alpn_extension_from_csv
  validators  -> validate_live/quic_client_sh / validate_ee_solicited_extensions
  keylog      -> emit_tls13_hs_keylog / emit_tls13_app_keylog

Usage:
  let suite, ok = select_cipher_suite_from_list(cs_bytes);
  let scheme = detect_cert_sig_scheme(leaf_der);
============================================================================
```

## tls/session_internal.goose

Source: [tls/session_internal.goose:5](../../tls/session_internal.goose#L5)

```text
============================================================================
Internal Session State and Checks (tls/session_internal.goose)
----------------------------------------------------------------------------
  transcript -> transcript_update* / current_hash / replace_with_message_hash
  rx / aux   -> ensure_cipher_slot_aux_locked / stage_rx_buf / drain_rx_buf
  revocation -> verify_chain_ocsp_and_crl / verify_crl_for_chain_with_store
  CSPRNG     -> random_bytes_32_checked / wipe_and_reset_tls_cipher_slot

Usage:
  var rnd: u8[32] = [0; 32];
  let ok = random_bytes_32_checked(rnd);
============================================================================
```

## tls/session_net.goose

Source: [tls/session_net.goose:5](../../tls/session_net.goose#L5)

```text
============================================================================
Socket TLS 1.3 Transport and kTLS (tls/session_net.goose, RFC 8446)
----------------------------------------------------------------------------
  fd + slot -> transport_send / transport_recv_slice / transport_close
  control   -> send_key_update / send_new_session_ticket
  offload   -> try_enable_ktls (Linux SmartNIC snapshot and commit)

Usage:
  let n = tls::transport_send(fd, slot, payload);
  tls::transport_close(fd, slot);
============================================================================
```

## tls/session_net_internal.goose

Source: [tls/session_net_internal.goose:5](../../tls/session_net_internal.goose#L5)

```text
============================================================================
Internal Socket Record Transport (tls/session_net_internal.goose)
----------------------------------------------------------------------------
  fd -> tls_fd_recv_deadline / tls_read_exact_status / tls_write_all
  HS -> read_plaintext_handshake_record / send_encrypted_record*
  rx -> tls_recv_app_record (unseal into caller buffer)

Usage:
  let ok = read_plaintext_handshake_record(fd, timeout_ms, out, alert);
  let n = tls_recv_app_record(fd, slot_idx, idx, dst, timeout_ms);
============================================================================
```

## tls/session_slot_internal.goose

Source: [tls/session_slot_internal.goose:5](../../tls/session_slot_internal.goose#L5)

```text
============================================================================
Internal Cipher Slot Record Engine (tls/session_slot_internal.goose)
----------------------------------------------------------------------------
  gen   -> cipher_slot_ensure_gen_locked / slot_matches_gen_locked
  seal  -> tls_seal_app_data_direct / seal_key_update_record_direct
  open  -> tls_unseal_records_direct / apply_unsealed_slot_handshake_control
  keys  -> prepare_cipher_aes_key / ratchet_slot_rx_traffic_keys

Usage:
  let ok = slot_matches_gen_locked(idx, expected_gen);
  let ok2 = ratchet_slot_rx_traffic_keys(slot);
============================================================================
```

## tls/session_wire_internal.goose

Source: [tls/session_wire_internal.goose:5](../../tls/session_wire_internal.goose#L5)

```text
============================================================================
Internal Session Wire Builders (tls/session_wire_internal.goose, RFC 8446)
----------------------------------------------------------------------------
  client -> build_client_hello_payload / generate_client_handshake_keys
  server -> build_hrr_payload / build_server_hello_payload_for_group
  certs  -> encode_server_cert_chain_msg / parse_certificate_chain_and_ocsp*
  sign   -> sign_certificate_verify / sign_rsa_pss_with_slot

Usage:
  let ok = has_complete_plaintext_handshake_msg(raw_msg);
  let ok2 = parse_encrypted_extensions_alpn(ee_body, alpn);
============================================================================
```

## tls/stream.goose

Source: [tls/stream.goose:7](../../tls/stream.goose#L7)

```text
============================================================================
Non-Blocking TLS Reactor Stream (tls/stream.goose)
----------------------------------------------------------------------------
  fd + TlsBackendConfig -> tls_stream_open -> TlsStream
  poll loop -> tls_stream_step_handshake / write / read / flush_wire
  events    -> tls_stream_poll_events / shutdown / close

Usage:
  var s, st = tls::tls_stream_open(fd, cfg);
  let ev = tls::tls_stream_poll_events(s);
============================================================================
```

## tls/ticket.goose

Source: [tls/ticket.goose:6](../../tls/ticket.goose#L6)

```text
============================================================================
Session Ticket Cache and STEK API (tls/ticket.goose, RFC 8446 Section 4.6.1)
----------------------------------------------------------------------------
  server -> seal_stateless_ticket / open_stateless_ticket (AES-256-GCM)
  client -> store_session_ticket / lookup_session_ticket* / clear

Usage:
  let ok = tls::seal_stateless_ticket(ring, psk, 0x1301, now, iv, out);
  let tkt, found = tls::open_stateless_ticket(ring, raw, now);
============================================================================
```

## tls/ticket_internal.goose

Source: [tls/ticket_internal.goose:5](../../tls/ticket_internal.goose#L5)

```text
============================================================================
Internal STEK Ring and Ticket Cache (tls/ticket_internal.goose, RFC 8446)
----------------------------------------------------------------------------
  STEK   -> install_pure_process_ticket_keys / rotate / select / wipe
  server -> seal_pure_server_stateless_ticket / open_pure_server_*
  client -> lookup_client_ticket_scoped / lookup_client_ticket_for_ch_with_early

Usage:
  let stek, ok = select_matching_stek(ring, key_name);
  let h = compute_alpn_scope_hash("h2,http/1.1");
============================================================================
```

## tls/types.goose

Source: [tls/types.goose:5](../../tls/types.goose#L5)

```text
============================================================================
Public TLS Types and Nest Pools (tls/types.goose)
----------------------------------------------------------------------------
  PKI / ECH / CT structs -> ParsedCert, EchConfig, CtLogStore, TrustStoreHandle
  configs                -> ClientHandshakeConfig, ServerHandshakeConfig
  Nest arenas            -> g_tls_rsa_keys / g_tls_cipher_slots

Usage:
  let idx, gen = alloc_rsa_key_slot(n_be, e_be, d_be);
  release_rsa_key_slot(idx, gen);
============================================================================
```

## tls/x509.goose

Source: [tls/x509.goose:6](../../tls/x509.goose#L6)

```text
============================================================================
X.509 Certificate API and Trust Pool (tls/x509.goose, RFC 5280)
----------------------------------------------------------------------------
  cert DER -> parse_x509_certificate -> verify_certificate_chain
  anchors  -> add_trust_anchor* / trust_store_alloc / retain / release
  signing  -> build_certificate_verify_message / verify_signature_scheme_*

Usage:
  let h, ok = trust_store_alloc();
  defer trust_store_release(h);
============================================================================
```

## tls/x509_chain_internal.goose

Source: [tls/x509_chain_internal.goose:5](../../tls/x509_chain_internal.goose#L5)

```text
============================================================================
Internal X.509 Chain Builder (tls/x509_chain_internal.goose, RFC 5280)
----------------------------------------------------------------------------
  root check -> validate_self_signed_root_anchor / x509_validate_anchor_validity
  path order -> x509_validate_ordered_path
  reordering -> x509_find_valid_reordered_path (bounded DFS)

Usage:
  let alert = x509_validate_anchor_validity(anchor, now_unix);
  let ok = validate_self_signed_root_anchor(cert, raw_der);
============================================================================
```

## tls/x509_san.goose

Source: [tls/x509_san.goose:6](../../tls/x509_san.goose#L6)

```text
============================================================================
X.509 SAN and Name Constraints API (tls/x509_san.goose, RFC 6125, RFC 5280)
----------------------------------------------------------------------------
  SAN match   -> match_cert_san_host / match_dns_san / match_ip_san
  constraints -> parse_name_constraints / check_name_constraints
  anchors     -> matches_trust_anchor / validate_cidr_mask / validate_san_dns_name

Usage:
  let ok = tls::match_cert_san_host(cert, raw_cert, "example.com");
  let valid = validate_cidr_mask(mask);
============================================================================
```
