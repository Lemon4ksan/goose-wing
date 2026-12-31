// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Networking and HTTP application-layer stack for Goose.
// Provides URL parsing, cookie management, HTTP framing and headers,
// client sessions with redirect and SSRF handling, and server primitives.
namespace wing;

import std;
import crypto from "SorinS/goose-crypto@v1.0.0";
import goose_core from "Lemon4ksan/goose-core@v0.1.2";
import url from "Lemon4ksan/goose-url@v0.1.0";
import json;

// ---- core & rfc subsystems (Layers 0-1) ------------------------------------

import core;
import rfc.http;
import rfc.dns;
import rfc.h2;
import rfc.h3_quic;
import rfc.tls;
import rfc.ws;
import rfc.grpc;
import rfc.psl;
import rfc.huffman_tables_internal;
import rfc.huffman;

// ---- nanosecond time unit helpers ------------------------------------------

const MICROSECOND: i64 = 1000;
const MILLISECOND: i64 = 1000000;
const SECOND:      i64 = 1000000000;
const MINUTE:      i64 = 60000000000;
const HOUR:        i64 = 3600000000000;

inline fn micros(n: i64) -> i64 { return n * MICROSECOND; }
inline fn millis(n: i64) -> i64 { return n * MILLISECOND; }
inline fn secs(n: i64) -> i64 { return n * SECOND; }
inline fn mins(n: i64) -> i64 { return n * MINUTE; }
inline fn hours(n: i64) -> i64 { return n * HOUR; }

// ---- domain name system & security primitives (Layer 2) --------------------

import dns.svcb;
import dns.wire;
import dns.cache;
import dns.doh;
import dns.dot;

import security.gcra;
import security.crypto_jar;
import security.csrf;
import security.cors;
import security.rate_limiter;
import security.privacypass;
import security.cross_origin_isolation;
import security.layers;

// ---- http primitives, models, headers & cache (Layer 3) --------------------

import http.headers;
import http.headers.lexical;
import http.headers.chunked;
import http.headers.chunked_fsm;
import http.headers.perfect_hash;
import http.headers.wire_internal;
import http.headers.internal;
import http.sfv;
import http.priority;
import http.incremental;
import http.forwarded;
import http.problem;
import http.negotiate;
import http.server_timing;
import http.early_hints;
import http.compression_dict;
import http.trace;
import http.json_codec;
import http.json_helpers;
import http.secret;
import http.request;
import http.response;
import http.dto;
import http.bind;
import http.contract;
import http.mime;
import http.multipart;
import http.client_cert;
import http.altsvc;
import http.signatures;
import http.digest_fields;
import http.security_txt;
import http.targeted_cache;
import http.resumable_upload;
import http.range_resume;
import http.layers;
import http.status_diagnostics;
import http.hsts;
import http.novarysearch;
import http.bhttp;
import http.ohttp;
import http.cache.cache_control;
import http.cache.freshness;
import http.cache.validators;
import http.cache.engine;
import http.cache.cache_groups;
import http.cache.internal;
import http.cache.store_internal;
import http.internal;
import http.message_internal;
import http.ext_internal;
import http.hsts_nvs_internal;
import http.meta_internal;
import http.codec_internal;
import http.sfv_sig_internal;
import http.sfv_wire_internal;
import http.sig_internal;

// Ergonomic facade struct aliases for core HTTP application types.
type Request = wing_http::Request;
type Response = wing_http::Response;
type HeaderMap = wing_http::HeaderMap;
type Error = wing_http::Error;

// ---- cookie engine, http/2 & authentication (Layer 4) ----------------------

import cookie.limits;
import cookie.constants;
import cookie.canonical;
import cookie.psl;
import cookie.parser;
import cookie.policy;
import cookie.engine;
import cookie.store;

import http2.internal;
import http2.frames_internal;
import http2.hpack_tables_internal;
import http2.hpack_internal;
import http2.framing;
import http2.frames;
import http2.hpack;
import http2.connection;
import http2.edge_session_state;
import http2.edge_session_frames;
import http2.edge_session_ingress;
import http2.edge_session_outbound;
import http2.server_session;

import auth.digest;
import auth.pkce;
import auth.device_grant;
import auth.introspection;
import auth.dpop;
import auth.jwt;
import auth.jwe;
import auth.jwk;
import auth.jwks;
import auth.acme;
import auth.acme_wire;
import auth.layers;

// ---- fingerprinting & resilient l4 networking (Layer 5) --------------------

import fingerprint.internal;
import fingerprint.akamai_internal;
import fingerprint.p0f_internal;
import fingerprint.ja4;
import fingerprint.p0f;
import fingerprint.akamai;
import fingerprint.profile;

import net.internal;
import net.wasm_loopback_internal;
import net.tunnel_internal;
import net.pool_internal;
import net.poller_internal;
import net.want_queue;
import net.slowloris;
import net.proxy;
import net.socks5;
import net.http_connect;
import net.tcp;
import net.udp;
import net.transport;
import net.pool;
import net.upstream_pool;
import net.happy_eyeballs;
import net.proxy_protocol_internal;
import net.proxy_protocol;
import net.retry;
import net.masque;
import net.isolation;
import net.sockopt;
import net.driver;
import net.accel;
import net.poller;
import net.event_loop;
import net.io_host_internal;
import net.io_host_loop_internal;
import net.io_host;
import net.dst_internal;
import net.dst;
import net.goose_io;

// ---- tls 1.3, quic & http/3 (Layers 6-8) -----------------------------------

import tls.internal;
import tls.record;
import tls.record_internal;
import tls.key_schedule;
import tls.asn1;
import tls.types;
import tls.sct;
import tls.ticket_internal;
import tls.ticket;
import tls.pki_sig_internal;
import tls.pki_x509_ext_internal;
import tls.pki_nc_san_internal;
import tls.pki_ocsp_internal;
import tls.pki_crl_internal;
import tls.x509_san;
import tls.x509_chain_internal;
import tls.x509;
import tls.csr;
import tls.ocsp;
import tls.crl;
import tls.pq_ntt_internal;
import tls.pq_mlkem_internal;
import tls.cert_compression;
import tls.ech_internal;
import tls.handshake_internal;
import tls.handshake_wire_internal;
import tls.handshake;
import tls.ech;
import tls.pem;
import tls.session_internal;
import tls.session_slot_internal;
import tls.session_codec_internal;
import tls.session_wire_internal;
import tls.session;
import tls.session_net_internal;
import tls.session_net;
import tls.handshake_io_client_internal;
import tls.handshake_io_server_internal;
import tls.backend_native_internal;
import tls.backend_pure_internal;
import tls.backend_pure_hs_internal;
import tls.backend_transport_internal;
import tls.backend;
import tls.io_stream;
import tls.backend_net_transport;
import tls.client_handshake;
import tls.server_handshake;
import tls.quic_handshake;
import tls.stream;

import quic.internal;
import quic.packet_internal;
import quic.packet;
import quic.frames_internal;
import quic.frames_demux_internal;
import quic.transport_params_internal;
import quic.frames;
import quic.nat_discovery;
import quic.multipath;
import quic.migration;
import quic.dplpmtud;
import quic.stream;
import quic.flow_control;
import quic.AckFrame;
import quic.bbr;
import quic.conn_internal;
import quic.conn_crypto_internal;
import quic.connection;
import quic.endpoint_core_internal;
import quic.server_endpoint;
import quic.endpoint_conn;
import quic.endpoint_rx;
import quic.endpoint_tx;
import quic.endpoint_api;
import quic.endpoint;

import http3.internal;
import http3.types;
import http3.framing;
import http3.qpack_codec;
import http3.qpack_internal;
import http3.qpack;
import http3.stream_internal;
import http3.connection_internal;
import http3.connection;
import http3.edge_session_state;
import http3.edge_session_streams;
import http3.edge_session_events;
import http3.edge_session_response;
import http3.server_session;

// ---- wire subsystem (Layer 9) ----------------------------------------------

import wire.types;
import wire.budget;
import wire.h1;
import wire.h1_exchange;
import wire.hpack;
import wire.h2;
import wire.h3;
import wire.pipeline;
import wire.service;
import wire.compose;
import wire.h1_stream_transport;

// ---- realtime & streaming (Layer 10) ---------------------------------------

import realtime.internal;
import realtime.ws_pmd_internal;
import realtime.pubsub_wt_internal;
import realtime.ws_deflate;
import realtime.ws_handshake;
import realtime.websocket;
import realtime.ws_live;
import realtime.topic_tree;
import realtime.sse;
import realtime.webtransport;

// ---- client session & server engines (Layer 11) ----------------------------

import client.internal;
import client.stream_facade_internal;
import client.redirect;
import client.session.ssrf;
import client.session.mock;
import client.client;
import client.contract;
import client.session.tls_hop_internal;
import client.session.dns_dial_internal;
import client.session.hop_context_internal;
import client.session.hop_auth_internal;
import client.session.stage_bricks_internal;
import client.session.h3_internal;
import client.session.h3_quic_internal;
import client.session.h1_h2_internal;
import client.session.hop_dispatch_internal;
import client.session.pipeline_internal;
import client.session.realtime_internal;
import client.session.stages;
import client.session.exec;
import client.session.verbs;
import client.policy;
import client.replay_guard;
import client.telemetry;
import client.interceptor;
import client.stream;
import client.session.response_stream_internal;
import client.response_stream;
import client.live_realtime;
import client.acme;

type Client = wing_client::Client;
type Session = wing_client::Session;
type ClientConfig = wing_client::Config;
type SessionConfig = wing_client::Config;

import server.internal;
import server.prof_hooks;
import server.router_internal;
import server.router_l0_internal;
import server.router;
import server.packed_router;
import server.pool;
import server.edge_filter;
import server.cache;
import server.pipeline_internal;
import server.pipeline_ingress_internal;
import server.pipeline_egress_internal;
import server.pipeline;
import server.h1_codec_internal;
import server.h1_serialize_internal;
import server.h1_codec;
import server.cork;
import server.stream_internal;
import server.stream;
import server.stream_consumer;
import server.sni;
import server.server_h1_internal;
import server.server_fast_l0_internal;
import server.server_transport_internal;
import server.server;
import server.reply;
import server.app;
import server.reactor_async_internal;
import server.reactor_conn_internal;
import server.reactor_io_internal;
import server.reactor_dispatch;
import server.reactor_plaintext;
import server.reactor_tls;
import server.reactor_events;
import server.reactor_accel_internal;
import server.reactor;
import server.async_reactor;
import server.h2_mux_types_internal;
import server.h2_mux_frames_internal;
import server.h2_mux_streams_internal;
import server.soa_timer;

// Top-level server facade struct/enum aliases (preserve UFCS without wrapper functions).
type HttpServer = wing_server::HttpServer;
type RadixRouter = wing_server::RadixRouter;
type ServerPipelineConfig = wing_server::ServerPipelineConfig;
type ServerStageCtx = wing_server::ServerStageCtx;
type PipelineOutcome = wing_server::PipelineOutcome;
type RouteMatchResult = wing_server::RouteMatchResult;
type SoAConnTable = wing_server::SoAConnTable;
type AsyncServerReactor = wing_server::AsyncServerReactor;
type EdgeFilter = wing_server::EdgeFilter;
type EdgeFilterVerdict = wing_server::EdgeFilterVerdict;
type HttpRouteCache = wing_server::HttpRouteCache;
type CacheLookup = wing_server::CacheLookup;
type H3ServerEndpoint = wing_server::H3ServerEndpoint;
type H3L2Config = wing_server::H3L2Config;
type H3L2Backend = wing_server::H3L2Backend;

// ---- grpc & reverse proxy gateways (Layer 12) ------------------------------

import grpc.internal;
import grpc.connect_internal;
import grpc.constants;
import grpc.framing;
import grpc.status;
import grpc.connect;
import grpc.health;
import grpc.client;
import grpc.server_internal;
import grpc.server_dispatch_internal;
import grpc.server;

import proxy.internal;
import proxy.headers_internal;
import proxy.health_check;
import proxy.load_balancer;
import proxy.reverse_proxy;
import proxy.stream_relay;
import proxy.h2_upstream;
