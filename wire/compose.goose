// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// === Compile-Time Middleware Composition & WireEngine ===
//
// Monomorphized onion middleware stack and transport-decoupled engine (zero heap, no vtable).
//
// Flow:
//   execute(engine, req, res):
//     outer.on_request -> inner.on_request -> transport.send_exchange
//       -> inner.on_response -> outer.on_response
//   ShortCircuit or Abort stops the remaining hooks immediately.
//
// Usage:
//   let layers = wire::compose_layers(wire::NoOpLayer {}, wire::NoOpLayer {});
//   var engine = wire::make_wire_engine(transport, layers);
//   let verdict = wire::execute(engine, req, res);
namespace wing_wire;

import std;
import core.io.types;
import core.ufcs_base;
import .pipeline;
import .service;

namespace core = wing_core;

// Zero-size terminal middleware layer performing no work.
struct NoOpLayer {}

inline fn on_request<Req, Res>(_layer: NoOpLayer&, _req: Req&, _res: Res&) -> core::LayerVerdict {
    return core::LayerVerdict.Continue;
}

inline fn on_response<Req, Res>(_layer: NoOpLayer&, _req: const Req&, _res: Res&) -> core::LayerVerdict {
    return core::LayerVerdict.Continue;
}

// Monomorphized bidirectional onion middleware pair: `outer` wraps `inner`.
struct LayerStack<Outer, Inner> {
    outer: Outer,
    inner: Inner,
}

// Composes `outer` around `inner` into a zero-overhead compile-time LayerStack.
inline fn compose_layers<Outer, Inner>(outer: Outer, inner: Inner) -> LayerStack<Outer, Inner> {
    return LayerStack<Outer, Inner> {
        outer: outer,
        inner: inner,
    };
}

// Runs request hooks outside-in (`outer` then `inner`), stopping on ShortCircuit or Abort.
inline fn on_request<Outer, Inner, Req, Res>(
    stack: LayerStack<Outer, Inner>&,
    req:   Req&,
    res:   Res&,
) -> core::LayerVerdict {
    let v1 = stack.outer.on_request(req, res);
    guard v1 == core::LayerVerdict.Continue else { return v1; }
    return stack.inner.on_request(req, res);
}

// Runs response hooks inside-out (`inner` then `outer`), stopping on ShortCircuit or Abort.
inline fn on_response<Outer, Inner, Req, Res>(
    stack: LayerStack<Outer, Inner>&,
    req:   const Req&,
    res:   Res&,
) -> core::LayerVerdict {
    let v1 = stack.inner.on_response(req, res);
    guard v1 == core::LayerVerdict.Continue else { return v1; }
    return stack.outer.on_response(req, res);
}

// Translates a LayerVerdict into a Tier 2 StageVerdict for RetryService/CircuitBreakerService interop.
inline fn layer_verdict_to_stage(v: core::LayerVerdict) -> StageVerdict {
    return match v {
        Continue => StageVerdict.Continue,
        ShortCircuit sc => StageVerdict.ShortCircuit { status_code: sc.status_code },
        Abort ab => StageVerdict.Abort { err_code: ab.err_code },
    };
}

// Transport-decoupled, pay-only-for-what-you-wire engine pairing any <Transport> with any <Layers>.
// `<Transport>` implements `send_exchange(transport, req, res) -> core::LayerVerdict`.
struct WireEngine<Transport, Layers> {
    transport: Transport,
    layers:    Layers,
}

// Constructs a monomorphized `WireEngine<Transport, Layers>`.
inline fn make_wire_engine<Transport, Layers>(
    transport: Transport,
    layers:    Layers,
) -> WireEngine<Transport, Layers> {
    return WireEngine<Transport, Layers> {
        transport: transport,
        layers:    layers,
    };
}

// Executes a full bidirectional request -> transport -> response exchange through `engine`.
fn execute<Transport, Layers, Req, Res>(
    engine: WireEngine<Transport, Layers>&,
    req:    Req&,
    res:    Res&,
) -> core::LayerVerdict {
    let req_v = engine.layers.on_request(req, res);
    guard req_v == core::LayerVerdict.Continue else { return req_v; }
    let tx_v = engine.transport.send_exchange(req, res);
    guard tx_v == core::LayerVerdict.Continue else { return tx_v; }
    return engine.layers.on_response(req, res);
}

// Adapts `WireEngine` to `wire::exchange` so it composes with `RetryService` and `CircuitBreakerService`.
fn exchange<Transport, Layers, Req, Res>(
    engine: WireEngine<Transport, Layers>&,
    req:    const Req&,
    res:    Res&,
) -> StageVerdict {
    var mut_req = copy(req);
    return layer_verdict_to_stage(execute(engine, mut_req, res));
}
