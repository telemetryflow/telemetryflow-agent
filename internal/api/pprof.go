// Package api — opt-in net/http/pprof mount.
//
// The profiling endpoints are mounted on the agent API's OWN mux (never
// net/http's DefaultServeMux) and sit behind the same auth middleware as every
// other non-health route. They are registered only when agent_api.enable_pprof
// is true, because a heap/goroutine dump is a sensitive surface. This lets
// `tfo-agent flare --include pprof` collect profiles from a running agent.
//
// TelemetryFlow Agent - AI-Powered Observability & Incident Response Management (IRM) Platform
// Copyright (c) 2024-2026 Telemetri Data Indonesia. All rights reserved.
package api

import (
	"net/http"
	"net/http/pprof" // #nosec G108 -- NOT served via DefaultServeMux; handlers are mounted on our own authenticated mux, and only when enable_pprof is set.
)

// registerPprof mounts the net/http/pprof handlers on mux. The caller wraps mux
// with authMiddleware, so these routes require the API key like any other
// non-health endpoint.
func registerPprof(mux *http.ServeMux) {
	// Specific handlers first; the trailing-slash Index handles the per-profile
	// subpaths (/debug/pprof/heap, /goroutine, /allocs, …).
	mux.HandleFunc("GET /debug/pprof/cmdline", pprof.Cmdline)
	mux.HandleFunc("GET /debug/pprof/profile", pprof.Profile)
	mux.HandleFunc("GET /debug/pprof/symbol", pprof.Symbol)
	mux.HandleFunc("GET /debug/pprof/trace", pprof.Trace)
	mux.HandleFunc("GET /debug/pprof/", pprof.Index)
}
