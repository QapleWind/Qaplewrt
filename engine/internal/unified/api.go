package unified

import (
	"embed"
	"encoding/json"
	"io"
	"io/fs"
	"net/http"
	"strconv"
	"strings"
)

// webAssets holds the offline single-page control panel (HTML/CSS/JS/SVG), embedded
// into the binary so the dashboard works without any external CDN.
//
//go:embed web
var webAssets embed.FS

func webFS() fs.FS {
	sub, err := fs.Sub(webAssets, "web")
	if err != nil {
		panic(err)
	}
	return sub
}

// NewAPIHandler exposes the unified engine management API and lightweight built-in dashboard.
func NewAPIHandler(e *Engine) http.Handler {
	mux := http.NewServeMux()
	static := webFS()
	indexHTML, _ := fs.ReadFile(static, "index.html")
	mux.HandleFunc("GET /", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-cache")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		_, _ = w.Write(indexHTML)
	})
	assets := http.FileServer(http.FS(static))
	mux.HandleFunc("GET /assets/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-cache")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		assets.ServeHTTP(w, r)
	})
	mux.HandleFunc("GET /api/v1/status", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, e.Status())
	})
	mux.HandleFunc("POST /api/v1/toggle", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Enabled *bool `json:"enabled"`
		}
		if r.ContentLength > 0 {
			if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req); err != nil {
				writeJSONError(w, http.StatusBadRequest, err.Error())
				return
			}
		}
		running, err := e.Toggle(r.Context(), req.Enabled)
		if err != nil {
			writeJSONError(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"running": running, "status": e.Status()})
	})
	mux.HandleFunc("GET /api/v1/config", func(w http.ResponseWriter, r *http.Request) {
		raw, err := e.ReadConfigYAML()
		if err != nil {
			writeJSONError(w, http.StatusInternalServerError, err.Error())
			return
		}
		w.Header().Set("Content-Type", "text/yaml; charset=utf-8")
		w.Header().Set("Cache-Control", "no-cache")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(raw)
	})
	mux.HandleFunc("PUT /api/v1/config", func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(io.LimitReader(r.Body, 4<<20))
		if err != nil {
			writeJSONError(w, http.StatusBadRequest, err.Error())
			return
		}
		if len(strings.TrimSpace(string(body))) == 0 {
			writeJSONError(w, http.StatusBadRequest, "empty YAML body")
			return
		}
		if err := e.SaveAndReloadConfig(r.Context(), body); err != nil {
			writeJSONError(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, e.Status())
	})
	mux.HandleFunc("POST /api/v1/reload", func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(io.LimitReader(r.Body, 4<<20))
		if err != nil {
			writeJSONError(w, http.StatusBadRequest, err.Error())
			return
		}
		if len(strings.TrimSpace(string(body))) > 0 {
			err = e.ReloadConfig(r.Context(), body)
		} else {
			err = e.ReloadFromDisk(r.Context())
		}
		if err != nil {
			writeJSONError(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, e.Status())
	})
	mux.HandleFunc("POST /api/v1/lists/update", func(w http.ResponseWriter, r *http.Request) {
		res, err := e.UpdateLists(r.Context())
		code := http.StatusOK
		if err != nil {
			code = http.StatusBadGateway
		}
		writeJSON(w, code, res)
	})
	mux.HandleFunc("POST /api/v1/lists/import", func(w http.ResponseWriter, r *http.Request) {
		kind := r.URL.Query().Get("kind")
		if kind == "" {
			writeJSONError(w, http.StatusBadRequest, "query parameter kind required")
			return
		}
		payload, err := io.ReadAll(io.LimitReader(r.Body, 32<<20))
		if err != nil {
			writeJSONError(w, http.StatusBadRequest, err.Error())
			return
		}
		counts, err := e.lists.ImportList(r.Context(), kind, payload)
		if err != nil {
			writeJSONError(w, http.StatusBadRequest, err.Error())
			return
		}
		e.mu.Lock()
		if e.dnsRouter != nil {
			e.dnsRouter.ReloadCNPrefixes()
		}
		e.mu.Unlock()
		writeJSON(w, http.StatusOK, map[string]any{"counts": counts})
	})
	mux.HandleFunc("GET /api/v1/lists/export", func(w http.ResponseWriter, r *http.Request) {
		archive, err := e.lists.ExportBackup()
		if err != nil {
			writeJSONError(w, http.StatusNotFound, err.Error())
			return
		}
		w.Header().Set("Content-Type", "application/gzip")
		w.Header().Set("Content-Disposition", "attachment; filename=sdwan-lists-backup.tar.gz")
		_, _ = w.Write(archive)
	})
	mux.HandleFunc("GET /api/v1/ddns/config", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, e.DDNSConfigView())
	})
	mux.HandleFunc("PUT /api/v1/ddns/config", func(w http.ResponseWriter, r *http.Request) {
		var req DDNSConfigUpdate
		if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req); err != nil {
			writeJSONError(w, http.StatusBadRequest, err.Error())
			return
		}
		view, status, syncErr, err := e.SaveDDNSConfig(r.Context(), req)
		if err != nil {
			writeJSONError(w, http.StatusBadRequest, err.Error())
			return
		}
		out := map[string]any{
			"config": view,
			"status": status,
		}
		if syncErr != "" {
			out["sync_error"] = syncErr
		}
		writeJSON(w, http.StatusOK, out)
	})
	mux.HandleFunc("POST /api/v1/ddns/sync", func(w http.ResponseWriter, r *http.Request) {
		if err := e.SyncDDNS(r.Context()); err != nil {
			writeJSONError(w, http.StatusBadGateway, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, e.Status())
	})
	mux.HandleFunc("POST /api/v1/explain", func(w http.ResponseWriter, r *http.Request) {
		var q ExplainQuery
		if err := json.NewDecoder(io.LimitReader(r.Body, 16384)).Decode(&q); err != nil {
			writeJSONError(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, e.ExplainFlow(q))
	})
	mux.HandleFunc("GET /api/v1/counters", func(w http.ResponseWriter, r *http.Request) {
		counters, err := e.RuleCounters(r.Context())
		if err != nil {
			writeJSONError(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"counters": counters})
	})
	mux.HandleFunc("POST /api/v1/geo/update", func(w http.ResponseWriter, r *http.Request) {
		counts, err := e.UpdateGeo(r.Context())
		code := http.StatusOK
		out := map[string]any{"counts": counts}
		if err != nil {
			code = http.StatusBadGateway
			out["error"] = err.Error()
		}
		writeJSON(w, code, out)
	})
	mux.HandleFunc("POST /api/v1/airports/sync", func(w http.ResponseWriter, r *http.Request) {
		res, err := e.SyncAirports(r.Context())
		if err != nil {
			res["error"] = err.Error()
			writeJSON(w, http.StatusBadGateway, res)
			return
		}
		writeJSON(w, http.StatusOK, res)
	})
	mux.HandleFunc("GET /api/v1/singbox", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, e.SingBoxStatus())
	})
	mux.HandleFunc("GET /api/v1/dns", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, e.DNSRouterStatus())
	})
	mux.HandleFunc("GET /api/v1/domain-rules", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, e.DomainRulesView())
	})
	mux.HandleFunc("PUT /api/v1/domain-rules", func(w http.ResponseWriter, r *http.Request) {
		var req DomainRulesUpdate
		if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req); err != nil {
			writeJSONError(w, http.StatusBadRequest, err.Error())
			return
		}
		view, status, err := e.SaveDomainRules(r.Context(), req)
		if err != nil {
			writeJSONError(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"config": view,
			"status": status,
		})
	})
	mux.HandleFunc("GET /api/v1/wg/flows", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		limit, _ := strconv.Atoi(q.Get("limit"))
		activeOnly := q.Get("active_only") == "1" || strings.EqualFold(q.Get("active_only"), "true")
		snap := e.WGFlows(WGFlowFilter{
			EgressID:   q.Get("egress"),
			ActiveOnly: activeOnly,
			Query:      q.Get("q"),
			Limit:      limit,
		})
		writeJSON(w, http.StatusOK, snap)
	})
	mux.HandleFunc("POST /api/v1/wg/flows/clear", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			ResetUsage bool   `json:"reset_usage"`
			EgressID   string `json:"egress_id"`
		}
		if r.ContentLength > 0 {
			if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req); err != nil {
				writeJSONError(w, http.StatusBadRequest, err.Error())
				return
			}
		}
		writeJSON(w, http.StatusOK, e.ClearWGFlows(req.ResetUsage, req.EgressID))
	})
	mux.HandleFunc("GET /api/v1/monitor/bandwidth", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, e.BandwidthSnapshot())
	})
	mux.HandleFunc("GET /api/v1/monitor/apps", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		limit, _ := strconv.Atoi(q.Get("limit"))
		snap := e.AppMonitor(AppMonitorFilter{
			App:      q.Get("app"),
			Client:   q.Get("client"),
			EgressID: q.Get("egress"),
			Query:    q.Get("q"),
			Limit:    limit,
		})
		writeJSON(w, http.StatusOK, snap)
	})
	return mux
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeJSONError(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]any{"error": msg})
}
