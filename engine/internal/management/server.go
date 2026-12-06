package management

import (
	"crypto/rand"
	"crypto/subtle"
	"embed"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"

	"go.yaml.in/yaml/v3"
	"homelab-policy-controller/internal/policy"
)

//go:embed static/*
var assets embed.FS

type Server struct {
	Store *Store
	token string
	port  string
	hosts map[string]bool
}

func ListenAddress(addr string) error {
	host, port, e := net.SplitHostPort(addr)
	if e != nil {
		return fmt.Errorf("explicit loopback IP and port required")
	}
	ip, e := netip.ParseAddr(host)
	p, pe := strconv.Atoi(port)
	if e != nil || !ip.IsLoopback() || pe != nil || p < 1024 || p > 65535 || p == 1053 || p == 3053 || p == 9099 {
		return fmt.Errorf("only a loopback IP and an explicit non-production port 1024..65535 are accepted")
	}
	return nil
}
func NewServer(store *Store, addr string) (*Server, error) {
	if e := ListenAddress(addr); e != nil {
		return nil, e
	}
	host, port, _ := net.SplitHostPort(addr)
	var nonce [32]byte
	if _, e := rand.Read(nonce[:]); e != nil {
		return nil, e
	}
	s := &Server{Store: store, token: hex.EncodeToString(nonce[:]), port: port, hosts: map[string]bool{net.JoinHostPort(host, port): true, net.JoinHostPort("localhost", port): true}}
	return s, nil
}
func (s *Server) Handler() http.Handler {
	dir, _ := fs.Sub(assets, "static")
	files := http.FileServer(http.FS(dir))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'")
		if !s.hosts[r.Host] {
			fail(w, 403, "loopback host required")
			return
		}
		if origin := r.Header.Get("Origin"); origin != "" {
			u, e := url.Parse(origin)
			if e != nil || u.Scheme != "http" || !s.hosts[u.Host] || u.Path != "" {
				fail(w, 403, "same-origin requests only")
				return
			}
		}
		if strings.HasPrefix(r.URL.Path, "/api/") {
			if r.Method != "GET" && r.Method != "HEAD" {
				if subtle.ConstantTimeCompare([]byte(r.Header.Get("X-HPC-Session")), []byte(s.token)) != 1 {
					fail(w, 403, "local session token required")
					return
				}
				if !strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
					fail(w, 415, "JSON request required")
					return
				}
			}
			s.api(w, r)
			return
		}
		if r.Method != "GET" && r.Method != "HEAD" {
			fail(w, 405, "method not allowed")
			return
		}
		switch r.URL.Path {
		case "/", "/index.html", "/app.js", "/model.js", "/styles.css", "/presets.js":
			files.ServeHTTP(w, r)
		default:
			http.NotFound(w, r)
		}
	})
}
func write(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}
func fail(w http.ResponseWriter, code int, msg string) {
	write(w, code, map[string]any{"error": msg, "mode": "offline", "can_apply": false})
}
func decode(w http.ResponseWriter, r *http.Request, v any) bool {
	b, e := io.ReadAll(io.LimitReader(r.Body, policy.MaxInputBytes+1))
	if e != nil || len(b) > policy.MaxInputBytes {
		fail(w, 413, "request too large")
		return false
	}
	if e = policy.DecodeStrict(b, v); e != nil {
		fail(w, 400, "invalid structure, type, duplicate or unknown field; draft unchanged")
		return false
	}
	return true
}

type configRequest struct {
	Config           *policy.Config `yaml:"config" json:"config"`
	ExpectedRevision uint32         `yaml:"expected_revision" json:"expected_revision"`
}
type importRequest struct {
	Text   string `yaml:"text" json:"text"`
	Format string `yaml:"format" json:"format"`
}
type explainRequest struct {
	Config *policy.Config         `yaml:"config" json:"config"`
	Query  policy.Query           `yaml:"query" json:"query"`
	Health *policy.HealthSnapshot `yaml:"health" json:"health"`
}

func (s *Server) api(w http.ResponseWriter, r *http.Request) {
	get := r.Method == "GET"
	post := r.Method == "POST"
	switch r.URL.Path {
	case "/api/v1/session":
		if !get {
			fail(w, 405, "method not allowed")
			return
		}
		write(w, 200, map[string]any{"token": s.token, "mode": "offline", "can_apply": false})
	case "/api/v1/status":
		if !get {
			fail(w, 405, "method not allowed")
			return
		}
		write(w, 200, map[string]any{"mode": "offline", "read_only": true, "can_apply": false, "publishing": false, "execution": false, "actual_egress": "unknown", "live_health": "unknown", "installed_version": "unknown", "nss": "unknown", "draft_revision": s.Store.Get().Revision})
	case "/api/v1/draft":
		if get {
			s.document(w, s.Store.Get())
			return
		}
		if r.Method != "PUT" {
			fail(w, 405, "method not allowed")
			return
		}
		var req configRequest
		if !decode(w, r, &req) {
			return
		}
		if e := Offline(req.Config); e != nil {
			fail(w, 400, e.Error())
			return
		}
		doc, e := s.Store.Save(*req.Config, req.ExpectedRevision)
		if e != nil {
			fail(w, 409, e.Error())
			return
		}
		s.document(w, doc)
	case "/api/v1/validate", "/api/v1/preview":
		if !post {
			fail(w, 405, "method not allowed")
			return
		}
		var req configRequest
		if !decode(w, r, &req) {
			return
		}
		c := req.Config
		if c == nil {
			v := s.Store.Get().Config
			c = &v
		}
		if e := Offline(c); e != nil {
			fail(w, 400, e.Error())
			return
		}
		if r.URL.Path == "/api/v1/validate" {
			write(w, 200, policy.Validate(c))
			return
		}
		write(w, 200, Preview(c))
	case "/api/v1/explain":
		if !post {
			fail(w, 405, "method not allowed")
			return
		}
		var req explainRequest
		if !decode(w, r, &req) {
			return
		}
		if req.Config == nil {
			v := s.Store.Get().Config
			req.Config = &v
		}
		if e := Offline(req.Config); e != nil {
			fail(w, 400, e.Error())
			return
		}
		v, e := policy.Explain(req.Config, req.Query, req.Health)
		if e != nil {
			fail(w, 400, "invalid policy, query or synthetic health snapshot; no lookup performed")
			return
		}
		write(w, 200, map[string]any{"mode": "offline", "can_apply": false, "health_source": "caller_supplied_synthetic_snapshot", "actual_egress": "unknown", "decision": v})
	case "/api/v1/import":
		if !post {
			fail(w, 405, "method not allowed")
			return
		}
		var req importRequest
		if !decode(w, r, &req) {
			return
		}
		if req.Format == "sdwan" {
			write(w, 200, ImportSDWAN([]byte(req.Text)))
			return
		}
		if req.Format == "wireguard" {
			write(w, 200, ImportWireGuard([]byte(req.Text)))
			return
		}
		if req.Format != "yaml" && req.Format != "json" {
			fail(w, 400, "unsupported import format")
			return
		}
		var c policy.Config
		if e := policy.DecodeStrict([]byte(req.Text), &c); e != nil {
			fail(w, 400, "invalid PolicyBundle structure; nothing imported")
			return
		}
		if e := Offline(&c); e != nil {
			fail(w, 400, e.Error())
			return
		}
		validation := policy.Validate(ptr(clone(c)))
		write(w, 200, map[string]any{"config": c, "validation": validation, "mode": "offline", "can_apply": false, "saved": false})
	case "/api/v1/export":
		if !get {
			fail(w, 405, "method not allowed")
			return
		}
		doc := s.Store.Get()
		format := r.URL.Query().Get("format")
		if format == "yaml" {
			// Encode the JSON-shaped document through a YAML node to retain null
			// versus empty collections, just as the JSON export does.
			j, e := json.Marshal(doc.Config)
			var n yaml.Node
			if e == nil {
				e = yaml.Unmarshal(j, &n)
			}
			var blockStyle func(*yaml.Node)
			blockStyle = func(n *yaml.Node) {
				n.Style = 0
				for _, child := range n.Content {
					blockStyle(child)
				}
			}
			blockStyle(&n)
			var b []byte
			if e == nil {
				b, e = yaml.Marshal(&n)
			}
			if e != nil {
				fail(w, 500, "export failed")
				return
			}
			w.Header().Set("Content-Type", "application/yaml; charset=utf-8")
			w.Header().Set("Content-Disposition", "attachment; filename=policy-bundle.yaml")
			_, _ = w.Write(b)
		} else {
			w.Header().Set("Content-Disposition", "attachment; filename=policy-bundle.json")
			write(w, 200, doc.Config)
		}
	default:
		http.NotFound(w, r)
	}
}
func (s *Server) document(w http.ResponseWriter, doc Document) {
	c := clone(doc.Config)
	write(w, 200, map[string]any{"schema": doc.Schema, "revision": doc.Revision, "config": doc.Config, "validation": policy.Validate(&c), "mode": "offline", "can_apply": false, "saved": "local_draft_only"})
}
