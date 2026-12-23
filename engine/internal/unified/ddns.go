package unified

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"go.yaml.in/yaml/v3"
)

// DNSRecordInfo represents an existing record returned by a DDNS provider.
type DNSRecordInfo struct {
	RecordID string `json:"record_id"`
	RR       string `json:"rr"`
	Type     string `json:"type"`
	Value    string `json:"value"`
	Line     string `json:"line"`
	TTL      int    `json:"ttl"`
}

// DNSProvider abstracts smart carrier-line DDNS updates (e.g., Aliyun DNS).
type DNSProvider interface {
	DescribeRecords(ctx context.Context, domain, rr, line string) ([]DNSRecordInfo, error)
	AddRecord(ctx context.Context, domain, rr, line, ip string, ttl int) (string, error)
	UpdateRecord(ctx context.Context, recordID, rr, line, ip string, ttl int) error
}

// DDNSRecordStatus captures the latest sync outcome for one RR+Line binding.
type DDNSRecordStatus struct {
	RR             string `json:"rr"`
	Line           string `json:"line"`
	PrimaryEgress  string `json:"primary_egress"`
	ActiveEgress   string `json:"active_egress"`
	FallbackActive bool   `json:"fallback_active"`
	CurrentIP      string `json:"current_ip,omitempty"`
	LastSyncedAt   string `json:"last_synced_at,omitempty"`
	LastError      string `json:"last_error,omitempty"`
}

// AlidnsClient implements Aliyun DNS OpenAPI v2 (`2015-01-09`) with HMAC-SHA1 RPC signing.
type AlidnsClient struct {
	Endpoint        string
	AccessKeyID     string
	AccessKeySecret string
	HTTP            *http.Client
	NowFn           func() time.Time
	NonceFn         func() string
}

// NewAlidnsClient builds an AlidnsClient from Config credential references.
func NewAlidnsClient(cfg DDNSConfig, httpClient *http.Client) (*AlidnsClient, error) {
	ak, err := resolveSecretRef(cfg.AccessKeyIDRef)
	if err != nil {
		return nil, fmt.Errorf("ddns access_key_id: %w", err)
	}
	sk, err := resolveSecretRef(cfg.AccessKeySecretRef)
	if err != nil {
		return nil, fmt.Errorf("ddns access_key_secret: %w", err)
	}
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 10 * time.Second}
	}
	ep := cfg.Endpoint
	if ep == "" {
		ep = "https://alidns.aliyuncs.com/"
	}
	return &AlidnsClient{
		Endpoint:        ep,
		AccessKeyID:     ak,
		AccessKeySecret: sk,
		HTTP:            httpClient,
		NowFn:           func() time.Time { return time.Now().UTC() },
		NonceFn:         randomHexNonce,
	}, nil
}

func (c *AlidnsClient) DescribeRecords(ctx context.Context, domain, rr, line string) ([]DNSRecordInfo, error) {
	params := map[string]string{
		"Action":     "DescribeDomainRecords",
		"DomainName": domain,
		"RRKeyWord":  rr,
		"Type":       "A",
		"Line":       line,
		"PageSize":   "100",
	}
	body, err := c.do(ctx, params)
	if err != nil {
		return nil, err
	}
	var resp struct {
		DomainRecords struct {
			Record []struct {
				RecordID string `json:"RecordId"`
				RR       string `json:"RR"`
				Type     string `json:"Type"`
				Value    string `json:"Value"`
				Line     string `json:"Line"`
				TTL      int    `json:"TTL"`
			} `json:"Record"`
		} `json:"DomainRecords"`
	}
	if err := json.Unmarshal(body, &resp); err != nil {
		return nil, err
	}
	var out []DNSRecordInfo
	for _, r := range resp.DomainRecords.Record {
		if r.RR == rr && r.Type == "A" && r.Line == line {
			out = append(out, DNSRecordInfo{
				RecordID: r.RecordID,
				RR:       r.RR,
				Type:     r.Type,
				Value:    r.Value,
				Line:     r.Line,
				TTL:      r.TTL,
			})
		}
	}
	return out, nil
}

func (c *AlidnsClient) AddRecord(ctx context.Context, domain, rr, line, ip string, ttl int) (string, error) {
	params := map[string]string{
		"Action":     "AddDomainRecord",
		"DomainName": domain,
		"RR":         rr,
		"Type":       "A",
		"Value":      ip,
		"Line":       line,
		"TTL":        fmt.Sprint(ttl),
	}
	body, err := c.do(ctx, params)
	if err != nil {
		return "", err
	}
	var resp struct {
		RecordID string `json:"RecordId"`
	}
	if err := json.Unmarshal(body, &resp); err != nil {
		return "", err
	}
	return resp.RecordID, nil
}

func (c *AlidnsClient) UpdateRecord(ctx context.Context, recordID, rr, line, ip string, ttl int) error {
	params := map[string]string{
		"Action":   "UpdateDomainRecord",
		"RecordId": recordID,
		"RR":       rr,
		"Type":     "A",
		"Value":    ip,
		"Line":     line,
		"TTL":      fmt.Sprint(ttl),
	}
	_, err := c.do(ctx, params)
	return err
}

func (c *AlidnsClient) do(ctx context.Context, actionParams map[string]string) ([]byte, error) {
	nowFn := c.NowFn
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}
	nonceFn := c.NonceFn
	if nonceFn == nil {
		nonceFn = randomHexNonce
	}
	params := map[string]string{
		"Format":           "JSON",
		"Version":          "2015-01-09",
		"AccessKeyId":      c.AccessKeyID,
		"SignatureMethod":  "HMAC-SHA1",
		"Timestamp":        nowFn().UTC().Format("2006-01-02T15:04:05Z"),
		"SignatureVersion": "1.0",
		"SignatureNonce":   nonceFn(),
	}
	for k, v := range actionParams {
		params[k] = v
	}
	sig := SignAliyunRPC(http.MethodGet, params, c.AccessKeySecret)
	params["Signature"] = sig

	q := encodeAliyunQuery(params)
	sep := "?"
	if strings.Contains(c.Endpoint, "?") {
		sep = "&"
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.Endpoint+sep+q, nil)
	if err != nil {
		return nil, err
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode >= 400 {
		return nil, fmt.Errorf("alidns HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	return raw, nil
}

// SignAliyunRPC computes the Aliyun RPC Signature (HMAC-SHA1 + percent-encoded canonical query).
func SignAliyunRPC(method string, params map[string]string, accessKeySecret string) string {
	canonical := encodeAliyunQuery(params)
	stringToSign := strings.ToUpper(method) + "&" + aliyunPercentEncode("/") + "&" + aliyunPercentEncode(canonical)
	mac := hmac.New(sha1.New, []byte(accessKeySecret+"&"))
	_, _ = mac.Write([]byte(stringToSign))
	return base64.StdEncoding.EncodeToString(mac.Sum(nil))
}

func encodeAliyunQuery(params map[string]string) string {
	keys := make([]string, 0, len(params))
	for k := range params {
		if k == "Signature" {
			continue
		}
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(params))
	for _, k := range keys {
		parts = append(parts, aliyunPercentEncode(k)+"="+aliyunPercentEncode(params[k]))
	}
	if sig, ok := params["Signature"]; ok {
		parts = append(parts, "Signature="+aliyunPercentEncode(sig))
	}
	return strings.Join(parts, "&")
}

func aliyunPercentEncode(s string) string {
	esc := url.QueryEscape(s)
	esc = strings.ReplaceAll(esc, "+", "%20")
	esc = strings.ReplaceAll(esc, "*", "%2A")
	esc = strings.ReplaceAll(esc, "%7E", "~")
	return esc
}

func resolveSecretRef(ref string) (string, error) {
	if strings.HasPrefix(ref, "env://") {
		name := strings.TrimPrefix(ref, "env://")
		val := strings.TrimSpace(os.Getenv(name))
		if val == "" {
			return "", fmt.Errorf("environment variable %s is empty", name)
		}
		return val, nil
	}
	if strings.HasPrefix(ref, "file://") {
		path := strings.TrimPrefix(ref, "file://")
		b, err := os.ReadFile(path)
		if err != nil {
			return "", err
		}
		val := strings.TrimSpace(string(b))
		if val == "" {
			return "", fmt.Errorf("secret file %s is empty", path)
		}
		return val, nil
	}
	return "", fmt.Errorf("unsupported secret ref %q", ref)
}

func randomHexNonce() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

// DDNSManager reconciles multi-line DDNS records based on active egress public IPs
// and live health probe states (including automatic inbound failover to healthy backups).
type DDNSManager struct {
	reconcileMu sync.Mutex
	mu          sync.Mutex
	cfg         *Config
	provider    DNSProvider
	nowFn       func() time.Time
	cache       map[string]DNSRecordInfo
	statuses    map[string]DDNSRecordStatus
}

// NewDDNSManager creates a DDNSManager using an explicit DNSProvider (or AlidnsClient if nil).
func NewDDNSManager(cfg *Config, provider DNSProvider) (*DDNSManager, error) {
	if cfg.DDNS.Enabled && provider == nil {
		var err error
		provider, err = NewAlidnsClient(cfg.DDNS, nil)
		if err != nil {
			return nil, err
		}
	}
	statuses := make(map[string]DDNSRecordStatus, len(cfg.DDNS.Records))
	for _, r := range cfg.DDNS.Records {
		statuses[r.RR+"|"+r.Line] = DDNSRecordStatus{
			RR:            r.RR,
			Line:          r.Line,
			PrimaryEgress: r.Egress,
		}
	}
	return &DDNSManager{
		cfg:      cfg,
		provider: provider,
		nowFn:    time.Now,
		cache:    map[string]DNSRecordInfo{},
		statuses: statuses,
	}, nil
}

// Reconcile compares desired IP per carrier line (using primary healthy egress or fallback)
// against remote DNS records and applies minimal updates.
func (d *DDNSManager) Reconcile(ctx context.Context, ifaces map[string]InterfaceInfo, health map[string]EgressHealth) error {
	d.reconcileMu.Lock()
	defer d.reconcileMu.Unlock()
	if !d.cfg.DDNS.Enabled || d.provider == nil {
		return nil
	}
	var firstErr error
	for _, rec := range d.cfg.DDNS.Records {
		key := rec.RR + "|" + rec.Line
		d.mu.Lock()
		st := d.statuses[key]
		d.mu.Unlock()
		st.RR = rec.RR
		st.Line = rec.Line
		st.PrimaryEgress = rec.Egress

		chosenID, chosenIP, fallback := selectDDNSEgress(rec, ifaces, health)
		if chosenIP == "" {
			st.LastError = "no healthy egress with IPv4 address available"
			d.mu.Lock()
			d.statuses[key] = st
			d.mu.Unlock()
			continue
		}
		if err := d.syncRecord(ctx, key, rec, chosenIP); err != nil {
			st.LastError = err.Error()
			d.mu.Lock()
			d.statuses[key] = st
			d.mu.Unlock()
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		st.ActiveEgress = chosenID
		st.FallbackActive = fallback
		st.CurrentIP = chosenIP
		st.LastSyncedAt = d.nowFn().UTC().Format(time.RFC3339)
		st.LastError = ""
		d.mu.Lock()
		d.statuses[key] = st
		d.mu.Unlock()
	}
	return firstErr
}

func selectDDNSEgress(rec DDNSRecord, ifaces map[string]InterfaceInfo, health map[string]EgressHealth) (egressID, ip string, fallback bool) {
	candidates := append([]string{rec.Egress}, rec.FallbackEgresses...)
	for i, id := range candidates {
		info := ifaces[id]
		h := health[id]
		addr := info.PublicIPv4()
		if info.Up && h.Healthy && addr != "" {
			return id, addr, i > 0
		}
	}
	// If health has not completed initial probes yet, still allow primary UP interface if healthy unknown.
	if info := ifaces[rec.Egress]; info.Up && health[rec.Egress].State == "unknown" {
		if addr := info.PublicIPv4(); addr != "" {
			return rec.Egress, addr, false
		}
	}
	return "", "", false
}

func (d *DDNSManager) syncRecord(ctx context.Context, key string, rec DDNSRecord, wantIP string) error {
	d.mu.Lock()
	cached, ok := d.cache[key]
	ttl := d.cfg.DDNS.TTL
	domain := d.cfg.DDNS.Domain
	d.mu.Unlock()
	if ok && cached.Value == wantIP && cached.TTL == ttl {
		return nil
	}
	remote, err := d.provider.DescribeRecords(ctx, domain, rec.RR, rec.Line)
	if err != nil {
		return err
	}
	if len(remote) == 0 {
		id, err := d.provider.AddRecord(ctx, domain, rec.RR, rec.Line, wantIP, ttl)
		if err != nil {
			return err
		}
		d.mu.Lock()
		d.cache[key] = DNSRecordInfo{RecordID: id, RR: rec.RR, Type: "A", Value: wantIP, Line: rec.Line, TTL: ttl}
		d.mu.Unlock()
		return nil
	}
	existing := remote[0]
	if existing.Value == wantIP && existing.TTL == ttl {
		d.mu.Lock()
		d.cache[key] = existing
		d.mu.Unlock()
		return nil
	}
	if err := d.provider.UpdateRecord(ctx, existing.RecordID, rec.RR, rec.Line, wantIP, ttl); err != nil {
		return err
	}
	existing.Value = wantIP
	existing.TTL = ttl
	d.mu.Lock()
	d.cache[key] = existing
	d.mu.Unlock()
	return nil
}

// Status returns a sorted snapshot of all configured DDNS records.
func (d *DDNSManager) Status() []DDNSRecordStatus {
	d.mu.Lock()
	defer d.mu.Unlock()
	out := make([]DDNSRecordStatus, 0, len(d.statuses))
	for _, st := range d.statuses {
		out = append(out, st)
	}
	slices.SortFunc(out, func(a, b DDNSRecordStatus) int {
		if a.RR != b.RR {
			return strings.Compare(a.RR, b.RR)
		}
		return strings.Compare(a.Line, b.Line)
	})
	return out
}

// DDNSEgressOption describes a configured egress available for DDNS record bindings in the UI.
type DDNSEgressOption struct {
	ID        string `json:"id"`
	Interface string `json:"interface,omitempty"`
	Device    string `json:"device,omitempty"`
	Type      string `json:"type,omitempty"`
	DDNSLine  string `json:"ddns_line,omitempty"`
	IP        string `json:"ip,omitempty"`
}

// DDNSConfigView is the UI-safe representation of DDNS settings (secrets are masked).
type DDNSConfigView struct {
	Enabled             bool               `json:"enabled"`
	Provider            string             `json:"provider"`
	Domain              string             `json:"domain"`
	TTL                 int                `json:"ttl"`
	SyncIntervalSeconds int                `json:"sync_interval_seconds"`
	AccessKeyIDSet      bool               `json:"access_key_id_set"`
	AccessKeyIDHint     string             `json:"access_key_id_hint,omitempty"`
	AccessKeyIDRef      string             `json:"access_key_id_ref,omitempty"`
	AccessKeySecretSet  bool               `json:"access_key_secret_set"`
	AccessKeySecretHint string             `json:"access_key_secret_hint,omitempty"`
	AccessKeySecretRef  string             `json:"access_key_secret_ref,omitempty"`
	Records             []DDNSRecord       `json:"records"`
	AvailableEgresses   []DDNSEgressOption `json:"available_egresses"`
}

// DDNSConfigUpdate is the Web UI payload for updating DDNS configuration and optional secrets.
type DDNSConfigUpdate struct {
	Enabled             bool         `json:"enabled"`
	Provider            string       `json:"provider"`
	Domain              string       `json:"domain"`
	TTL                 int          `json:"ttl"`
	SyncIntervalSeconds int          `json:"sync_interval_seconds"`
	AccessKeyID         string       `json:"access_key_id"`
	AccessKeySecret     string       `json:"access_key_secret"`
	Records             []DDNSRecord `json:"records"`
	SyncNow             bool         `json:"sync_now"`
}

func maskSecret(val string, keepPrefix bool) string {
	val = strings.TrimSpace(val)
	if val == "" {
		return ""
	}
	r := []rune(val)
	n := len(r)
	if n <= 4 {
		return "****"
	}
	if keepPrefix {
		if n <= 8 {
			return string(r[:2]) + "****" + string(r[n-2:])
		}
		return string(r[:4]) + "****" + string(r[n-4:])
	}
	return "****" + string(r[n-4:])
}

// patchDDNSInYAML replaces or inserts only the top-level "ddns" key in rawYAML while preserving
// unrelated sections and comments.
func patchDDNSInYAML(rawYAML []byte, ddnsCfg DDNSConfig) ([]byte, error) {
	clean := ddnsCfg
	if clean.Endpoint == "https://alidns.aliyuncs.com/" {
		clean.Endpoint = ""
	}
	return patchTopLevelYAMLKey(rawYAML, "ddns", clean)
}

// patchTopLevelYAMLKey replaces or inserts one top-level mapping key in rawYAML while
// preserving unrelated sections and comments.
func patchTopLevelYAMLKey(rawYAML []byte, key string, value any) ([]byte, error) {
	var root yaml.Node
	if err := yaml.Unmarshal(rawYAML, &root); err != nil {
		return nil, fmt.Errorf("parse YAML for %s patch: %w", key, err)
	}
	if root.Kind != yaml.DocumentNode || len(root.Content) == 0 {
		return nil, fmt.Errorf("empty YAML document")
	}
	doc := root.Content[0]
	if doc.Kind != yaml.MappingNode {
		return nil, fmt.Errorf("expected top-level YAML mapping")
	}

	valBytes, err := yaml.Marshal(value)
	if err != nil {
		return nil, fmt.Errorf("marshal %s config: %w", key, err)
	}
	var valDoc yaml.Node
	if err := yaml.Unmarshal(valBytes, &valDoc); err != nil {
		return nil, fmt.Errorf("parse marshaled %s node: %w", key, err)
	}
	if len(valDoc.Content) == 0 {
		return nil, fmt.Errorf("empty marshaled %s node", key)
	}
	valNode := valDoc.Content[0]

	replaced := false
	for i := 0; i+1 < len(doc.Content); i += 2 {
		if doc.Content[i].Value == key {
			doc.Content[i+1] = valNode
			replaced = true
			break
		}
	}
	if !replaced {
		doc.Content = append(doc.Content,
			&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: key},
			valNode,
		)
	}

	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(&root); err != nil {
		_ = enc.Close()
		return nil, fmt.Errorf("encode patched YAML: %w", err)
	}
	if err := enc.Close(); err != nil {
		return nil, fmt.Errorf("close YAML encoder: %w", err)
	}
	return buf.Bytes(), nil
}
