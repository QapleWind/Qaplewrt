package unified

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"
)

// ListManager handles multi-source carrier CIDR downloading, strict prefix and
// shrink-ratio validation, safe backup import/export, and atomic nftables set loading.
type ListManager struct {
	mu      sync.Mutex
	cfg     *Config
	backend NetBackend
	client  *http.Client
}

// ListUpdateResult summarizes the validation/update outcome per carrier set.
type ListUpdateResult struct {
	UpdatedAt string            `json:"updated_at"`
	Counts    map[string]int    `json:"counts"`
	Errors    map[string]string `json:"errors,omitempty"`
}

// NewListManager constructs a ListManager using the configured DataDir and timeouts.
func NewListManager(cfg *Config, backend NetBackend, client *http.Client) *ListManager {
	if client == nil {
		client = &http.Client{Timeout: time.Duration(cfg.CarrierLists.TimeoutSeconds) * time.Second}
	}
	return &ListManager{cfg: cfg, backend: backend, client: client}
}

// ValidateCIDRList parses raw line-delimited IPv4 CIDRs, rejecting malformed entries,
// empty lists, prefixes shorter than RejectPrefixShorterThan (default < /8), and
// unexpected shrinkage relative to previousCount.
func ValidateCIDRList(raw []byte, rejectShorterThan int, previousCount int, minRatio float64) ([]string, error) {
	if rejectShorterThan <= 0 {
		rejectShorterThan = 8
	}
	if minRatio <= 0 || minRatio > 1 {
		minRatio = 0.5
	}
	var out []string
	seen := map[string]bool{}
	sc := bufio.NewScanner(bytes.NewReader(raw))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.ContainsAny(line, " \t;\"'{}") {
			return nil, fmt.Errorf("invalid CIDR token %q", line)
		}
		p, err := netip.ParsePrefix(line)
		if err != nil || !p.Addr().Is4() || p.Addr().Is4In6() || p.Addr().Zone() != "" {
			return nil, fmt.Errorf("invalid IPv4 CIDR %q", line)
		}
		if p.Bits() < rejectShorterThan {
			return nil, fmt.Errorf("oversized prefix %q (< /%d rejected)", line, rejectShorterThan)
		}
		norm := p.Masked().String()
		if !seen[norm] {
			seen[norm] = true
			out = append(out, norm)
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("empty CIDR list rejected")
	}
	if previousCount > 0 {
		minAllowed := int(float64(previousCount) * minRatio)
		if minAllowed < 1 {
			minAllowed = 1
		}
		if len(out) < minAllowed {
			return nil, fmt.Errorf("CIDR list shrunk from %d to %d (< %.0f%% threshold)", previousCount, len(out), minRatio*100)
		}
	}
	return out, nil
}

// UpdateAll downloads every configured carrier set from its fallback URLs, validates
// each list against prefix-size and shrink guards, writes atomically, and reloads nft sets.
func (m *ListManager) UpdateAll(ctx context.Context) (ListUpdateResult, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	res := ListUpdateResult{
		UpdatedAt: time.Now().UTC().Format(time.RFC3339),
		Counts:    map[string]int{},
		Errors:    map[string]string{},
	}
	if err := os.MkdirAll(m.cfg.Runtime.DataDir, 0755); err != nil {
		return res, err
	}

	var firstErr error
	for _, setName := range sortedKeys(m.cfg.CarrierLists.Sources) {
		src := m.cfg.CarrierLists.Sources[setName]
		path := filepath.Join(m.cfg.Runtime.DataDir, src.File)
		prevCount := countExistingCIDRs(path, m.cfg.CarrierLists.RejectPrefixShorterThan)
		if len(src.URLs) == 0 {
			res.Counts[setName] = prevCount
			continue
		}

		var downloaded []string
		var lastErr error
		for _, u := range src.URLs {
			body, err := m.fetchURL(ctx, u)
			if err != nil {
				lastErr = err
				continue
			}
			parsed, err := ValidateCIDRList(body, m.cfg.CarrierLists.RejectPrefixShorterThan, prevCount, m.cfg.CarrierLists.MinEntriesRatio)
			if err != nil {
				lastErr = err
				continue
			}
			downloaded = parsed
			lastErr = nil
			break
		}
		if lastErr != nil {
			res.Errors[setName] = lastErr.Error()
			res.Counts[setName] = prevCount
			if firstErr == nil {
				firstErr = fmt.Errorf("%s: %w", setName, lastErr)
			}
			continue
		}
		if err := atomicWriteFile(path, []byte(strings.Join(downloaded, "\n")+"\n"), 0644); err != nil {
			res.Errors[setName] = err.Error()
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		res.Counts[setName] = len(downloaded)
	}

	if err := m.LoadSetsLocked(ctx); err != nil && firstErr == nil {
		firstErr = err
	}
	return res, firstErr
}

// LoadSets reads all configured list files from DataDir and atomically replaces the
// nftables set contents in batches of 500 elements.
func (m *ListManager) LoadSets(ctx context.Context) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.LoadSetsLocked(ctx)
}

func (m *ListManager) LoadSetsLocked(ctx context.Context) error {
	if len(m.cfg.CarrierLists.Sources) == 0 {
		return nil
	}
	exists, _, err := m.backend.ListNFTTable(ctx, m.cfg.Runtime.NFTTable)
	if err != nil || !exists {
		return err
	}

	var batch strings.Builder
	for _, setName := range sortedKeys(m.cfg.CarrierLists.Sources) {
		src := m.cfg.CarrierLists.Sources[setName]
		path := filepath.Join(m.cfg.Runtime.DataDir, src.File)
		fmt.Fprintf(&batch, "flush set inet %s %s\n", m.cfg.Runtime.NFTTable, setName)

		raw, err := os.ReadFile(path)
		if err != nil {
			if os.IsNotExist(err) && !src.Required {
				continue
			}
			if os.IsNotExist(err) {
				continue
			}
			return err
		}
		cidrs, err := ValidateCIDRList(raw, m.cfg.CarrierLists.RejectPrefixShorterThan, 0, 1.0)
		if err != nil {
			return fmt.Errorf("load set %s (%s): %w", setName, path, err)
		}
		for i := 0; i < len(cidrs); i += 500 {
			end := min(i+500, len(cidrs))
			fmt.Fprintf(&batch, "add element inet %s %s { %s }\n",
				m.cfg.Runtime.NFTTable, setName, strings.Join(cidrs[i:end], ", "))
		}
	}
	_, err = m.backend.RunNFT(ctx, batch.String())
	return err
}

// LoadGeoSets atomically flushes and batch-populates referenced country, region, and ASN nftables sets.
func (m *ListManager) LoadGeoSets(ctx context.Context, geoSets map[string][]string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.LoadGeoSetsLocked(ctx, geoSets)
}

func (m *ListManager) LoadGeoSetsLocked(ctx context.Context, geoSets map[string][]string) error {
	if len(geoSets) == 0 {
		return nil
	}
	exists, _, err := m.backend.ListNFTTable(ctx, m.cfg.Runtime.NFTTable)
	if err != nil || !exists {
		return err
	}
	var batch strings.Builder
	for _, setName := range sortedKeys(geoSets) {
		fmt.Fprintf(&batch, "flush set inet %s %s\n", m.cfg.Runtime.NFTTable, setName)
		cidrs := geoSets[setName]
		for i := 0; i < len(cidrs); i += 500 {
			end := min(i+500, len(cidrs))
			fmt.Fprintf(&batch, "add element inet %s %s { %s }\n",
				m.cfg.Runtime.NFTTable, setName, strings.Join(cidrs[i:end], ", "))
		}
	}
	_, err = m.backend.RunNFT(ctx, batch.String())
	return err
}

// Counts returns current valid CIDR counts per configured carrier set.
func (m *ListManager) Counts() map[string]int {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make(map[string]int, len(m.cfg.CarrierLists.Sources))
	for name, src := range m.cfg.CarrierLists.Sources {
		out[name] = countExistingCIDRs(filepath.Join(m.cfg.Runtime.DataDir, src.File), m.cfg.CarrierLists.RejectPrefixShorterThan)
	}
	return out
}

// SetsReady verifies every required carrier set file exists and is non-empty,
// and that the nftables table has elements loaded for each required set.
func (m *ListManager) SetsReady(ctx context.Context) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	exists, raw, err := m.backend.ListNFTTable(ctx, m.cfg.Runtime.NFTTable)
	if err != nil {
		return err
	}
	if !exists {
		return fmt.Errorf("nft table %s not present", m.cfg.Runtime.NFTTable)
	}
	setElems := parseNFTSetElementCounts(raw)
	for name, src := range m.cfg.CarrierLists.Sources {
		if !src.Required {
			continue
		}
		path := filepath.Join(m.cfg.Runtime.DataDir, src.File)
		if countExistingCIDRs(path, m.cfg.CarrierLists.RejectPrefixShorterThan) == 0 {
			return fmt.Errorf("required carrier list %s missing or empty", src.File)
		}
		if setElems[name] == 0 {
			return fmt.Errorf("required carrier set %s has no elements in kernel", name)
		}
	}
	return nil
}

func parseNFTSetElementCounts(raw []byte) map[string]int {
	out := map[string]int{}
	var doc struct {
		NFTables []struct {
			Set *struct {
				Name string `json:"name"`
				Elem []any  `json:"elem"`
			} `json:"set"`
		} `json:"nftables"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return out
	}
	for _, row := range doc.NFTables {
		if row.Set != nil && row.Set.Name != "" {
			out[row.Set.Name] = len(row.Set.Elem)
		}
	}
	return out
}

// ImportList imports a single carrier list (`kind` = set name) or a `.tar.gz` backup
// (`kind` = "backup"), enforcing strict tar path/type and CIDR validation before commit.
func (m *ListManager) ImportList(ctx context.Context, kind string, payload []byte) (map[string]int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	if err := os.MkdirAll(m.cfg.Runtime.DataDir, 0755); err != nil {
		return nil, err
	}

	staged := map[string][]string{}
	if kind == "backup" {
		entries, err := extractSafeBackup(payload, m.cfg.CarrierLists.Sources)
		if err != nil {
			return nil, err
		}
		for setName, raw := range entries {
			prevCount := countExistingCIDRs(filepath.Join(m.cfg.Runtime.DataDir, m.cfg.CarrierLists.Sources[setName].File), m.cfg.CarrierLists.RejectPrefixShorterThan)
			cidrs, err := ValidateCIDRList(raw, m.cfg.CarrierLists.RejectPrefixShorterThan, prevCount, m.cfg.CarrierLists.MinEntriesRatio)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", setName, err)
			}
			staged[setName] = cidrs
		}
	} else {
		src, ok := m.cfg.CarrierLists.Sources[kind]
		if !ok {
			return nil, fmt.Errorf("unknown carrier list %q", kind)
		}
		prevCount := countExistingCIDRs(filepath.Join(m.cfg.Runtime.DataDir, src.File), m.cfg.CarrierLists.RejectPrefixShorterThan)
		cidrs, err := ValidateCIDRList(payload, m.cfg.CarrierLists.RejectPrefixShorterThan, prevCount, m.cfg.CarrierLists.MinEntriesRatio)
		if err != nil {
			return nil, err
		}
		staged[kind] = cidrs
	}

	counts := map[string]int{}
	for setName, cidrs := range staged {
		path := filepath.Join(m.cfg.Runtime.DataDir, m.cfg.CarrierLists.Sources[setName].File)
		if err := atomicWriteFile(path, []byte(strings.Join(cidrs, "\n")+"\n"), 0644); err != nil {
			return nil, err
		}
		counts[setName] = len(cidrs)
	}
	if err := m.LoadSetsLocked(ctx); err != nil {
		return counts, err
	}
	return counts, nil
}

// ExportBackup builds a `.tar.gz` archive containing all existing configured list files.
func (m *ListManager) ExportBackup() ([]byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	count := 0
	for _, setName := range sortedKeys(m.cfg.CarrierLists.Sources) {
		file := m.cfg.CarrierLists.Sources[setName].File
		path := filepath.Join(m.cfg.Runtime.DataDir, file)
		data, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		hdr := &tar.Header{
			Name: file,
			Mode: 0644,
			Size: int64(len(data)),
		}
		if err := tw.WriteHeader(hdr); err != nil {
			return nil, err
		}
		if _, err := tw.Write(data); err != nil {
			return nil, err
		}
		count++
	}
	if count == 0 {
		return nil, fmt.Errorf("no carrier list files present in %s", m.cfg.Runtime.DataDir)
	}
	if err := tw.Close(); err != nil {
		return nil, err
	}
	if err := gz.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func extractSafeBackup(payload []byte, sources map[string]CarrierSource) (map[string][]byte, error) {
	byFile := map[string]string{}
	for name, src := range sources {
		byFile[src.File] = name
	}

	gz, err := gzip.NewReader(bytes.NewReader(payload))
	if err != nil {
		return nil, fmt.Errorf("invalid gzip backup: %w", err)
	}
	defer gz.Close()

	tr := tar.NewReader(io.LimitReader(gz, 32<<20))
	out := map[string][]byte{}
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("invalid tar archive: %w", err)
		}
		clean := strings.TrimPrefix(hdr.Name, "./")
		if hdr.Typeflag == tar.TypeDir && (clean == "." || clean == "") {
			continue
		}
		if hdr.Typeflag != tar.TypeReg && hdr.Typeflag != tar.TypeRegA {
			return nil, fmt.Errorf("rejected non-regular tar entry %q", hdr.Name)
		}
		if strings.HasPrefix(hdr.Name, "/") || strings.Contains(clean, "..") || strings.Contains(clean, "/") {
			return nil, fmt.Errorf("rejected unsafe tar path %q", hdr.Name)
		}
		setName, ok := byFile[clean]
		if !ok {
			return nil, fmt.Errorf("rejected unknown file %q in backup", clean)
		}
		data, err := io.ReadAll(io.LimitReader(tr, 8<<20))
		if err != nil {
			return nil, err
		}
		out[setName] = data
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("backup archive contains no known carrier lists")
	}
	return out, nil
}

func (m *ListManager) fetchURL(ctx context.Context, rawURL string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	resp, err := m.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d from %s", resp.StatusCode, rawURL)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	if err != nil {
		return nil, err
	}
	return body, nil
}

func countExistingCIDRs(path string, rejectShorterThan int) int {
	b, err := os.ReadFile(path)
	if err != nil {
		return 0
	}
	parsed, err := ValidateCIDRList(b, rejectShorterThan, 0, 1.0)
	if err != nil {
		return 0
	}
	return len(parsed)
}

func atomicWriteFile(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmpName, path)
}

// Helper for verifying whether any elements exist inside a list slice cleanly.
func containsString(items []string, target string) bool {
	return slices.Contains(items, target)
}
