package unified

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"
)

var defaultExcludeBanners = []string{
	"剩余流量", "套餐到期", "过期时间", "官网", "网址", "重置", "订阅", "Traffic", "Expire", "Website", "Channel",
}

type regionKeyword struct {
	keywords []string
	country  string
}

var nodeGeoKeywords = []regionKeyword{
	{[]string{"香港", "hong kong", "hongkong", "hk"}, "HK"},
	{[]string{"日本", "东京", "大阪", "japan", "tokyo", "osaka", "jp"}, "JP"},
	{[]string{"新加坡", "狮城", "singapore", "sg"}, "SG"},
	{[]string{"台湾", "台北", "高雄", "taiwan", "taipei", "tw"}, "TW"},
	{[]string{"韩国", "首尔", "korea", "seoul", "kr"}, "KR"},
	{[]string{"泰国", "曼谷", "thailand", "bangkok", "th"}, "TH"},
	{[]string{"越南", "vietnam", "vn"}, "VN"},
	{[]string{"马来西亚", "马来", "malaysia", "my"}, "MY"},
	{[]string{"印度", "india", "in"}, "IN"},
	{[]string{"美国", "洛杉矶", "圣何塞", "纽约", "西雅图", "芝加哥", "usa", "united states", "los angeles", "san jose", "seattle", "us"}, "US"},
	{[]string{"加拿大", "多伦多", "温哥华", "canada", "toronto", "ca"}, "CA"},
	{[]string{"巴西", "圣保罗", "brazil", "br"}, "BR"},
	{[]string{"英国", "伦敦", "united kingdom", "london", "uk", "gb"}, "GB"},
	{[]string{"德国", "法兰克福", "germany", "frankfurt", "de"}, "DE"},
	{[]string{"法国", "巴黎", "france", "paris", "fr"}, "FR"},
	{[]string{"荷兰", "阿姆斯特丹", "netherlands", "amsterdam", "nl"}, "NL"},
	{[]string{"瑞士", "苏黎世", "switzerland", "ch"}, "CH"},
	{[]string{"瑞典", "sweden", "se"}, "SE"},
	{[]string{"意大利", "italy", "it"}, "IT"},
	{[]string{"波兰", "poland", "pl"}, "PL"},
	{[]string{"土耳其", "turkey", "tr"}, "TR"},
	{[]string{"澳大利亚", "悉尼", "澳洲", "australia", "sydney", "au"}, "AU"},
}

// DetectCountryAndRegion infers ISO country and macro region from a proxy node's name.
func DetectCountryAndRegion(name string) (country, region string) {
	lower := strings.ToLower(name)
	for _, item := range nodeGeoKeywords {
		for _, kw := range item.keywords {
			if matchGeoToken(lower, kw) {
				cc := item.country
				return cc, RegionForCountry(cc)
			}
		}
	}
	if strings.Contains(lower, "亚洲") || strings.Contains(lower, "asia") {
		return "", RegionAsia
	}
	if strings.Contains(lower, "欧洲") || strings.Contains(lower, "europe") {
		return "", RegionEurope
	}
	if strings.Contains(lower, "美洲") || strings.Contains(lower, "america") {
		return "", RegionAmericas
	}
	return "", ""
}

func matchGeoToken(lowerName, kw string) bool {
	if len(kw) > 2 {
		return strings.Contains(lowerName, kw)
	}
	// Require token boundaries for short 2-letter ISO codes like "us", "jp", "de", "in".
	idx := 0
	for {
		pos := strings.Index(lowerName[idx:], kw)
		if pos < 0 {
			return false
		}
		start := idx + pos
		end := start + len(kw)
		leftOK := start == 0 || !isASCIIAlphaNum(lowerName[start-1])
		rightOK := end == len(lowerName) || !isASCIIAlphaNum(lowerName[end])
		if leftOK && rightOK {
			return true
		}
		idx = start + 1
	}
}

func isASCIIAlphaNum(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9')
}

// ParseSubscription parses a Clash YAML (`proxies:`) or base64/plain URI list
// (`ss://`, `trojan://`, `vless://`, `vmess://`, `socks://`) into tagged ProxyNodes.
func ParseSubscription(raw []byte, sub ProxySubscription) ([]ProxyNode, error) {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" {
		return nil, fmt.Errorf("subscription %s is empty", sub.ID)
	}
	var nodes []ProxyNode
	if strings.Contains(trimmed, "proxies:") {
		clashNodes, err := parseClashYAML(raw, sub)
		if err == nil && len(clashNodes) > 0 {
			nodes = clashNodes
		}
	}
	if len(nodes) == 0 {
		uriText := trimmed
		if !strings.Contains(uriText, "://") {
			if decoded, err := decodeBase64Flexible(trimmed); err == nil {
				uriText = string(decoded)
			}
		}
		nodes = parseURILines(uriText, sub)
	}
	if len(nodes) == 0 {
		return nil, fmt.Errorf("subscription %s yielded no supported proxy nodes", sub.ID)
	}
	return nodes, nil
}

// LoadAllProxyNodes merges explicit Config.ProxyNodes with nodes fetched/read from Config.ProxySubscriptions.
func LoadAllProxyNodes(ctx context.Context, cfg *Config, client *http.Client) ([]ProxyNode, error) {
	out := slices.Clone(cfg.ProxyNodes)
	if client == nil {
		client = &http.Client{Timeout: 20 * time.Second}
	}
	for _, sub := range cfg.ProxySubscriptions {
		var raw []byte
		var err error
		if sub.File != "" {
			raw, err = os.ReadFile(sub.File)
		} else {
			req, rErr := http.NewRequestWithContext(ctx, http.MethodGet, sub.URL, nil)
			if rErr != nil {
				return out, rErr
			}
			resp, rErr := client.Do(req)
			if rErr != nil {
				return out, rErr
			}
			raw, err = io.ReadAll(io.LimitReader(resp.Body, 8<<20))
			_ = resp.Body.Close()
			if err == nil && resp.StatusCode >= 400 {
				err = fmt.Errorf("subscription %s HTTP %d", sub.ID, resp.StatusCode)
			}
		}
		if err != nil {
			return out, fmt.Errorf("load subscription %s: %w", sub.ID, err)
		}
		parsed, err := ParseSubscription(raw, sub)
		if err != nil {
			return out, err
		}
		out = append(out, parsed...)
	}
	return out, nil
}

func shouldIncludeNode(name string, sub ProxySubscription) bool {
	lower := strings.ToLower(name)
	for _, bad := range defaultExcludeBanners {
		if strings.Contains(lower, strings.ToLower(bad)) {
			return false
		}
	}
	for _, bad := range sub.ExcludeKeywords {
		if bad != "" && strings.Contains(lower, strings.ToLower(bad)) {
			return false
		}
	}
	if len(sub.IncludeKeywords) > 0 {
		matched := false
		for _, good := range sub.IncludeKeywords {
			if good != "" && strings.Contains(lower, strings.ToLower(good)) {
				matched = true
				break
			}
		}
		if !matched {
			return false
		}
	}
	return true
}

func parseClashYAML(raw []byte, sub ProxySubscription) ([]ProxyNode, error) {
	var doc struct {
		Proxies []map[string]any `yaml:"proxies"`
	}
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		return nil, err
	}
	var out []ProxyNode
	for i, p := range doc.Proxies {
		name := fmt.Sprint(p["name"])
		if !shouldIncludeNode(name, sub) {
			continue
		}
		typ := strings.ToLower(fmt.Sprint(p["type"]))
		server := fmt.Sprint(p["server"])
		port, _ := strconv.Atoi(fmt.Sprint(p["port"]))
		if server == "" || port < 1 || port > 65535 {
			continue
		}
		cc, reg := DetectCountryAndRegion(name)
		node := ProxyNode{
			ID:         sanitizeID(fmt.Sprintf("sub_%s_%d", sub.ID, i+1)),
			Name:       name,
			Server:     server,
			Port:       port,
			Country:    cc,
			Region:     reg,
			Tier:       sub.Tier,
			RawSecrets: map[string]string{},
		}
		if sv, ok := p["skip-cert-verify"].(bool); ok {
			node.SkipVerify = sv
		}
		switch typ {
		case "ss", "shadowsocks":
			node.Protocol = "shadowsocks"
			node.Method = fmt.Sprint(p["cipher"])
			node.RawSecrets["password"] = fmt.Sprint(p["password"])
		case "trojan":
			node.Protocol = "trojan"
			node.RawSecrets["password"] = fmt.Sprint(p["password"])
			if sni, ok := p["sni"].(string); ok {
				node.SNI = sni
			}
		case "vless":
			node.Protocol = "vless"
			node.RawSecrets["uuid"] = fmt.Sprint(p["uuid"])
			if flow, ok := p["flow"].(string); ok {
				node.Flow = flow
			}
			if sni, ok := p["servername"].(string); ok {
				node.SNI = sni
			}
			if ropts, ok := p["reality-opts"].(map[string]any); ok {
				node.RawSecrets["reality_public_key"] = fmt.Sprint(ropts["public-key"])
				node.RawSecrets["reality_short_id"] = fmt.Sprint(ropts["short-id"])
			}
		case "vmess":
			node.Protocol = "vmess"
			node.RawSecrets["uuid"] = fmt.Sprint(p["uuid"])
			if sni, ok := p["servername"].(string); ok {
				node.SNI = sni
			}
		case "socks5":
			node.Protocol = "socks"
			if u, ok := p["username"].(string); ok && u != "" {
				node.RawSecrets["username"] = u
				node.RawSecrets["password"] = fmt.Sprint(p["password"])
			}
		case "http":
			node.Protocol = "http"
			if u, ok := p["username"].(string); ok && u != "" {
				node.RawSecrets["username"] = u
				node.RawSecrets["password"] = fmt.Sprint(p["password"])
			}
		default:
			continue
		}
		out = append(out, node)
	}
	return out, nil
}

func parseURILines(text string, sub ProxySubscription) []ProxyNode {
	var out []ProxyNode
	idx := 0
	for _, rawLine := range strings.Split(text, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" {
			continue
		}
		idx++
		node, ok := parseSingleURI(line, fmt.Sprintf("sub_%s_%d", sub.ID, idx), sub)
		if ok {
			out = append(out, node)
		}
	}
	return out
}

func parseSingleURI(rawURI, id string, sub ProxySubscription) (ProxyNode, bool) {
	if strings.HasPrefix(rawURI, "vmess://") {
		payload := strings.TrimPrefix(rawURI, "vmess://")
		decoded, err := decodeBase64Flexible(payload)
		if err != nil {
			return ProxyNode{}, false
		}
		var vm struct {
			PS   string `json:"ps"`
			Add  string `json:"add"`
			Port any    `json:"port"`
			ID   string `json:"id"`
			SNI  string `json:"sni"`
		}
		if json.Unmarshal(decoded, &vm) != nil || vm.Add == "" || vm.ID == "" {
			return ProxyNode{}, false
		}
		port, _ := strconv.Atoi(fmt.Sprint(vm.Port))
		if port < 1 || port > 65535 || !shouldIncludeNode(vm.PS, sub) {
			return ProxyNode{}, false
		}
		cc, reg := DetectCountryAndRegion(vm.PS)
		return ProxyNode{
			ID: sanitizeID(id), Name: vm.PS, Protocol: "vmess",
			Server: vm.Add, Port: port, SNI: vm.SNI,
			Country: cc, Region: reg, Tier: sub.Tier,
			RawSecrets: map[string]string{"uuid": vm.ID},
		}, true
	}

	u, err := url.Parse(rawURI)
	if err != nil || u.Hostname() == "" {
		return ProxyNode{}, false
	}
	name, _ := url.QueryUnescape(u.Fragment)
	if name == "" {
		name = u.Hostname()
	}
	if !shouldIncludeNode(name, sub) {
		return ProxyNode{}, false
	}
	port, err := strconv.Atoi(u.Port())
	if err != nil || port < 1 || port > 65535 {
		return ProxyNode{}, false
	}
	cc, reg := DetectCountryAndRegion(name)
	node := ProxyNode{
		ID: sanitizeID(id), Name: name, Server: u.Hostname(), Port: port,
		Country: cc, Region: reg, Tier: sub.Tier, RawSecrets: map[string]string{},
	}
	q := u.Query()
	switch strings.ToLower(u.Scheme) {
	case "trojan":
		node.Protocol = "trojan"
		node.RawSecrets["password"] = u.User.Username()
		node.SNI = q.Get("sni")
		node.SkipVerify = q.Get("allowInsecure") == "1"
	case "vless":
		node.Protocol = "vless"
		node.RawSecrets["uuid"] = u.User.Username()
		node.Flow = q.Get("flow")
		node.SNI = q.Get("sni")
		if pbk := q.Get("pbk"); pbk != "" {
			node.RawSecrets["reality_public_key"] = pbk
			node.RawSecrets["reality_short_id"] = q.Get("sid")
		}
	case "ss":
		node.Protocol = "shadowsocks"
		userInfo := u.User.Username()
		if pass, hasPass := u.User.Password(); hasPass {
			node.Method = userInfo
			node.RawSecrets["password"] = pass
		} else if dec, err := decodeBase64Flexible(userInfo); err == nil {
			parts := strings.SplitN(string(dec), ":", 2)
			if len(parts) == 2 {
				node.Method = parts[0]
				node.RawSecrets["password"] = parts[1]
			}
		}
		if node.Method == "" || node.RawSecrets["password"] == "" {
			return ProxyNode{}, false
		}
	case "socks", "socks5":
		node.Protocol = "socks"
		if user := u.User.Username(); user != "" {
			node.RawSecrets["username"] = user
			node.RawSecrets["password"], _ = u.User.Password()
		}
	default:
		return ProxyNode{}, false
	}
	return node, true
}

func decodeBase64Flexible(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	s = strings.TrimRight(s, "=")
	if b, err := base64.RawStdEncoding.DecodeString(s); err == nil {
		return b, nil
	}
	return base64.RawURLEncoding.DecodeString(s)
}
