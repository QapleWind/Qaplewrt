package unified

import (
	"context"
	"fmt"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"
)

const (
	RegionAsia     = "ASIA"
	RegionEurope   = "EUROPE"
	RegionAmericas = "AMERICAS"
	RegionOceania  = "OCEANIA"
	RegionAfrica   = "AFRICA"
)

var countryRegionTable = map[string]string{
	// Asia
	"CN": RegionAsia, "HK": RegionAsia, "MO": RegionAsia, "TW": RegionAsia,
	"JP": RegionAsia, "KR": RegionAsia, "SG": RegionAsia, "MY": RegionAsia,
	"TH": RegionAsia, "VN": RegionAsia, "PH": RegionAsia, "ID": RegionAsia,
	"IN": RegionAsia, "PK": RegionAsia, "BD": RegionAsia, "LK": RegionAsia,
	"MM": RegionAsia, "KH": RegionAsia, "LA": RegionAsia, "MN": RegionAsia,
	"KZ": RegionAsia, "UZ": RegionAsia, "AE": RegionAsia, "SA": RegionAsia,
	"IL": RegionAsia, "TR": RegionAsia, "QA": RegionAsia, "KW": RegionAsia,
	// Europe
	"GB": RegionEurope, "UK": RegionEurope, "DE": RegionEurope, "FR": RegionEurope,
	"NL": RegionEurope, "IT": RegionEurope, "ES": RegionEurope, "PT": RegionEurope,
	"CH": RegionEurope, "AT": RegionEurope, "BE": RegionEurope, "LU": RegionEurope,
	"SE": RegionEurope, "NO": RegionEurope, "FI": RegionEurope, "DK": RegionEurope,
	"IE": RegionEurope, "PL": RegionEurope, "CZ": RegionEurope, "HU": RegionEurope,
	"RO": RegionEurope, "BG": RegionEurope, "GR": RegionEurope, "UA": RegionEurope,
	"RU": RegionEurope, "EE": RegionEurope, "LV": RegionEurope, "LT": RegionEurope,
	"SK": RegionEurope, "SI": RegionEurope, "HR": RegionEurope, "RS": RegionEurope,
	"IS": RegionEurope, "MD": RegionEurope,
	// Americas
	"US": RegionAmericas, "CA": RegionAmericas, "MX": RegionAmericas,
	"BR": RegionAmericas, "AR": RegionAmericas, "CL": RegionAmericas,
	"CO": RegionAmericas, "PE": RegionAmericas, "VE": RegionAmericas,
	"EC": RegionAmericas, "PA": RegionAmericas, "CR": RegionAmericas,
	"UY": RegionAmericas, "PY": RegionAmericas, "BO": RegionAmericas,
	// Oceania
	"AU": RegionOceania, "NZ": RegionOceania, "FJ": RegionOceania, "PG": RegionOceania,
	// Africa
	"ZA": RegionAfrica, "EG": RegionAfrica, "NG": RegionAfrica, "KE": RegionAfrica,
	"MA": RegionAfrica, "DZ": RegionAfrica, "TN": RegionAfrica, "GH": RegionAfrica,
}

// NormalizeCountryCode returns a canonical 2-letter uppercase ISO country code, or "".
func NormalizeCountryCode(raw string) string {
	s := strings.ToUpper(strings.TrimSpace(raw))
	if s == "UK" {
		s = "GB"
	}
	if len(s) != 2 || s[0] < 'A' || s[0] > 'Z' || s[1] < 'A' || s[1] > 'Z' {
		return ""
	}
	return s
}

// NormalizeRegionCode normalizes English/Chinese region aliases to canonical constants.
func NormalizeRegionCode(raw string) string {
	s := strings.ToUpper(strings.TrimSpace(raw))
	switch s {
	case "AS", "ASIA", "APAC", "亚洲", "亚太":
		return RegionAsia
	case "EU", "EUROPE", "EMEA", "欧洲":
		return RegionEurope
	case "NA", "SA", "USCA", "AMERICA", "AMERICAS", "美洲", "北美", "南美":
		return RegionAmericas
	case "OC", "OCEANIA", "AU", "大洋洲", "澳洲":
		return RegionOceania
	case "AF", "AFRICA", "非洲":
		return RegionAfrica
	default:
		return ""
	}
}

// RegionForCountry maps an ISO country code to its macro region (ASIA/EUROPE/AMERICAS/...).
func RegionForCountry(cc string) string {
	return countryRegionTable[NormalizeCountryCode(cc)]
}

// CountriesInRegion returns sorted ISO country codes belonging to a normalized region.
func CountriesInRegion(region string) []string {
	reg := NormalizeRegionCode(region)
	if reg == "" {
		return nil
	}
	var out []string
	for cc, r := range countryRegionTable {
		if cc == "UK" {
			continue
		}
		if r == reg {
			out = append(out, cc)
		}
	}
	slices.Sort(out)
	return out
}

// GeoSetName returns the deterministic nftables set name for a country, region, or ASN.
func GeoCountrySetName(cc string) string {
	return "geo_cc_" + strings.ToLower(NormalizeCountryCode(cc))
}
func GeoRegionSetName(reg string) string {
	return "geo_reg_" + strings.ToLower(NormalizeRegionCode(reg))
}
func GeoASNSetName(asn uint32) string {
	return fmt.Sprintf("geo_asn_%d", asn)
}

type geoRecord struct {
	Prefix  netip.Prefix
	Country string
	Region  string
	ASN     uint32
}

// GeoIndex holds loaded country, region, and ASN CIDR lists for nftables set
// generation and longest-prefix-match lookup in Explain and DNS routing.
type GeoIndex struct {
	mu          sync.RWMutex
	byCountry   map[string][]string
	byRegion    map[string][]string
	byASN       map[uint32][]string
	records     []geoRecord
	loadedCounts map[string]int
}

// BuildGeoIndex loads configured geo custom entries plus any existing local CIDR files
// for countries, regions, and ASNs referenced by cfg.
func BuildGeoIndex(cfg *Config) (*GeoIndex, error) {
	idx := &GeoIndex{
		byCountry:    map[string][]string{},
		byRegion:     map[string][]string{},
		byASN:        map[uint32][]string{},
		loadedCounts: map[string]int{},
	}

	reqCountries, reqRegions, reqASNs := referencedGeoDims(cfg)
	loadCountries := map[string]bool{}
	for _, cc := range reqCountries {
		loadCountries[cc] = true
	}
	for _, reg := range reqRegions {
		for _, cc := range CountriesInRegion(reg) {
			loadCountries[cc] = true
		}
	}

	// 1. Load inline custom entries
	for _, entry := range cfg.Geo.CustomEntries {
		p, err := netip.ParsePrefix(entry.CIDR)
		if err != nil {
			continue
		}
		norm := p.Masked().String()
		cc := NormalizeCountryCode(entry.Country)
		reg := NormalizeRegionCode(entry.Region)
		if reg == "" && cc != "" {
			reg = RegionForCountry(cc)
		}
		if cc != "" {
			idx.byCountry[cc] = append(idx.byCountry[cc], norm)
		}
		if reg != "" {
			idx.byRegion[reg] = append(idx.byRegion[reg], norm)
		}
		if entry.ASN != 0 {
			idx.byASN[entry.ASN] = append(idx.byASN[entry.ASN], norm)
		}
		idx.records = append(idx.records, geoRecord{Prefix: p.Masked(), Country: cc, Region: reg, ASN: entry.ASN})
	}

	// 2. Load country files from Geo.DataDir
	dataDir := cfg.Geo.DataDir
	if dataDir == "" {
		dataDir = cfg.Runtime.DataDir
	}
	for cc := range loadCountries {
		file := cfg.Geo.CountryFiles[cc]
		if file == "" {
			file = fmt.Sprintf("geo_cc_%s.list", strings.ToLower(cc))
		}
		path := file
		if !filepath.IsAbs(path) {
			path = filepath.Join(dataDir, file)
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		cidrs, err := ValidateCIDRList(raw, cfg.CarrierLists.RejectPrefixShorterThan, 0, 1.0)
		if err != nil {
			return nil, fmt.Errorf("geo country %s (%s): %w", cc, path, err)
		}
		reg := RegionForCountry(cc)
		idx.byCountry[cc] = append(idx.byCountry[cc], cidrs...)
		if reg != "" {
			idx.byRegion[reg] = append(idx.byRegion[reg], cidrs...)
		}
		for _, cStr := range cidrs {
			p, _ := netip.ParsePrefix(cStr)
			idx.records = append(idx.records, geoRecord{Prefix: p, Country: cc, Region: reg})
		}
	}

	// 3. Load ASN files
	for _, asn := range reqASNs {
		file := cfg.Geo.ASNFiles[asn]
		if file == "" {
			file = fmt.Sprintf("geo_asn_%d.list", asn)
		}
		path := file
		if !filepath.IsAbs(path) {
			path = filepath.Join(dataDir, file)
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		cidrs, err := ValidateCIDRList(raw, cfg.CarrierLists.RejectPrefixShorterThan, 0, 1.0)
		if err != nil {
			return nil, fmt.Errorf("geo ASN %d (%s): %w", asn, path, err)
		}
		idx.byASN[asn] = append(idx.byASN[asn], cidrs...)
		for _, cStr := range cidrs {
			p, _ := netip.ParsePrefix(cStr)
			idx.records = append(idx.records, geoRecord{Prefix: p, ASN: asn})
		}
	}

	for cc, list := range idx.byCountry {
		idx.byCountry[cc] = compactStrings(list)
		idx.loadedCounts[GeoCountrySetName(cc)] = len(idx.byCountry[cc])
	}
	for reg, list := range idx.byRegion {
		idx.byRegion[reg] = compactStrings(list)
		idx.loadedCounts[GeoRegionSetName(reg)] = len(idx.byRegion[reg])
	}
	for asn, list := range idx.byASN {
		idx.byASN[asn] = compactStrings(list)
		idx.loadedCounts[GeoASNSetName(asn)] = len(idx.byASN[asn])
	}
	return idx, nil
}

// RequiredSets returns the nftables set name -> CIDR slice mapping for all geo sets
// actually referenced by active policies.
func (g *GeoIndex) RequiredSets(cfg *Config) map[string][]string {
	g.mu.RLock()
	defer g.mu.RUnlock()
	out := map[string][]string{}
	reqCC, reqReg, reqASN := referencedGeoDims(cfg)
	for _, cc := range reqCC {
		name := GeoCountrySetName(cc)
		out[name] = slices.Clone(g.byCountry[cc])
	}
	for _, reg := range reqReg {
		name := GeoRegionSetName(reg)
		out[name] = slices.Clone(g.byRegion[reg])
	}
	for _, asn := range reqASN {
		name := GeoASNSetName(asn)
		out[name] = slices.Clone(g.byASN[asn])
	}
	return out
}

// Counts returns loaded CIDR counts per geo nft set name.
func (g *GeoIndex) Counts() map[string]int {
	g.mu.RLock()
	defer g.mu.RUnlock()
	out := make(map[string]int, len(g.loadedCounts))
	for k, v := range g.loadedCounts {
		out[k] = v
	}
	return out
}

// Lookup finds the longest-prefix-match Country, Region, and ASN metadata for dst.
func (g *GeoIndex) Lookup(dst netip.Addr) (country, region string, asn uint32) {
	if !dst.IsValid() {
		return "", "", 0
	}
	g.mu.RLock()
	defer g.mu.RUnlock()
	bestCC, bestReg, bestASN := -1, -1, -1
	for _, r := range g.records {
		if !r.Prefix.Contains(dst) {
			continue
		}
		bits := r.Prefix.Bits()
		if r.Country != "" && bits > bestCC {
			bestCC = bits
			country = r.Country
		}
		if r.Region != "" && bits > bestReg {
			bestReg = bits
			region = r.Region
		}
		if r.ASN != 0 && bits > bestASN {
			bestASN = bits
			asn = r.ASN
		}
	}
	if region == "" && country != "" {
		region = RegionForCountry(country)
	}
	return country, region, asn
}

// UpdateCountryLists downloads CIDR zone files for referenced countries using Geo.CountryURLTempl.
func UpdateCountryLists(ctx context.Context, cfg *Config, client *http.Client) (map[string]int, error) {
	tmpl := cfg.Geo.CountryURLTempl
	if tmpl == "" {
		tmpl = "https://www.ipdeny.com/ipblocks/data/aggregated/{cc}-aggregated.zone"
	}
	if client == nil {
		client = &http.Client{Timeout: time.Duration(cfg.CarrierLists.TimeoutSeconds) * time.Second}
	}
	dataDir := cfg.Geo.DataDir
	if dataDir == "" {
		dataDir = cfg.Runtime.DataDir
	}
	if err := os.MkdirAll(dataDir, 0755); err != nil {
		return nil, err
	}

	reqCC, reqReg, _ := referencedGeoDims(cfg)
	ccSet := map[string]bool{}
	for _, cc := range reqCC {
		ccSet[cc] = true
	}
	for _, reg := range reqReg {
		for _, cc := range CountriesInRegion(reg) {
			ccSet[cc] = true
		}
	}

	lm := &ListManager{cfg: cfg, client: client}
	counts := map[string]int{}
	var firstErr error
	for _, cc := range sortedKeys(ccSet) {
		urlStr := strings.ReplaceAll(strings.ReplaceAll(tmpl, "{cc}", strings.ToLower(cc)), "{CC}", strings.ToUpper(cc))
		file := cfg.Geo.CountryFiles[cc]
		if file == "" {
			file = fmt.Sprintf("geo_cc_%s.list", strings.ToLower(cc))
		}
		path := file
		if !filepath.IsAbs(path) {
			path = filepath.Join(dataDir, file)
		}
		prev := countExistingCIDRs(path, cfg.CarrierLists.RejectPrefixShorterThan)
		body, err := lm.fetchURL(ctx, urlStr)
		if err != nil {
			if firstErr == nil {
				firstErr = fmt.Errorf("country %s: %w", cc, err)
			}
			counts[cc] = prev
			continue
		}
		cidrs, err := ValidateCIDRList(body, cfg.CarrierLists.RejectPrefixShorterThan, prev, cfg.CarrierLists.MinEntriesRatio)
		if err != nil {
			if firstErr == nil {
				firstErr = fmt.Errorf("country %s: %w", cc, err)
			}
			counts[cc] = prev
			continue
		}
		if err := atomicWriteFile(path, []byte(strings.Join(cidrs, "\n")+"\n"), 0644); err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		counts[cc] = len(cidrs)
	}
	return counts, firstErr
}

func referencedGeoDims(cfg *Config) (countries, regions []string, asns []uint32) {
	apps := map[string]Application{}
	for _, a := range cfg.Applications {
		apps[a.ID] = a
	}
	ccSet := map[string]bool{}
	regSet := map[string]bool{}
	asnSet := map[uint32]bool{}

	addCC := func(list []string) {
		for _, raw := range list {
			if cc := NormalizeCountryCode(raw); cc != "" {
				ccSet[cc] = true
			}
		}
	}
	addReg := func(list []string) {
		for _, raw := range list {
			if reg := NormalizeRegionCode(raw); reg != "" {
				regSet[reg] = true
			}
		}
	}
	addASN := func(list []uint32) {
		for _, a := range list {
			if a != 0 {
				asnSet[a] = true
			}
		}
	}

	for _, p := range cfg.Policies {
		if !p.Enabled {
			continue
		}
		addCC(p.Match.Countries)
		addCC(p.Match.Exclude.Countries)
		addReg(p.Match.Regions)
		addReg(p.Match.Exclude.Regions)
		addASN(p.Match.ASNs)
		for _, aid := range p.Match.Applications {
			a := apps[aid]
			addCC(a.Countries)
			addReg(a.Regions)
			addASN(a.ASNs)
		}
	}
	for cc := range ccSet {
		countries = append(countries, cc)
	}
	for reg := range regSet {
		regions = append(regions, reg)
	}
	for asn := range asnSet {
		asns = append(asns, asn)
	}
	slices.Sort(countries)
	slices.Sort(regions)
	slices.Sort(asns)
	return countries, regions, asns
}
