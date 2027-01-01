package threatintel

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// maxProviderBody caps provider response reads at 4 MiB (TI-10).
const maxProviderBody = 4194304

var httpStatusRe = regexp.MustCompile(`HTTP ([0-9]{3})`)

func isLoopbackHostname(host string) bool {
	h := strings.TrimSpace(strings.ToLower(host))
	if h == "localhost" {
		return true
	}
	addr, err := netip.ParseAddr(h)
	return err == nil && addr.IsLoopback()
}

func newHTTPClient(timeout time.Duration) *http.Client {
	if timeout == 0 {
		timeout = DefaultTimeout
	}
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.DialContext = (&net.Dialer{Timeout: 3 * time.Second}).DialContext
	tr.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	// TI-03: never forward custom API-key headers across hosts or on
	// HTTPS-to-HTTP downgrades. Go only strips Authorization/Cookie on
	// cross-domain redirects, not x-apikey/Key/Auth-Key/X-OTX-API-KEY.
	return &http.Client{
		Timeout:   timeout,
		Transport: tr,
		CheckRedirect: func(r *http.Request, via []*http.Request) error {
			if len(via) == 0 {
				return nil
			}
			first := via[0].URL
			if r.URL.Host != first.Host {
				return http.ErrUseLastResponse
			}
			if r.URL.Scheme != "https" {
				loopback := isLoopbackHostname(first.Hostname()) && isLoopbackHostname(r.URL.Hostname())
				if !(r.URL.Scheme == "http" && loopback) {
					return http.ErrUseLastResponse
				}
			}
			return nil
		},
	}
}

// SanitizeProviderText strips C0/C1 control characters, ESC, and whole
// ANSI escape sequences from provider-derived text (CLI-01) so pulse
// names, PTR hostnames, and error bodies cannot inject terminal escapes.
func SanitizeProviderText(s string) string {
	runes := []rune(s)
	var b strings.Builder
	b.Grow(len(s))
	i := 0
	for len(runes) > i {
		r := runes[i]
		if r == 0x1b || r == 0x9b {
			i++
			if len(runes) > i {
				nxt := runes[i]
				if nxt == '[' {
					i++
					for len(runes) > i && !(runes[i] >= 0x40 && 0x7e >= runes[i]) {
						i++
					}
					if len(runes) > i {
						i++
					}
				} else if nxt == ']' {
					i++
					for len(runes) > i && runes[i] != 0x07 && runes[i] != 0x1b {
						i++
					}
					if len(runes) > i && runes[i] == 0x07 {
						i++
					} else if len(runes) > i+1 && runes[i] == 0x1b && runes[i+1] == '\\' {
						i += 2
					}
				} else if r == 0x9b {
					for len(runes) > i && !(runes[i] >= 0x40 && 0x7e >= runes[i]) {
						i++
					}
					if len(runes) > i {
						i++
					}
				} else {
					i++
				}
			}
			continue
		}
		if 0x20 > r || (r >= 0x7f && 0x9f >= r) {
			i++
			continue
		}
		b.WriteRune(r)
		i++
	}
	return b.String()
}

func sanitizeProviderText(s string) string { return SanitizeProviderText(s) }

func sanitizeResult(r ProviderResult) ProviderResult {
	r.Summary = sanitizeProviderText(r.Summary)
	r.Reference = sanitizeProviderText(r.Reference)
	r.Error = sanitizeProviderText(r.Error)
	return r
}

// isBreakerFailureResult reports whether an error result counts against
// the circuit breaker (TI-05): HTTP 5xx, 429, or network/timeout/decode
// errors only. HTTP 400/404 and other client errors never trip it.
func isBreakerFailureResult(res ProviderResult) bool {
	if res.Verdict != VerdictError {
		return false
	}
	if m := httpStatusRe.FindStringSubmatch(res.Error); m != nil {
		code, err := strconv.Atoi(m[1])
		if err != nil {
			return false
		}
		return code == 429 || code >= 500
	}
	return strings.TrimSpace(res.Error) != ""
}

func baseOf(pc ProviderConfig, def string) string {
	if strings.TrimSpace(pc.BaseURL) != "" {
		return strings.TrimRight(strings.TrimSpace(pc.BaseURL), "/")
	}
	return strings.TrimRight(def, "/")
}

func doRequest(ctx context.Context, client *http.Client, method, endpoint string, body []byte, headers map[string]string) (int, []byte, error) {
	var rdr io.Reader
	if body != nil {
		rdr = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, endpoint, rdr)
	if err != nil {
		return 0, nil, err
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxProviderBody+1))
	if err != nil {
		return resp.StatusCode, raw, err
	}
	if len(raw) > maxProviderBody {
		return resp.StatusCode, raw[:maxProviderBody], fmt.Errorf("response exceeded 4 MiB limit")
	}
	return resp.StatusCode, raw, nil
}

func errResult(provider string, err error) ProviderResult {
	return ProviderResult{Provider: provider, Verdict: VerdictError, Error: sanitizeProviderText(err.Error())}
}

func truncate(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

func joinList(items []string, max int) string {
	if len(items) > max {
		items = items[:max]
	}
	return strings.Join(items, ",")
}

// checkInternetDB queries Shodan InternetDB (keyless, IP only).
func checkInternetDB(ctx context.Context, client *http.Client, pc ProviderConfig, ioc IOC) ProviderResult {
	base := baseOf(pc, "https://internetdb.shodan.io")
	endpoint := base + "/" + url.PathEscape(ioc.Value)
	status, raw, err := doRequest(ctx, client, http.MethodGet, endpoint, nil, map[string]string{"Accept": "application/json"})
	if err != nil {
		return errResult(ProviderInternetDB, err)
	}
	if status == http.StatusNotFound {
		return sanitizeResult(ProviderResult{Provider: ProviderInternetDB, Verdict: VerdictUnknown, Summary: "IP not in InternetDB", Reference: "https://internetdb.shodan.io/" + ioc.Value})
	}
	if status != http.StatusOK {
		return errResult(ProviderInternetDB, fmt.Errorf("internetdb HTTP %d: %s", status, truncate(string(raw), 200)))
	}
	var out struct {
		IP        string   `json:"ip"`
		Hostnames []string `json:"hostnames"`
		Ports     []int    `json:"ports"`
		Tags      []string `json:"tags"`
		Vulns     []string `json:"vulns"`
		CPES      []string `json:"cpes,omitempty"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return errResult(ProviderInternetDB, fmt.Errorf("internetdb decode: %w", err))
	}
	// TI-09: exact risky-tag membership only; vulns are informational and
	// never make an IP suspicious on their own.
	riskyTags := map[string]bool{"c2": true, "compromised": true, "malware": true, "doublepulsar": true, "botnet": true, "tor": true}
	risky := false
	for _, t := range out.Tags {
		if riskyTags[strings.ToLower(strings.TrimSpace(t))] {
			risky = true
		}
	}
	verdict := VerdictClean
	score := 0.0
	if risky {
		verdict = VerdictSuspicious
		score = 0.5
	}
	ports := make([]string, 0, len(out.Ports))
	for _, p := range out.Ports {
		ports = append(ports, strconv.Itoa(p))
	}
	summary := "tags:" + joinList(out.Tags, 6) + " ports:" + joinList(ports, 8)
	if len(out.Vulns) > 0 {
		summary += " vulns:" + joinList(out.Vulns, 6)
	}
	if len(out.Hostnames) > 0 {
		summary += " hosts:" + joinList(out.Hostnames, 3)
	}
	return sanitizeResult(ProviderResult{Provider: ProviderInternetDB, Verdict: verdict, Score: score, Summary: truncate(strings.TrimSpace(summary), 300), Reference: "https://internetdb.shodan.io/" + ioc.Value})
}

// --- abuse.ch (MalwareBazaar + URLhaus + ThreatFox) ---

func abuseCMBBase(pc ProviderConfig) string {
	if strings.TrimSpace(pc.BaseURL) != "" {
		return baseOf(pc, "") + "/"
	}
	return "https://mb-api.abuse.ch/api/v1/"
}

func abuseCUHBase(pc ProviderConfig) string {
	if strings.TrimSpace(pc.BaseURL) != "" {
		return baseOf(pc, "") + "/url/"
	}
	return "https://urlhaus-api.abuse.ch/v1/url/"
}

func abuseCTFBase(pc ProviderConfig) string {
	if strings.TrimSpace(pc.BaseURL) != "" {
		return baseOf(pc, "") + "/"
	}
	return "https://threatfox-api.abuse.ch/api/v1/"
}

func checkMalwareBazaar(ctx context.Context, client *http.Client, pc ProviderConfig, hash string) ProviderResult {
	form := url.Values{}
	form.Set("query", "get_info")
	form.Set("hash", hash)
	status, raw, err := doRequest(ctx, client, http.MethodPost, abuseCMBBase(pc), []byte(form.Encode()), map[string]string{
		"Auth-Key":     pc.APIKey,
		"Content-Type": "application/x-www-form-urlencoded",
		"Accept":       "application/json",
	})
	if err != nil {
		return errResult(ProviderAbuseCH, err)
	}
	if status != http.StatusOK {
		return errResult(ProviderAbuseCH, fmt.Errorf("malwarebazaar HTTP %d: %s", status, truncate(string(raw), 200)))
	}
	var out struct {
		QueryStatus string `json:"query_status"`
		Data        struct {
			Signature string   `json:"signature"`
			Tags      []string `json:"tags"`
			FileName  string   `json:"file_name"`
		} `json:"data"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return errResult(ProviderAbuseCH, fmt.Errorf("malwarebazaar decode: %w", err))
	}
	switch out.QueryStatus {
	case "ok":
		summary := "MalwareBazaar known malware"
		if out.Data.Signature != "" {
			summary += ": " + out.Data.Signature
		}
		if len(out.Data.Tags) > 0 {
			summary += " tags:" + joinList(out.Data.Tags, 6)
		}
		return sanitizeResult(ProviderResult{Provider: ProviderAbuseCH, Verdict: VerdictMalicious, Score: 1.0, Summary: truncate(summary, 300), Reference: "https://bazaar.abuse.ch/sample/" + hash})
	case "hash_not_found":
		return sanitizeResult(ProviderResult{Provider: ProviderAbuseCH, Verdict: VerdictUnknown, Summary: "MalwareBazaar: not listed in blocklist (hash not found)", Reference: "https://bazaar.abuse.ch/"})
	}
	return sanitizeResult(ProviderResult{Provider: ProviderAbuseCH, Verdict: VerdictUnknown, Summary: "MalwareBazaar: " + out.QueryStatus, Reference: "https://bazaar.abuse.ch/"})
}

func checkURLhaus(ctx context.Context, client *http.Client, pc ProviderConfig, u string) ProviderResult {
	form := url.Values{}
	form.Set("url", u)
	status, raw, err := doRequest(ctx, client, http.MethodPost, abuseCUHBase(pc), []byte(form.Encode()), map[string]string{
		"Auth-Key":     pc.APIKey,
		"Content-Type": "application/x-www-form-urlencoded",
		"Accept":       "application/json",
	})
	if err != nil {
		return errResult(ProviderAbuseCH, err)
	}
	if status != http.StatusOK {
		return errResult(ProviderAbuseCH, fmt.Errorf("urlhaus HTTP %d: %s", status, truncate(string(raw), 200)))
	}
	var out struct {
		QueryStatus string   `json:"query_status"`
		Threat      string   `json:"threat"`
		Tags        []string `json:"tags"`
		URL         string   `json:"url"`
		Verdict     string   `json:"verdict"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return errResult(ProviderAbuseCH, fmt.Errorf("urlhaus decode: %w", err))
	}
	switch out.QueryStatus {
	case "ok":
		summary := "URLhaus known malicious URL"
		if out.Threat != "" {
			summary += ": " + out.Threat
		}
		if len(out.Tags) > 0 {
			summary += " tags:" + joinList(out.Tags, 6)
		}
		if out.Verdict != "" {
			summary += " verdict:" + out.Verdict
		}
		return sanitizeResult(ProviderResult{Provider: ProviderAbuseCH, Verdict: VerdictMalicious, Score: 1.0, Summary: truncate(summary, 300), Reference: "https://urlhaus.abuse.ch/url/" + u})
	case "no_url_found":
		return sanitizeResult(ProviderResult{Provider: ProviderAbuseCH, Verdict: VerdictUnknown, Summary: "URLhaus: not listed in blocklist", Reference: "https://urlhaus.abuse.ch/"})
	}
	return sanitizeResult(ProviderResult{Provider: ProviderAbuseCH, Verdict: VerdictUnknown, Summary: "URLhaus: " + out.QueryStatus, Reference: "https://urlhaus.abuse.ch/"})
}

func checkThreatFox(ctx context.Context, client *http.Client, pc ProviderConfig, term string) ProviderResult {
	// TI-09: ThreatFox stores IPs as "ip:port", so bare-IP lookups must not
	// use exact_match; returned IOCs are verified against term below.
	_, termErr := netip.ParseAddr(term)
	isIP := termErr == nil
	payload, _ := json.Marshal(map[string]any{
		"query":       "search_ioc",
		"search_term": term,
		"exact_match": !isIP,
	})
	status, raw, err := doRequest(ctx, client, http.MethodPost, abuseCTFBase(pc), payload, map[string]string{
		"Auth-Key":     pc.APIKey,
		"Content-Type": "application/json",
		"Accept":       "application/json",
	})
	if err != nil {
		return errResult(ProviderAbuseCH, err)
	}
	if status != http.StatusOK {
		return errResult(ProviderAbuseCH, fmt.Errorf("threatfox HTTP %d: %s", status, truncate(string(raw), 200)))
	}
	var out struct {
		QueryStatus string `json:"query_status"`
		Data        []struct {
			Malware    string `json:"malware"`
			ThreatType string `json:"threat_type"`
			IOCType    string `json:"ioc_type"`
			IOC        string `json:"ioc"`
		} `json:"data"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return errResult(ProviderAbuseCH, fmt.Errorf("threatfox decode: %w", err))
	}
	switch out.QueryStatus {
	case "ok":
		var matched []struct {
			Malware    string `json:"malware"`
			ThreatType string `json:"threat_type"`
			IOCType    string `json:"ioc_type"`
			IOC        string `json:"ioc"`
		}
		for _, d := range out.Data {
			if isIP && d.IOC != "" && d.IOC != term && !strings.HasPrefix(d.IOC, term+":") {
				continue
			}
			matched = append(matched, d)
		}
		if len(matched) == 0 {
			return sanitizeResult(ProviderResult{Provider: ProviderAbuseCH, Verdict: VerdictUnknown, Summary: "ThreatFox: not listed in blocklist", Reference: "https://threatfox.abuse.ch/"})
		}
		families := make([]string, 0, len(matched))
		for _, d := range matched {
			if d.Malware != "" {
				families = append(families, d.Malware)
			}
		}
		summary := "ThreatFox known IOC"
		if len(families) > 0 {
			summary += " malware:" + joinList(families, 4)
		}
		if matched[0].ThreatType != "" {
			summary += " threat:" + matched[0].ThreatType
		}
		return sanitizeResult(ProviderResult{Provider: ProviderAbuseCH, Verdict: VerdictMalicious, Score: 1.0, Summary: truncate(summary, 300), Reference: "https://threatfox.abuse.ch/"})
	case "no_result":
		return sanitizeResult(ProviderResult{Provider: ProviderAbuseCH, Verdict: VerdictUnknown, Summary: "ThreatFox: not listed in blocklist", Reference: "https://threatfox.abuse.ch/"})
	}
	return sanitizeResult(ProviderResult{Provider: ProviderAbuseCH, Verdict: VerdictUnknown, Summary: "ThreatFox: " + out.QueryStatus, Reference: "https://threatfox.abuse.ch/"})
}

func isHashType(t IOCType) bool {
	return t == TypeSHA256 || t == TypeSHA1 || t == TypeMD5
}

func checkAbuseCH(ctx context.Context, client *http.Client, pc ProviderConfig, ioc IOC) ProviderResult {
	var subs []ProviderResult
	if isHashType(ioc.Type) {
		subs = append(subs, checkMalwareBazaar(ctx, client, pc, ioc.Value))
	} else if ioc.Type == TypeURL {
		subs = append(subs, checkURLhaus(ctx, client, pc, ioc.Value))
	}
	subs = append(subs, checkThreatFox(ctx, client, pc, ioc.Value))
	var summaries []string
	allErr := true
	anyErr := false
	hasMalOrSusp := false
	best := ProviderResult{Provider: ProviderAbuseCH, Verdict: VerdictUnknown}
	for _, s := range subs {
		if s.Error != "" {
			anyErr = true
			summaries = append(summaries, s.Provider+": "+s.Error)
			continue
		}
		allErr = false
		summaries = append(summaries, s.Summary)
		if s.Verdict == VerdictMalicious || s.Verdict == VerdictSuspicious {
			hasMalOrSusp = true
		}
		if s.Verdict == VerdictMalicious {
			best = s
		} else if s.Verdict == VerdictSuspicious && best.Verdict != VerdictMalicious {
			best = s
		} else if best.Verdict != VerdictMalicious && s.Verdict == VerdictClean && best.Verdict == VerdictUnknown {
			best = s
		}
	}
	if allErr {
		return sanitizeResult(ProviderResult{Provider: ProviderAbuseCH, Verdict: VerdictError, Error: truncate(strings.Join(summaries, "; "), 300)})
	}
	// M-3: a partial provider failure with no confirmed hit must not be
	// cached as unknown; surface an error so it is retried promptly.
	if anyErr && !hasMalOrSusp {
		return sanitizeResult(ProviderResult{Provider: ProviderAbuseCH, Verdict: VerdictError, Error: truncate(strings.Join(nonEmpty(summaries), "; "), 300)})
	}
	best.Provider = ProviderAbuseCH
	best.Summary = truncate(strings.Join(nonEmpty(summaries), "; "), 300)
	return sanitizeResult(best)
}

func nonEmpty(items []string) []string {
	out := make([]string, 0, len(items))
	for _, s := range items {
		if strings.TrimSpace(s) != "" {
			out = append(out, s)
		}
	}
	return out
}

// checkAbuseIPDB queries AbuseIPDB (IP only).
func checkAbuseIPDB(ctx context.Context, client *http.Client, pc ProviderConfig, ioc IOC) ProviderResult {
	base := baseOf(pc, "https://api.abuseipdb.com")
	q := url.Values{}
	q.Set("ipAddress", ioc.Value)
	q.Set("maxAgeInDays", "90")
	endpoint := base + "/api/v2/check?" + q.Encode()
	status, raw, err := doRequest(ctx, client, http.MethodGet, endpoint, nil, map[string]string{
		"Key":    pc.APIKey,
		"Accept": "application/json",
	})
	if err != nil {
		return errResult(ProviderAbuseIPDB, err)
	}
	if status != http.StatusOK {
		return errResult(ProviderAbuseIPDB, fmt.Errorf("abuseipdb HTTP %d: %s", status, truncate(string(raw), 200)))
	}
	var out struct {
		Data struct {
			AbuseConfidenceScore int    `json:"abuseConfidenceScore"`
			TotalReports         int    `json:"totalReports"`
			CountryCode          string `json:"countryCode"`
			UsageType            string `json:"usageType"`
			ISP                  string `json:"isp"`
			Domain               string `json:"domain"`
		} `json:"data"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return errResult(ProviderAbuseIPDB, fmt.Errorf("abuseipdb decode: %w", err))
	}
	score := float64(out.Data.AbuseConfidenceScore) / 100.0
	verdict := VerdictClean
	if out.Data.AbuseConfidenceScore >= 75 && out.Data.TotalReports >= 3 {
		verdict = VerdictMalicious
	} else if out.Data.AbuseConfidenceScore >= 25 {
		verdict = VerdictSuspicious
	}
	summary := fmt.Sprintf("confidence %d reports %d", out.Data.AbuseConfidenceScore, out.Data.TotalReports)
	if out.Data.CountryCode != "" {
		summary += " country:" + out.Data.CountryCode
	}
	if out.Data.ISP != "" {
		summary += " isp:" + out.Data.ISP
	}
	return sanitizeResult(ProviderResult{Provider: ProviderAbuseIPDB, Verdict: verdict, Score: score, Summary: truncate(summary, 300), Reference: "https://www.abuseipdb.com/check/" + ioc.Value})
}

// checkGreyNoise queries GreyNoise community API (IP only).
func checkGreyNoise(ctx context.Context, client *http.Client, pc ProviderConfig, ioc IOC) ProviderResult {
	base := baseOf(pc, "https://api.greynoise.io")
	endpoint := base + "/v3/community/" + url.PathEscape(ioc.Value)
	status, raw, err := doRequest(ctx, client, http.MethodGet, endpoint, nil, map[string]string{
		"key":    pc.APIKey,
		"Accept": "application/json",
	})
	if err != nil {
		return errResult(ProviderGreyNoise, err)
	}
	if status == http.StatusNotFound {
		return sanitizeResult(ProviderResult{Provider: ProviderGreyNoise, Verdict: VerdictUnknown, Summary: "GreyNoise: no record", Reference: "https://viz.greynoise.io/ip/" + ioc.Value})
	}
	if status != http.StatusOK {
		return errResult(ProviderGreyNoise, fmt.Errorf("greynoise HTTP %d: %s", status, truncate(string(raw), 200)))
	}
	var out struct {
		IP             string `json:"ip"`
		RIOT           bool   `json:"riot"`
		Classification string `json:"classification"`
		Name           string `json:"name"`
		Noise          bool   `json:"noise"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return errResult(ProviderGreyNoise, fmt.Errorf("greynoise decode: %w", err))
	}
	summary := "classification:" + out.Classification
	if out.Name != "" {
		summary += " " + out.Name
	}
	switch {
	case out.RIOT && out.Classification == "benign":
		return sanitizeResult(ProviderResult{Provider: ProviderGreyNoise, Verdict: VerdictRIOTBenign, Score: 0, Summary: truncate("RIOT benign: "+summary, 300), Reference: "https://viz.greynoise.io/ip/" + ioc.Value})
	case out.Classification == "malicious":
		return sanitizeResult(ProviderResult{Provider: ProviderGreyNoise, Verdict: VerdictMalicious, Score: 0.9, Summary: truncate("malicious: "+summary, 300), Reference: "https://viz.greynoise.io/ip/" + ioc.Value})
	case out.Noise:
		return sanitizeResult(ProviderResult{Provider: ProviderGreyNoise, Verdict: VerdictClean, Score: 0, Summary: truncate("benign internet scanner noise: "+summary, 300), Reference: "https://viz.greynoise.io/ip/" + ioc.Value})
	}
	return sanitizeResult(ProviderResult{Provider: ProviderGreyNoise, Verdict: VerdictClean, Score: 0, Summary: truncate(summary, 300), Reference: "https://viz.greynoise.io/ip/" + ioc.Value})
}

// checkVirusTotal queries VirusTotal (all IOC types).
func vtSegmentAndID(ioc IOC) (string, string) {
	switch ioc.Type {
	case TypeIP:
		return "ip_addresses", ioc.Value
	case TypeDomain:
		return "domains", ioc.Value
	case TypeURL:
		return "urls", base64.RawURLEncoding.EncodeToString([]byte(ioc.Value))
	default:
		return "files", ioc.Value
	}
}

func checkVirusTotal(ctx context.Context, client *http.Client, pc ProviderConfig, ioc IOC) ProviderResult {
	base := baseOf(pc, "https://www.virustotal.com")
	seg, id := vtSegmentAndID(ioc)
	endpoint := base + "/api/v3/" + seg + "/" + id
	status, raw, err := doRequest(ctx, client, http.MethodGet, endpoint, nil, map[string]string{
		"x-apikey": pc.APIKey,
		"Accept":   "application/json",
	})
	if err != nil {
		return errResult(ProviderVirusTotal, err)
	}
	if status == http.StatusNotFound {
		return sanitizeResult(ProviderResult{Provider: ProviderVirusTotal, Verdict: VerdictUnknown, Summary: "VirusTotal: no record", Reference: "https://www.virustotal.com/gui/search/" + ioc.Value})
	}
	if status != http.StatusOK {
		return errResult(ProviderVirusTotal, fmt.Errorf("virustotal HTTP %d: %s", status, truncate(string(raw), 200)))
	}
	var out struct {
		Data struct {
			Attributes struct {
				LastAnalysisStats struct {
					Malicious  int `json:"malicious"`
					Suspicious int `json:"suspicious"`
					Harmless   int `json:"harmless"`
					Undetected int `json:"undetected"`
				} `json:"last_analysis_stats"`
				Reputation int      `json:"reputation"`
				Tags       []string `json:"tags"`
			} `json:"attributes"`
		} `json:"data"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return errResult(ProviderVirusTotal, fmt.Errorf("virustotal decode: %w", err))
	}
	st := out.Data.Attributes.LastAnalysisStats
	total := st.Malicious + st.Suspicious + st.Harmless + st.Undetected
	score := 0.0
	if total > 0 {
		score = float64(st.Malicious) / float64(total)
	}
	verdict := VerdictClean
	switch {
	case st.Malicious >= 5:
		verdict = VerdictMalicious
	case st.Malicious >= 1 || st.Suspicious >= 2:
		verdict = VerdictSuspicious
	case st.Harmless > 0:
		verdict = VerdictClean
	default:
		verdict = VerdictUnknown
	}
	summary := fmt.Sprintf("engines malicious:%d suspicious:%d harmless:%d undetected:%d", st.Malicious, st.Suspicious, st.Harmless, st.Undetected)
	if len(out.Data.Attributes.Tags) > 0 {
		summary += " tags:" + joinList(out.Data.Attributes.Tags, 5)
	}
	return sanitizeResult(ProviderResult{Provider: ProviderVirusTotal, Verdict: verdict, Score: score, Summary: truncate(summary, 300), Reference: "https://www.virustotal.com/gui/search/" + ioc.Value})
}

// checkOTX queries AlienVault OTX (never malicious alone).
func otxSegment(ioc IOC) string {
	switch ioc.Type {
	case TypeIP:
		if addr, err := netip.ParseAddr(ioc.Value); err == nil && addr.Is6() {
			return "IPv6"
		}
		return "IPv4"
	case TypeDomain:
		return "domain"
	case TypeURL:
		return "url"
	default:
		return "file"
	}
}

func checkOTX(ctx context.Context, client *http.Client, pc ProviderConfig, ioc IOC) ProviderResult {
	base := baseOf(pc, "https://otx.alienvault.com")
	seg := otxSegment(ioc)
	indicator := ioc.Value
	if ioc.Type == TypeURL {
		indicator = url.PathEscape(ioc.Value)
	} else {
		indicator = url.PathEscape(ioc.Value)
	}
	endpoint := base + "/api/v1/indicators/" + seg + "/" + indicator + "/general"
	status, raw, err := doRequest(ctx, client, http.MethodGet, endpoint, nil, map[string]string{
		"X-OTX-API-KEY": pc.APIKey,
		"Accept":        "application/json",
	})
	if err != nil {
		return errResult(ProviderOTX, err)
	}
	if status == http.StatusNotFound {
		return sanitizeResult(ProviderResult{Provider: ProviderOTX, Verdict: VerdictUnknown, Summary: "OTX: not listed in blocklist", Reference: "https://otx.alienvault.com/indicator/" + seg + "/" + ioc.Value})
	}
	if status != http.StatusOK {
		return errResult(ProviderOTX, fmt.Errorf("otx HTTP %d: %s", status, truncate(string(raw), 200)))
	}
	var out struct {
		PulseInfo struct {
			Count  int `json:"count"`
			Pulses []struct {
				Name string `json:"name"`
			} `json:"pulses"`
		} `json:"pulse_info"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return errResult(ProviderOTX, fmt.Errorf("otx decode: %w", err))
	}
	if out.PulseInfo.Count > 0 {
		names := make([]string, 0, len(out.PulseInfo.Pulses))
		for _, p := range out.PulseInfo.Pulses {
			names = append(names, p.Name)
		}
		summary := fmt.Sprintf("OTX pulses:%d", out.PulseInfo.Count)
		if len(names) > 0 {
			summary += " " + joinList(names, 3)
		}
		return sanitizeResult(ProviderResult{Provider: ProviderOTX, Verdict: VerdictSuspicious, Score: 0.5, Summary: truncate(summary, 300), Reference: "https://otx.alienvault.com/indicator/" + seg + "/" + ioc.Value})
	}
	return sanitizeResult(ProviderResult{Provider: ProviderOTX, Verdict: VerdictUnknown, Score: 0, Summary: "OTX: not listed in blocklist (0 pulses)", Reference: "https://otx.alienvault.com/indicator/" + seg + "/" + ioc.Value})
}
