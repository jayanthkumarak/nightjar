package triage

import (
	"net/url"
	"regexp"
	"strings"
)

var (
	// Markdown images: ![alt](url)
	mdImageRe = regexp.MustCompile(`!\[([^\]]*)\]\([^)]+\)`)
	// Markdown links: [text](url)
	mdLinkRe = regexp.MustCompile(`\[([^\]]+)\]\([^)]+\)`)
	// Raw URLs / dangerous URI schemes.
	rawURLRe = regexp.MustCompile(`(?i)\b(?:https?|ftp|file|javascript|data)://[^\s<>'"\)\]]+|\b(?:javascript|data):[^\s<>'"\)\]]+`)
	// HTML tags.
	htmlTagRe = regexp.MustCompile(`<[^>]+>`)
)

// SanitizeText strips markdown images, markdown links, HTML tags, and raw URLs
// so indirect prompt injections cannot plant clickable phishing links or
// auto-fetching exfiltration beacons inside triage reports.
func SanitizeText(s string, maxLen int) string {
	if s == "" {
		return ""
	}
	out := mdImageRe.ReplaceAllString(s, "[IMAGE_REMOVED]")
	out = mdLinkRe.ReplaceAllString(out, "$1 [LINK_REMOVED]")
	out = htmlTagRe.ReplaceAllString(out, "")
	out = rawURLRe.ReplaceAllString(out, "[URL_REMOVED]")
	out = strings.TrimSpace(out)
	if maxLen > 0 && len(out) > maxLen {
		out = out[:maxLen]
	}
	return out
}

// SanitizeReport sanitizes every human-visible string field in r.
func SanitizeReport(r Report) Report {
	r.Headline = SanitizeText(r.Headline, 110)
	r.Summary = SanitizeText(r.Summary, 400)
	r.AttackNarrative = SanitizeText(r.AttackNarrative, 2000)

	targets := make([]string, 0, len(r.AffectedTargets))
	for _, t := range r.AffectedTargets {
		if len(targets) >= 20 {
			break
		}
		if clean := SanitizeText(t, 200); clean != "" {
			targets = append(targets, clean)
		}
	}
	r.AffectedTargets = targets

	actions := make([]string, 0, len(r.RecommendedActions))
	for _, a := range r.RecommendedActions {
		if len(actions) >= 10 {
			break
		}
		if clean := SanitizeText(a, 240); clean != "" {
			actions = append(actions, clean)
		}
	}
	r.RecommendedActions = actions
	r.Citations = sanitizeCitations(r.Citations)
	return r
}

// maxCitations caps the number of citations kept on a report.
const maxCitations = 20

// sanitizeCitations keeps only https citations with a non-empty host, up to
// maxCitations. All other entries (http, javascript:, non-URLs, hostless)
// are dropped, never surfaced to consumers.
func sanitizeCitations(in []Citation) []Citation {
	if len(in) == 0 {
		return in
	}
	out := make([]Citation, 0, len(in))
	for _, c := range in {
		if len(out) >= maxCitations {
			break
		}
		raw := strings.TrimSpace(c.URL)
		u, err := url.Parse(raw)
		if err != nil || u.Scheme != "https" || u.Host == "" {
			continue
		}
		c.URL = raw
		out = append(out, c)
	}
	return out
}
