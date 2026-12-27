package domain

import "regexp"

type redactRule struct {
	re   *regexp.Regexp
	repl string
}

// All patterns are pure RE2 (no lookaheads/backreferences) and explicitly carry (?i) where case-insensitive.
var redactRules = []redactRule{
	{
		re:   regexp.MustCompile(`-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----[\s\S]*?-----END (?:[A-Z0-9 ]+ )?PRIVATE KEY-----`),
		repl: "<REDACTED:private_key>",
	},
	{
		re:   regexp.MustCompile(`(?i)-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----`),
		repl: "<REDACTED:private_key>",
	},
	{
		re:   regexp.MustCompile(`\bAGE-SECRET-KEY-(?:PQ-)?1[0-9A-Z]{50,}\b`),
		repl: "<REDACTED:age_private_key>",
	},
	{
		re:   regexp.MustCompile(`\b\d{8,11}:[A-Za-z0-9_-]{30,}\b`),
		repl: "<REDACTED:telegram_bot_token>",
	},
	{
		re:   regexp.MustCompile(`\b(?:gh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,})\b`),
		repl: "<REDACTED:github_token>",
	},
	{
		re:   regexp.MustCompile(`\bgl(?:pat|rt|cbt|oas|ptt|dt)-[A-Za-z0-9_.-]{16,}\b`),
		repl: "<REDACTED:gitlab_token>",
	},
	{
		re:   regexp.MustCompile(`\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`),
		repl: "<REDACTED:aws_access_key>",
	},
	{
		re:   regexp.MustCompile(`(?i)://[^/@\s"']+:[^/@\s"']+@`),
		repl: "://<REDACTED>@",
	},
	{
		re:   regexp.MustCompile(`(?i)(authorization\s*[:=]\s*basic\s+)[A-Za-z0-9+/=]{8,}`),
		repl: "${1}<REDACTED>",
	},
	{
		re:   regexp.MustCompile(`(?i)(bearer\s+)[A-Za-z0-9._~+/=-]{16,}`),
		repl: "${1}<REDACTED>",
	},
	{
		re:   regexp.MustCompile(`(?i)(SCRAM-SHA-256\$)[^\s'"]+`),
		repl: "${1}<REDACTED>",
	},
	{
		re:   regexp.MustCompile(`(?i)((?:^|[\s,;{"'])(?:requirepass|masterauth)(?:\s*[:=]\s*|\s+))(?:"[^"]*"|'[^']*'|[^\s"',;]+)`),
		repl: "${1}<REDACTED>",
	},
	{
		re:   regexp.MustCompile(`(?i)((?:^|[^A-Za-z0-9_])[A-Za-z0-9_.-]*(?:password|passwd|secret|api[-_]key|access[-_]key|secret[-_]key|bot[-_]token|auth[-_]token|ingest[-_]token|bearer[-_]token|private[-_]key|token|conninfo)[A-Za-z0-9_.-]*\s*[:=]\s*)(?:"[^"]*"|'[^']*'|[^\s"',;#]+)`),
		repl: "${1}<REDACTED>",
	},
}

var sensitiveKeyRe = regexp.MustCompile(`(?i)(?:password|passwd|secret|api[-_]?key|access[-_]?key|secret[-_]?key|bot[-_]?token|auth[-_]?token|ingest[-_]?token|bearer[-_]?token|private[-_]?key|session[-_]?key|requirepass|masterauth|token|conninfo|dsn|credential|authorization|cookie)`)

// IsSensitiveKey reports whether a configuration key name commonly carries credentials or secrets.
func IsSensitiveKey(key string) bool {
	return sensitiveKeyRe.MatchString(key)
}

// Redact replaces recognized secret literals in s with deterministic redaction markers.
func Redact(s string) string {
	out := s
	for _, rule := range redactRules {
		out = rule.re.ReplaceAllString(out, rule.repl)
	}
	return out
}

// HasSecret reports whether s contains a pattern that Redact modifies.
func HasSecret(s string) bool {
	return Redact(s) != s
}

// RedactLines applies Redact to each line in lines and returns a new slice.
func RedactLines(lines []string) []string {
	out := make([]string, len(lines))
	for i, ln := range lines {
		out[i] = Redact(ln)
	}
	return out
}
