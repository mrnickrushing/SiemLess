package devconf

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"regexp"
	"strings"
)

// Removing too much only makes a comparison harder to read. Removing too little sends a password to the server. So
// whatever might be one is taken out, with the rest of its line.
const (
	// Anywhere in a word.
	stems = `[\w.-]*(?:passw|passphrase|passcode|secret|psk|communit|private|preshared|sharedkey|wpakey|apikey|keystring|keydata|` +
		`credential|token|bearer|authstr|bindpw|pwd|wepkey)[\w.-]*`
	// As a word, or as a part of one set off by a dash, a dot or an underscore.
	parts = `(?:\w*[-_.])*(?:pass|pw|keys?|md5|sha|sha1|sha256|sha512|hash|seed|otp|pin|salt|cookie|certificate|cert|crt|prv)(?:[-_.]\w+)*\d*`
	words = `(?:` + stems + `|` + parts + `|[a-z]*Key|[a-z]*Pass|[a-z]*Pw)`
)

var (
	// A word above, then what separates it from its value.
	keyword = re(`(?i)(?:^|[\s"'{(\[;,/=<:?&])(` + words + `)["']?(?:\s*[=:]\s*|\s+)(\S.*)$`)
	// Places where a secret follows other words.
	places = []*regexp.Regexp{
		re(`(?i)^\s*(?:set\s+)?snmp(?:-server)?\s+(?:host|user|group|trap\S*|v3|v2c|trap-group)\s+(.+)$`),
		re(`(?i)\b(?:nhrp|standby\s+\d+|vrrp\s+\d+|glbp\s+\d+|eigrp\s+\d+|isis|ospf\S*|area\s+\S+)\s+(?:.*\s)?(?:authentication|encryption)\s+(.+)$`),
		re(`(?i)\b(?:auth|priv|authentication|encryption|privacy)\s+(?:md5|sha\S*|des\S*|3des|aes\S*)\s+(.+)$`),
		re(`(?i)\b(?:ascii-text|hexadecimal|plain-text\S*|encrypted|cipher|ENC)\s+(\S.*)$`),
		re(`(?i)^\s*config\s+com2sec\s+(.+)$`),
		re(`(?i)^\s*(?:ssh-rsa|ssh-dss|ssh-ed25519|ecdsa-\S+)\s+(.+)$`),
		re(`(?i)\b(?:ssh-rsa|ssh-dss|ssh-ed25519|ecdsa-sha2\S*)\s+(.+)$`),
		re(`(?i)\s(?:secret|password|key)\s+\d+\s+(.+)$`),
	}
	userinfo = re(`://([^\s/@]+)@`)
	query    = re(`(?i)[?&][a-z0-9_-]*(?:key|token|pass|secret|auth|sig)[a-z0-9_-]*=([^\s&"']+)`)
	hashed   = re(`\$[0-9a-zA-Z][0-9a-zA-Z_-]{0,15}\$[^\s"'<>;]+`)
	hexBlob  = re(`[0-9A-Fa-f]{32,}`)
	blob     = re(`[A-Za-z0-9+/_=:.-]{24,}`)
	port     = re(`^[A-Za-z-]{2,30}\d{1,3}(?:[/.:]\d{1,4})+$`) // TenGigabitEthernet1/0/24.100
	begin    = re(`-----BEGIN [A-Z0-9 ]+-----`)
	end      = re(`-----END [A-Z0-9 ]+-----`)
	xmlTag   = re(`<([A-Za-z_][\w.-]*)([^<>]*?)(/?)>`)
	xmlName  = re(`(?i)pass|pw$|pwd|private|secret|key|psk|prv|crt|cert|hash|community|token|seed|otp|pin$|salt|^tls|authstr|credential|custom_options|certificate`)
	section  = re(`(?i)^/snmp community|^config system snmp (?:community|user)`)
	named    = re(`(?i)(?:\bname=|^\s*set name\s+)(.+)$`)
	quoted   = re(`^\s*(["'])`)
)

type redactor struct {
	key  []byte // nil: no marks
	salt string
}

// mark stands in for a secret. With the key, which stays on this host, the same secret always gets the same mark, so a
// change of password shows as a change and nothing more.
func (r redactor) mark(secret string) string {
	if r.key == nil {
		return "<removed>"
	}
	m := hmac.New(sha256.New, r.key)
	m.Write([]byte(r.salt + "\x00" + strings.TrimSpace(secret)))
	return "<removed:" + hex.EncodeToString(m.Sum(nil)[:4]) + ">"
}

// Redact returns a configuration without its secrets.
func (r redactor) Redact(name, s string) string {
	if name == "pfsense" || name == "opnsense" {
		s = r.xml(s)
	}
	var out []string
	var until func(string) bool // skipping a value of several lines
	var held []string
	inside := false
	flush := func(extra string) {
		held = append(held, extra)
		out[len(out)-1] += r.mark(strings.Join(held, "\n"))
		held, until = nil, nil
	}
	lines := strings.Split(strings.TrimRight(s, "\n"), "\n")
	for i := 0; i < len(lines); i++ {
		line := lines[i]
		if until != nil {
			if until(line) {
				flush(line)
			} else {
				held = append(held, line)
			}
			continue
		}
		if loc := begin.FindStringIndex(line); loc != nil {
			out = append(out, r.line(line[:loc[0]]))
			if end.MatchString(line[loc[1]:]) {
				flush(line[loc[0]:])
				continue
			}
			held = []string{line[loc[0]:]}
			until = end.MatchString
			continue
		}
		if len(out) > 0 && hexOnly(line) {
			out = append(out, " ")
			held, until = []string{line}, nil
			for i+1 < len(lines) && strings.TrimSpace(lines[i+1]) != "quit" && hexOnly(lines[i+1]) {
				i++
				held = append(held, lines[i])
			}
			flush("")
			continue
		}
		if t := strings.TrimSpace(line); t != "" && line[0] != ' ' && line[0] != '\t' && (line[0] == '/' || strings.HasPrefix(line, "config ")) {
			inside = section.MatchString(line)
		}
		if inside {
			if m := named.FindStringSubmatchIndex(line); m != nil {
				out = append(out, line[:m[2]]+r.mark(line[m[2]:]))
				continue
			}
		}
		clean, open := r.value(line)
		out = append(out, clean)
		if open != "" { // a quoted value that goes on in the next line
			held = []string{line}
			until = func(l string) bool { return strings.Contains(l, open) }
			out[len(out)-1] += " "
		}
	}
	if until != nil {
		flush("")
	}
	return strings.Join(out, "\n") + "\n"
}

func hexOnly(line string) bool {
	n := 0
	for _, c := range line {
		switch {
		case c >= '0' && c <= '9', c >= 'a' && c <= 'f', c >= 'A' && c <= 'F':
			n++
		case c != ' ' && c != '\t':
			return false
		}
	}
	return n >= 16
}

// value removes secrets from a line. open is the quote that a removed value began with and did not close.
func (r redactor) value(line string) (clean, open string) {
	at := len(line) + 1
	if !suspect(line) {
		return r.line(line), ""
	}
	if m := keyword.FindStringSubmatchIndex(line); m != nil {
		at = m[4]
	}
	for _, p := range places {
		if m := p.FindStringSubmatchIndex(line); m != nil && m[2] < at {
			at = m[2]
		}
	}
	if at > len(line) {
		return r.line(line), ""
	}
	v := line[at:]
	if strings.HasPrefix(v, "<removed") {
		return r.line(line[:at]) + v, ""
	}
	if q := quoted.FindStringSubmatch(v); q != nil && strings.Count(strings.ReplaceAll(v, `\`+q[1], ""), q[1])%2 == 1 {
		open = q[1]
	}
	if open != "" {
		return r.line(line[:at]), open
	}
	return r.line(line[:at]) + r.mark(v), ""
}

// suspect is a quick look for anything the patterns could be about, since most lines of a long configuration are not.
func suspect(line string) bool {
	l := strings.ToLower(line)
	for _, w := range []string{"pass", "secret", "psk", "communit", "private", "shared", "key", "credential", "token", "bearer", "auth", "pw",
		"md5", "sha", "hash", "seed", "otp", "pin", "salt", "cookie", "cert", "crt", "prv", "enc", "snmp", "com2sec", "ssh-", "ecdsa",
		"cipher", "ascii", "hexadec", "plain", "priv"} {
		if strings.Contains(l, w) {
			return true
		}
	}
	return false
}

// line removes what looks like a secret wherever it stands.
func (r redactor) line(s string) string {
	sub := func(p *regexp.Regexp, s string) string {
		var b strings.Builder
		last := 0
		for _, m := range p.FindAllStringSubmatchIndex(s, -1) {
			b.WriteString(s[last:m[2]])
			b.WriteString(r.mark(s[m[2]:m[3]]))
			last = m[3]
		}
		return b.String() + s[last:]
	}
	if strings.Contains(s, "://") {
		s = sub(userinfo, s)
	}
	if strings.ContainsAny(s, "?&") {
		s = sub(query, s)
	}
	if strings.Contains(s, "$") {
		s = hashed.ReplaceAllStringFunc(s, r.mark)
	}
	if len(s) < 24 {
		return s
	}
	s = hexBlob.ReplaceAllStringFunc(s, r.mark)
	return blob.ReplaceAllStringFunc(s, func(t string) string {
		if random(t) {
			return r.mark(t)
		}
		return t
	})
}

// random says whether a long word looks like a key rather than a name, a path or an address. Of random letters and
// digits, well over half follow one of another kind. Long names of interfaces come close to the limit, so they are known
// by their form. Other names that are taken for keys are marked like them, and still show when they change.
func random(s string) bool {
	if port.MatchString(s) {
		return false
	}
	switches, last := 0, 0
	for _, c := range s {
		kind := 0
		switch {
		case c >= 'A' && c <= 'Z':
			kind = 1
		case c >= 'a' && c <= 'z':
			kind = 2
		case c >= '0' && c <= '9':
			kind = 3
		}
		if kind != 0 {
			if last != 0 && kind != last {
				switches++
			}
			last = kind
		}
	}
	return switches*4 >= len(s)
}

// xml empties elements whose name suggests a secret.
func (r redactor) xml(s string) string {
	var b strings.Builder
	for {
		m := xmlTag.FindStringSubmatchIndex(s)
		if m == nil {
			b.WriteString(s)
			return b.String()
		}
		b.WriteString(s[:m[1]])
		name, closed := s[m[2]:m[3]], m[6] < m[7]
		s = s[m[1]:]
		if closed || !xmlName.MatchString(name) {
			continue
		}
		stop := strings.Index(s, "</"+name+">")
		if stop < 0 { // broken: nothing after this can be trusted
			b.WriteString(r.mark(s))
			return b.String()
		}
		if strings.TrimSpace(s[:stop]) != "" {
			b.WriteString(r.mark(s[:stop]))
		}
		b.WriteString("</" + name + ">")
		s = s[stop+len(name)+3:]
	}
}
