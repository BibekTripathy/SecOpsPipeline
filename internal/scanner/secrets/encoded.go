package secrets

import "encoding/base64"

// Base64 detection exists because the cheapest way to get a credential past
// a pattern scanner is to encode it: `echo AKIA... | base64` is a one-liner,
// and Kubernetes secrets, CI variables and docker auth files are base64 by
// convention anyway.
//
// The cost is bounded by construction. Each line is walked once to find runs
// of base64 alphabet, and a run is decoded at most once, so the work is
// linear in the file size, and the decode buffer is reused. Only one level
// is unwrapped, and a blob wrapped across several lines (a 76-column PEM
// body) is not joined: a run must sit on one line.
const (
	// minEncodedRun is the shortest run worth decoding: 24 characters is
	// 18 bytes, below the 20 bytes of the shortest credential rule
	// (AWS access key id), so nothing detectable is missed.
	minEncodedRun = 24
	// maxEncodedRun caps one run. Longer runs are embedded images and
	// archives; a text secret that long is a whole config file, which the
	// cap still leaves room for.
	maxEncodedRun = 64 << 10
	// minTextRatio is the fraction of decoded bytes that must look like
	// text. Random bytes -- which is what almost every accidental run,
	// such as a long identifier, decodes to -- fail this by a wide margin.
	minTextRatio = 0.95
)

// b64Alphabet marks the bytes of both the standard (+/) and URL-safe (-_)
// alphabets. Padding is not part of a run: raw decoding does not need it.
var b64Alphabet = func() (t [256]bool) {
	for _, c := range "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/-_" {
		t[c] = true
	}
	return
}()

// encoded looks for base64 runs in a line and scans what they decode to.
func (m *matcher) encoded(line string, lineNo int) {
	for i := 0; i < len(line); {
		if !b64Alphabet[line[i]] {
			i++
			continue
		}
		j := i
		urlSafe := false
		for j < len(line) && b64Alphabet[line[j]] {
			if c := line[j]; c == '-' || c == '_' {
				urlSafe = true
			}
			j++
		}
		run := line[i:j]
		i = j
		if len(run) < minEncodedRun || len(run) > maxEncodedRun {
			continue
		}
		m.scanRun(run, urlSafe, lineNo)
	}
}

// scanRun decodes one run and, if the result is text, applies the rules to
// each of its lines.
func (m *matcher) scanRun(run string, urlSafe bool, lineNo int) {
	// A raw base64 length of 4n+1 is impossible; the last character is a
	// stray neighbour of the run, not data.
	if len(run)%4 == 1 {
		run = run[:len(run)-1]
	}

	enc := base64.RawStdEncoding
	if urlSafe {
		enc = base64.RawURLEncoding
	}
	need := enc.DecodedLen(len(run))
	if cap(m.decoded) < need {
		m.decoded = make([]byte, need)
	}
	m.src = append(m.src[:0], run...)
	n, err := enc.Decode(m.decoded[:need], m.src)
	if err != nil || !looksLikeText(m.decoded[:n]) {
		return
	}

	text := string(m.decoded[:n])
	for start := 0; start <= len(text); {
		end := start
		for end < len(text) && text[end] != '\n' {
			end++
		}
		m.line(text[start:end], lineNo, "base64")
		start = end + 1
	}
}

// looksLikeText reports whether nearly all of b is printable ASCII or
// whitespace.
func looksLikeText(b []byte) bool {
	if len(b) == 0 {
		return false
	}
	bad := 0
	for _, c := range b {
		if (c < 0x20 || c > 0x7e) && c != '\n' && c != '\r' && c != '\t' {
			bad++
		}
	}
	return float64(bad) <= float64(len(b))*(1-minTextRatio)
}
