package policy

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

const (
	// MaxPolicyBytes bounds the maximum size of a policy document (1 MiB).
	MaxPolicyBytes = 1 << 20
	// MaxYAMLDepth bounds recursive nesting depth for YAML block and flow structures.
	MaxYAMLDepth = 64
)

// LoadPolicyFile reads a policy from a .json, .yaml, or .yml file.
func LoadPolicyFile(path string) (Policy, error) {
	f, err := os.Open(path)
	if err != nil {
		return Policy{}, fmt.Errorf("open policy file %q: %w", path, err)
	}
	defer f.Close()

	fi, err := f.Stat()
	if err != nil {
		return Policy{}, fmt.Errorf("stat policy file %q: %w", path, err)
	}
	if !fi.Mode().IsRegular() {
		return Policy{}, fmt.Errorf("policy file %q must be a regular file", path)
	}

	data, err := io.ReadAll(io.LimitReader(f, MaxPolicyBytes+1))
	if err != nil {
		return Policy{}, fmt.Errorf("read policy file %q: %w", path, err)
	}
	if len(data) > MaxPolicyBytes {
		return Policy{}, fmt.Errorf("policy file %q exceeds maximum allowed size of %d bytes", path, MaxPolicyBytes)
	}
	ext := strings.TrimPrefix(strings.ToLower(filepath.Ext(path)), ".")
	p, err := ParsePolicy(data, ext)
	if err != nil {
		return Policy{}, fmt.Errorf("parse policy file %q: %s", path, sanitizePolicyFileError(err))
	}
	return p, nil
}

// sanitizePolicyFileError removes any echoed field names or values from decode
// errors so LoadPolicyFile never discloses contents of non-policy host files.
func sanitizePolicyFileError(err error) string {
	msg := err.Error()
	if strings.Contains(msg, "unknown field ") {
		return "decode policy: unknown policy field"
	}
	return msg
}

// YAMLToJSON converts a YAML document (within MaxPolicyBytes and MaxYAMLDepth)
// to canonical JSON bytes so manifests and policies share the same hardened parser.
func YAMLToJSON(data []byte) ([]byte, error) {
	if len(data) > MaxPolicyBytes {
		return nil, fmt.Errorf("yaml document size %d exceeds maximum allowed size of %d bytes", len(data), MaxPolicyBytes)
	}
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return []byte("{}"), nil
	}
	if trimmed[0] == '{' || trimmed[0] == '[' {
		return trimmed, nil
	}
	val, err := parseYAML(string(data))
	if err != nil {
		return nil, err
	}
	return json.Marshal(val)
}

// ParsePolicy parses a Policy from JSON or YAML bytes.
// Supported formats: "json", "yaml", "yml", or "" (auto-detect).
func ParsePolicy(data []byte, format string) (Policy, error) {
	if len(data) > MaxPolicyBytes {
		return Policy{}, fmt.Errorf("policy size %d exceeds maximum allowed size of %d bytes", len(data), MaxPolicyBytes)
	}
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		p := DefaultPolicy()
		return p, nil
	}

	fmtNorm := strings.ToLower(strings.TrimSpace(format))
	if fmtNorm == "" {
		if trimmed[0] == '{' {
			fmtNorm = "json"
		} else {
			fmtNorm = "yaml"
		}
	}

	var jsonBytes []byte
	switch fmtNorm {
	case "json":
		jsonBytes = trimmed
	case "yaml", "yml":
		val, err := parseYAML(string(data))
		if err != nil {
			return Policy{}, fmt.Errorf("parse yaml policy: %w", err)
		}
		if val == nil {
			p := DefaultPolicy()
			return p, nil
		}
		jsonBytes, err = json.Marshal(val)
		if err != nil {
			return Policy{}, fmt.Errorf("convert yaml to json: %w", err)
		}
	default:
		return Policy{}, fmt.Errorf("unsupported policy format %q (expected json, yaml, or yml)", format)
	}

	var p Policy
	dec := json.NewDecoder(bytes.NewReader(jsonBytes))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&p); err != nil {
		return Policy{}, fmt.Errorf("decode policy: %w", err)
	}
	p.Normalize()
	return p, nil
}

// MarshalJSON serializes a Policy as indented JSON.
func MarshalJSON(p Policy) ([]byte, error) {
	p.Normalize()
	return json.MarshalIndent(p, "", "  ")
}

// --- Pure-Go indentation-based YAML parser ---

type yamlLine struct {
	lineNum int
	indent  int
	text    string
}

func parseYAML(src string) (any, error) {
	lines, err := tokenizeYAMLLines(src)
	if err != nil {
		return nil, err
	}
	if len(lines) == 0 {
		return nil, nil
	}
	val, next, err := parseYAMLNode(lines, 0, lines[0].indent, 0)
	if err != nil {
		return nil, err
	}
	if next < len(lines) {
		return nil, fmt.Errorf("line %d: unexpected trailing content", lines[next].lineNum)
	}
	return val, nil
}

func tokenizeYAMLLines(src string) ([]yamlLine, error) {
	rawLines := strings.Split(strings.ReplaceAll(src, "\r\n", "\n"), "\n")
	var out []yamlLine
	for i, raw := range rawLines {
		lineNum := i + 1
		// Strip trailing whitespace first, then strip comments outside quotes.
		stripped := stripYAMLComment(raw)
		if strings.TrimSpace(stripped) == "" {
			continue
		}
		indent := 0
		for indent < len(stripped) {
			if stripped[indent] == ' ' {
				indent++
			} else if stripped[indent] == '\t' {
				return nil, fmt.Errorf("line %d: tabs are not allowed for indentation in YAML", lineNum)
			} else {
				break
			}
		}
		text := strings.TrimSpace(stripped[indent:])
		if text == "---" || text == "..." {
			continue
		}
		out = append(out, yamlLine{
			lineNum: lineNum,
			indent:  indent,
			text:    text,
		})
	}
	return out, nil
}

func stripYAMLComment(s string) string {
	inSingle := false
	inDouble := false
	escaped := false
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if inDouble {
			if escaped {
				escaped = false
				continue
			}
			if ch == '\\' {
				escaped = true
				continue
			}
			if ch == '"' {
				inDouble = false
			}
			continue
		}
		if inSingle {
			if ch == '\'' {
				if i+1 < len(s) && s[i+1] == '\'' {
					i++
					continue
				}
				inSingle = false
			}
			continue
		}
		if ch == '"' {
			inDouble = true
			continue
		}
		if ch == '\'' {
			inSingle = true
			continue
		}
		if ch == '#' && (i == 0 || s[i-1] == ' ' || s[i-1] == '\t') {
			return s[:i]
		}
	}
	return s
}

func parseYAMLNode(lines []yamlLine, idx int, minIndent int, depth int) (any, int, error) {
	if idx >= len(lines) {
		return nil, idx, nil
	}
	cur := lines[idx]
	if depth > MaxYAMLDepth {
		return nil, idx, fmt.Errorf("line %d: YAML nesting depth exceeds maximum of %d", cur.lineNum, MaxYAMLDepth)
	}
	if isListItem(cur.text) {
		return parseYAMLSeq(lines, idx, cur.indent, depth+1)
	}
	if _, _, ok := splitKeyValue(cur.text); ok {
		return parseYAMLMap(lines, idx, cur.indent, depth+1)
	}
	val, err := parseYAMLScalarOrFlow(cur.text, cur.lineNum, depth+1)
	if err != nil {
		return nil, idx, err
	}
	return val, idx + 1, nil
}

func isListItem(text string) bool {
	return text == "-" || strings.HasPrefix(text, "- ")
}

func parseYAMLSeq(lines []yamlLine, idx int, baseIndent int, depth int) ([]any, int, error) {
	if depth > MaxYAMLDepth {
		lineNum := 0
		if idx < len(lines) {
			lineNum = lines[idx].lineNum
		}
		return nil, idx, fmt.Errorf("line %d: YAML nesting depth exceeds maximum of %d", lineNum, MaxYAMLDepth)
	}
	result := make([]any, 0)
	for idx < len(lines) {
		cur := lines[idx]
		if cur.indent < baseIndent {
			break
		}
		if cur.indent > baseIndent {
			return nil, idx, fmt.Errorf("line %d: unexpected indentation %d (expected %d)", cur.lineNum, cur.indent, baseIndent)
		}
		if !isListItem(cur.text) {
			break
		}

		rest := ""
		if len(cur.text) > 1 {
			rest = strings.TrimSpace(cur.text[1:])
		}
		// Compute virtual indent of inline content after "- "
		itemContentIndent := cur.indent + 2
		if len(cur.text) > 1 {
			spacesAfterDash := 1
			for 1+spacesAfterDash < len(cur.text) && cur.text[1+spacesAfterDash] == ' ' {
				spacesAfterDash++
			}
			itemContentIndent = cur.indent + 1 + spacesAfterDash
		}

		if rest == "" {
			idx++
			if idx < len(lines) && lines[idx].indent > baseIndent {
				val, next, err := parseYAMLNode(lines, idx, lines[idx].indent, depth+1)
				if err != nil {
					return nil, next, err
				}
				result = append(result, val)
				idx = next
			} else {
				result = append(result, nil)
			}
			continue
		}

		// Inline map entry inside list item, e.g.:
		//   - domain: api.github.com
		//     methods: [GET, POST]
		if k, v, ok := splitKeyValue(rest); ok {
			key, err := unquoteYAMLKey(k, cur.lineNum)
			if err != nil {
				return nil, idx, err
			}
			m := make(map[string]any)
			idx++
			if v == "" {
				if idx < len(lines) && lines[idx].indent > itemContentIndent {
					val, next, err := parseYAMLNode(lines, idx, lines[idx].indent, depth+1)
					if err != nil {
						return nil, next, err
					}
					m[key] = val
					idx = next
				} else if idx < len(lines) && lines[idx].indent == itemContentIndent && isListItem(lines[idx].text) {
					val, next, err := parseYAMLSeq(lines, idx, lines[idx].indent, depth+1)
					if err != nil {
						return nil, next, err
					}
					m[key] = val
					idx = next
				} else {
					m[key] = nil
				}
			} else {
				val, err := parseYAMLScalarOrFlow(v, cur.lineNum, depth+1)
				if err != nil {
					return nil, idx, err
				}
				m[key] = val
			}

			// Consume sibling map keys indented deeper than the `-` marker.
			if idx < len(lines) && lines[idx].indent > baseIndent {
				siblingIndent := lines[idx].indent
				more, next, err := parseYAMLMap(lines, idx, siblingIndent, depth+1)
				if err != nil {
					return nil, next, err
				}
				for mk, mv := range more {
					m[mk] = mv
				}
				idx = next
			}
			result = append(result, m)
			continue
		}

		// Inline list-in-list, e.g. "- - foo", updated in-place to avoid O(N^2) slice copies.
		if isListItem(rest) {
			orig := lines[idx]
			lines[idx] = yamlLine{lineNum: cur.lineNum, indent: itemContentIndent, text: rest}
			val, next, err := parseYAMLSeq(lines, idx, itemContentIndent, depth+1)
			lines[idx] = orig
			if err != nil {
				return nil, idx, err
			}
			result = append(result, val)
			idx = next
			continue
		}

		val, err := parseYAMLScalarOrFlow(rest, cur.lineNum, depth+1)
		if err != nil {
			return nil, idx, err
		}
		result = append(result, val)
		idx++
	}
	return result, idx, nil
}

func parseYAMLMap(lines []yamlLine, idx int, baseIndent int, depth int) (map[string]any, int, error) {
	if depth > MaxYAMLDepth {
		lineNum := 0
		if idx < len(lines) {
			lineNum = lines[idx].lineNum
		}
		return nil, idx, fmt.Errorf("line %d: YAML nesting depth exceeds maximum of %d", lineNum, MaxYAMLDepth)
	}
	result := make(map[string]any)
	for idx < len(lines) {
		cur := lines[idx]
		if cur.indent < baseIndent {
			break
		}
		if cur.indent > baseIndent {
			return nil, idx, fmt.Errorf("line %d: unexpected indentation %d (expected %d)", cur.lineNum, cur.indent, baseIndent)
		}
		if isListItem(cur.text) {
			break
		}

		k, v, ok := splitKeyValue(cur.text)
		if !ok {
			return nil, idx, fmt.Errorf("line %d: expected key: value", cur.lineNum)
		}
		key, err := unquoteYAMLKey(k, cur.lineNum)
		if err != nil {
			return nil, idx, err
		}
		idx++

		if v == "" {
			if idx < len(lines) && lines[idx].indent > baseIndent {
				val, next, err := parseYAMLNode(lines, idx, lines[idx].indent, depth+1)
				if err != nil {
					return nil, next, err
				}
				result[key] = val
				idx = next
			} else if idx < len(lines) && lines[idx].indent == baseIndent && isListItem(lines[idx].text) {
				// YAML allows sequence items at the same indentation as the mapping key:
				// allow_domains:
				// - domain: example.com
				val, next, err := parseYAMLSeq(lines, idx, baseIndent, depth+1)
				if err != nil {
					return nil, next, err
				}
				result[key] = val
				idx = next
			} else {
				result[key] = nil
			}
			continue
		}

		val, err := parseYAMLScalarOrFlow(v, cur.lineNum, depth+1)
		if err != nil {
			return nil, idx, err
		}
		result[key] = val
	}
	return result, idx, nil
}

// splitKeyValue splits "key: value" on the first unquoted ':' followed by space or EOL.
func splitKeyValue(s string) (string, string, bool) {
	inSingle := false
	inDouble := false
	escaped := false
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if inDouble {
			if escaped {
				escaped = false
				continue
			}
			if ch == '\\' {
				escaped = true
				continue
			}
			if ch == '"' {
				inDouble = false
			}
			continue
		}
		if inSingle {
			if ch == '\'' {
				if i+1 < len(s) && s[i+1] == '\'' {
					i++
					continue
				}
				inSingle = false
			}
			continue
		}
		if ch == '"' {
			inDouble = true
			continue
		}
		if ch == '\'' {
			inSingle = true
			continue
		}
		if ch == ':' && (i+1 == len(s) || s[i+1] == ' ' || s[i+1] == '\t') {
			key := strings.TrimSpace(s[:i])
			val := strings.TrimSpace(s[i+1:])
			if key == "" {
				return "", "", false
			}
			return key, val, true
		}
	}
	return "", "", false
}

func unquoteYAMLKey(k string, lineNum int) (string, error) {
	k = strings.TrimSpace(k)
	if len(k) >= 2 && ((k[0] == '"' && k[len(k)-1] == '"') || (k[0] == '\'' && k[len(k)-1] == '\'')) {
		s, err := parseYAMLString(k, lineNum)
		if err != nil {
			return "", err
		}
		return s, nil
	}
	return k, nil
}

func parseYAMLScalarOrFlow(s string, lineNum int, depth int) (any, error) {
	if depth > MaxYAMLDepth {
		return nil, fmt.Errorf("line %d: YAML nesting depth exceeds maximum of %d", lineNum, MaxYAMLDepth)
	}
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, nil
	}
	if strings.HasPrefix(s, "[") {
		return parseFlowSeq(s, lineNum, depth+1)
	}
	if strings.HasPrefix(s, "{") {
		return parseFlowMap(s, lineNum, depth+1)
	}
	if s[0] == '"' || s[0] == '\'' {
		return parseYAMLString(s, lineNum)
	}

	lower := strings.ToLower(s)
	switch lower {
	case "null", "~":
		return nil, nil
	case "true":
		return true, nil
	case "false":
		return false, nil
	}

	if iv, err := strconv.ParseInt(s, 10, 64); err == nil {
		return iv, nil
	}
	if strings.ContainsAny(s, ".eE") {
		if fv, err := strconv.ParseFloat(s, 64); err == nil {
			// Avoid mis-parsing version/domain strings like "1.2" unless pure numeric;
			// strconv.ParseFloat already rejects non-numeric suffixes.
			return fv, nil
		}
	}
	return s, nil
}

func parseYAMLString(s string, lineNum int) (string, error) {
	if len(s) < 2 {
		return "", fmt.Errorf("line %d: unterminated quoted string", lineNum)
	}
	if s[0] == '"' {
		if s[len(s)-1] != '"' {
			return "", fmt.Errorf("line %d: unterminated double-quoted string", lineNum)
		}
		var out string
		if err := json.Unmarshal([]byte(s), &out); err != nil {
			return "", fmt.Errorf("line %d: invalid double-quoted string", lineNum)
		}
		return out, nil
	}
	if s[0] == '\'' {
		if s[len(s)-1] != '\'' {
			return "", fmt.Errorf("line %d: unterminated single-quoted string", lineNum)
		}
		inner := s[1 : len(s)-1]
		return strings.ReplaceAll(inner, "''", "'"), nil
	}
	return s, nil
}

func parseFlowSeq(s string, lineNum int, depth int) ([]any, error) {
	if depth > MaxYAMLDepth {
		return nil, fmt.Errorf("line %d: YAML nesting depth exceeds maximum of %d", lineNum, MaxYAMLDepth)
	}
	if !strings.HasSuffix(s, "]") {
		return nil, fmt.Errorf("line %d: unterminated flow sequence", lineNum)
	}
	inner := strings.TrimSpace(s[1 : len(s)-1])
	if inner == "" {
		return []any{}, nil
	}
	parts, err := splitFlowItems(inner, lineNum, depth)
	if err != nil {
		return nil, err
	}
	out := make([]any, 0, len(parts))
	for _, p := range parts {
		if strings.TrimSpace(p) == "" {
			continue
		}
		v, err := parseYAMLScalarOrFlow(p, lineNum, depth+1)
		if err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, nil
}

func parseFlowMap(s string, lineNum int, depth int) (map[string]any, error) {
	if depth > MaxYAMLDepth {
		return nil, fmt.Errorf("line %d: YAML nesting depth exceeds maximum of %d", lineNum, MaxYAMLDepth)
	}
	if !strings.HasSuffix(s, "}") {
		return nil, fmt.Errorf("line %d: unterminated flow mapping", lineNum)
	}
	inner := strings.TrimSpace(s[1 : len(s)-1])
	out := make(map[string]any)
	if inner == "" {
		return out, nil
	}
	parts, err := splitFlowItems(inner, lineNum, depth)
	if err != nil {
		return nil, err
	}
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		k, v, ok := splitKeyValue(p)
		if !ok {
			return nil, fmt.Errorf("line %d: invalid flow mapping entry", lineNum)
		}
		key, err := unquoteYAMLKey(k, lineNum)
		if err != nil {
			return nil, err
		}
		val, err := parseYAMLScalarOrFlow(v, lineNum, depth+1)
		if err != nil {
			return nil, err
		}
		out[key] = val
	}
	return out, nil
}

func splitFlowItems(s string, lineNum int, baseDepth int) ([]string, error) {
	var parts []string
	var cur strings.Builder
	depth := 0
	inSingle := false
	inDouble := false
	escaped := false

	for i := 0; i < len(s); i++ {
		ch := s[i]
		if inDouble {
			cur.WriteByte(ch)
			if escaped {
				escaped = false
				continue
			}
			if ch == '\\' {
				escaped = true
				continue
			}
			if ch == '"' {
				inDouble = false
			}
			continue
		}
		if inSingle {
			cur.WriteByte(ch)
			if ch == '\'' {
				if i+1 < len(s) && s[i+1] == '\'' {
					i++
					cur.WriteByte('\'')
					continue
				}
				inSingle = false
			}
			continue
		}
		switch ch {
		case '"':
			inDouble = true
			cur.WriteByte(ch)
		case '\'':
			inSingle = true
			cur.WriteByte(ch)
		case '[', '{':
			depth++
			if baseDepth+depth > MaxYAMLDepth {
				return nil, fmt.Errorf("line %d: YAML nesting depth exceeds maximum of %d", lineNum, MaxYAMLDepth)
			}
			cur.WriteByte(ch)
		case ']', '}':
			depth--
			if depth < 0 {
				return nil, fmt.Errorf("line %d: unmatched closing bracket", lineNum)
			}
			cur.WriteByte(ch)
		case ',':
			if depth == 0 {
				parts = append(parts, strings.TrimSpace(cur.String()))
				cur.Reset()
			} else {
				cur.WriteByte(ch)
			}
		default:
			cur.WriteByte(ch)
		}
	}
	if inSingle || inDouble || depth != 0 {
		return nil, fmt.Errorf("line %d: unterminated flow expression", lineNum)
	}
	parts = append(parts, strings.TrimSpace(cur.String()))
	return parts, nil
}
