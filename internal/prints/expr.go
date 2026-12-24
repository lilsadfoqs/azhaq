package prints

import (
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"math/bits"
	"regexp"
	"strconv"
	"strings"
)

// The small language some of the data are written in: contains(tolower(body),
// "x") && status_code == 200.
type node struct {
	op   string // a function, an operator, "s" a string, "n" a number, "v" a name
	text string
	num  int
	args []node
	re   *regexp.Regexp
}

var reToken = regexp.MustCompile(`^\s*("(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*'|&&|\|\||[=!<>]=|[!<>(),+*]|-?\d+|[A-Za-z_]\w*)`)

type parser struct {
	rest, tok string
	err       error
}

func (p *parser) next() {
	p.tok = ""
	if m := reToken.FindStringSubmatch(p.rest); m != nil {
		p.tok, p.rest = m[1], p.rest[len(m[0]):]
	} else if strings.TrimSpace(p.rest) != "" {
		p.err = fmt.Errorf("cannot read %q", p.rest)
	}
}

func parseExpr(s string) (node, error) {
	p := &parser{rest: s}
	p.next()
	n := p.or()
	if p.err == nil && p.tok != "" {
		p.err = fmt.Errorf("%q is left", p.tok)
	}
	return n, p.err
}

func (p *parser) or() node {
	n := p.and()
	for p.tok == "||" {
		p.next()
		n = node{op: "||", args: []node{n, p.and()}}
	}
	return n
}

func (p *parser) and() node {
	n := p.compare()
	for p.tok == "&&" {
		p.next()
		n = node{op: "&&", args: []node{n, p.compare()}}
	}
	return n
}

func (p *parser) compare() node {
	n := p.sum("+")
	switch op := p.tok; op {
	case "==", "!=", "<", ">", "<=", ">=":
		p.next()
		n = node{op: op, args: []node{n, p.sum("+")}}
	}
	return n
}

func (p *parser) sum(op string) node {
	of := p.single
	if op == "+" {
		of = func() node { return p.sum("*") }
	}
	n := of()
	for p.tok == op {
		p.next()
		n = node{op: op, args: []node{n, of()}}
	}
	return n
}

func (p *parser) single() (n node) {
	t := p.tok
	p.next()
	switch {
	case t == "":
		p.err = fmt.Errorf("it ends early")
	case t == "!":
		return node{op: "!", args: []node{p.single()}}
	case t == "(":
		n = p.or()
		p.want(")")
	case t[0] == '"' || t[0] == '\'':
		n = node{op: "s", text: unquote(t)}
	case t[0] == '-' || t[0] >= '0' && t[0] <= '9':
		n = node{op: "n"}
		n.num, _ = strconv.Atoi(t)
	case p.tok == "(":
		p.next()
		n = node{op: t}
		for p.tok != ")" && p.err == nil {
			n.args = append(n.args, p.or())
			if p.tok != ")" {
				p.want(",")
			}
		}
		p.want(")")
		if t == "regex" && len(n.args) == 2 {
			if n.re, p.err = regexp.Compile(n.args[0].text); p.err != nil {
				return n
			}
		}
	default:
		n = node{op: "v", text: t}
	}
	return n
}

func (p *parser) want(t string) {
	if p.tok != t && p.err == nil {
		p.err = fmt.Errorf("%q where %q belongs", p.tok, t)
	}
	p.next()
}

func unquote(t string) string {
	if t[0] == '\'' {
		t = `"` + strings.ReplaceAll(strings.ReplaceAll(t[1:len(t)-1], `\'`, `'`), `"`, `\"`) + `"`
		t = strings.ReplaceAll(t, `\\"`, `\"`)
	}
	if s, err := strconv.Unquote(t); err == nil {
		return s
	}
	return t[1 : len(t)-1]
}

func truth(v any) bool { b, _ := v.(bool); return b }

func text(v any) string {
	if s, ok := v.(string); ok {
		return s
	}
	return fmt.Sprint(v)
}

func (n node) eval(a *Answer, head string) any {
	arg := func(i int) any {
		if i < len(n.args) {
			return n.args[i].eval(a, head)
		}
		return ""
	}
	switch n.op {
	case "s":
		return n.text
	case "n":
		return n.num
	case "v":
		switch n.text {
		case "true", "false":
			return n.text == "true"
		case "status_code":
			return a.Status
		case "title":
			return title(a.Body)
		}
		return part(n.text, a, head)
	case "&&":
		return truth(arg(0)) && truth(arg(1))
	case "||":
		return truth(arg(0)) || truth(arg(1))
	case "!":
		return !truth(arg(0))
	case "==":
		return text(arg(0)) == text(arg(1))
	case "!=":
		return text(arg(0)) != text(arg(1))
	case "+", "*": // of two texts, one after the other
		a, b := arg(0), arg(1)
		x, one := a.(int)
		y, two := b.(int)
		if n.op == "*" {
			return x * y
		} else if one && two {
			return x + y
		}
		return text(a) + text(b)
	case "<", ">", "<=", ">=":
		x, _ := strconv.Atoi(text(arg(0)))
		y, _ := strconv.Atoi(text(arg(1)))
		return n.op[0] == '<' && x < y || n.op[0] == '>' && x > y || len(n.op) == 2 && x == y
	case "contains":
		return strings.Contains(text(arg(0)), text(arg(1)))
	case "contains_any", "contains_all":
		s, hits := text(arg(0)), 0
		for i := 1; i < len(n.args); i++ {
			if strings.Contains(s, text(arg(i))) {
				hits++
			}
		}
		return hits > 0 && (n.op == "contains_any" || hits == len(n.args)-1)
	case "tolower", "to_lower":
		return strings.ToLower(text(arg(0)))
	case "toupper", "to_upper":
		return strings.ToUpper(text(arg(0)))
	case "trim_space":
		return strings.TrimSpace(text(arg(0)))
	case "len":
		return len(text(arg(0)))
	case "md5":
		h := md5.Sum([]byte(text(arg(0))))
		return hex.EncodeToString(h[:])
	case "base64":
		return base64.StdEncoding.EncodeToString([]byte(text(arg(0))))
	case "base64_py": // as Python's encodebytes: a new line after each 76
		var b strings.Builder
		for s := base64.StdEncoding.EncodeToString([]byte(text(arg(0)))); s != ""; s = s[min(76, len(s)):] {
			b.WriteString(s[:min(76, len(s))] + "\n")
		}
		return b.String()
	case "mmh3":
		return int(int32(murmur3([]byte(text(arg(0))))))
	case "compare_versions":
		var bounds []string
		for i := 1; i < len(n.args); i++ {
			bounds = append(bounds, text(arg(i)))
		}
		return within(text(arg(0)), bounds)
	case "starts_with", "startswith", "ends_with":
		s := text(arg(0))
		for i := 1; i < len(n.args); i++ {
			if n.op == "ends_with" && strings.HasSuffix(s, text(arg(i))) || n.op != "ends_with" && strings.HasPrefix(s, text(arg(i))) {
				return true
			}
		}
		return false
	case "to_number":
		x, _ := strconv.Atoi(strings.TrimSpace(text(arg(0))))
		return x
	case "to_string":
		return text(arg(0))
	case "concat":
		var b strings.Builder
		for i := range n.args {
			b.WriteString(text(arg(i)))
		}
		return b.String()
	case "trim":
		return strings.Trim(text(arg(0)), text(arg(1)))
	case "replace":
		return strings.ReplaceAll(text(arg(0)), text(arg(1)), text(arg(2)))
	case "base64_decode":
		b, _ := base64.StdEncoding.DecodeString(text(arg(0)))
		return string(b)
	case "hex_encode":
		return hex.EncodeToString([]byte(text(arg(0))))
	case "hex_decode":
		b, _ := hex.DecodeString(text(arg(0)))
		return string(b)
	case "sha1":
		h := sha1.Sum([]byte(text(arg(0))))
		return hex.EncodeToString(h[:])
	case "sha256":
		h := sha256.Sum256([]byte(text(arg(0))))
		return hex.EncodeToString(h[:])
	case "regex":
		return n.re != nil && n.re.MatchString(text(arg(1)))
	}
	return false
}

var reTitle = regexp.MustCompile(`(?is)<title[^>]*>(.*?)</title>`)

func title(b []byte) string {
	if m := reTitle.FindSubmatch(b); m != nil {
		return strings.TrimSpace(string(m[1]))
	}
	return ""
}

func murmur3(b []byte) uint32 {
	const c1, c2 = 0xcc9e2d51, 0x1b873593
	var h uint32
	n := len(b)
	for ; len(b) >= 4; b = b[4:] {
		k := uint32(b[0]) | uint32(b[1])<<8 | uint32(b[2])<<16 | uint32(b[3])<<24
		h ^= bits.RotateLeft32(k*c1, 15) * c2
		h = bits.RotateLeft32(h, 13)*5 + 0xe6546b64
	}
	var k uint32
	for i := len(b) - 1; i >= 0; i-- {
		k = k<<8 | uint32(b[i])
	}
	if len(b) > 0 {
		h ^= bits.RotateLeft32(k*c1, 15) * c2
	}
	h ^= uint32(n)
	h = (h ^ h>>16) * 0x85ebca6b
	h = (h ^ h>>13) * 0xc2b2ae35
	return h ^ h>>16
}
