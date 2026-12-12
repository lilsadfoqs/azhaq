package portscan

import (
	"encoding/binary"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// Every product name a reader sets from a string literal (an assignment to
// a Product field, a `product:` key) is in ProductNames, so a new reader
// cannot name a product the list lacks.
func TestProductNamesCoverTheReaders(t *testing.T) {
	notTest := func(fi fs.FileInfo) bool { return !strings.HasSuffix(fi.Name(), "_test.go") }
	pkgs, err := parser.ParseDir(token.NewFileSet(), ".", notTest, 0)
	if err != nil {
		t.Fatal(err)
	}
	lit := func(e ast.Expr) string {
		if b, ok := e.(*ast.BasicLit); ok && b.Kind == token.STRING {
			s, _ := strconv.Unquote(b.Value)
			return s
		}
		return ""
	}
	var found []string
	for _, pkg := range pkgs {
		for _, f := range pkg.Files {
			ast.Inspect(f, func(n ast.Node) bool {
				switch n := n.(type) {
				case *ast.AssignStmt:
					if len(n.Lhs) != len(n.Rhs) {
						return true
					}
					for i, l := range n.Lhs {
						if sel, ok := l.(*ast.SelectorExpr); ok && sel.Sel.Name == "Product" {
							found = append(found, lit(n.Rhs[i]))
						}
					}
				case *ast.KeyValueExpr:
					if id, ok := n.Key.(*ast.Ident); ok && id.Name == "product" {
						found = append(found, lit(n.Value))
					}
				}
				return true
			})
		}
	}
	names := ProductNames()
	n := 0
	for _, f := range found {
		if f == "" {
			continue
		}
		n++
		if !slices.Contains(names, f) {
			t.Errorf("a reader names %q, which ProductNames lacks", f)
		}
	}
	if n < 20 {
		t.Errorf("read %d product literals, the scan of the source found too few", n)
	}
}

// The tables ProductNames reads from are in it whole, and the names read out
// of a header come out of the readers that read them, from the recorded
// answers the other tests use.
func TestProductNamesHoldTheTablesAndTheHeaderNames(t *testing.T) {
	names := ProductNames()
	if !slices.IsSorted(names) || len(slices.Compact(slices.Clone(names))) != len(names) {
		t.Errorf("not sorted and unique: %v", names)
	}
	for _, g := range greetings {
		if !slices.Contains(names, g.product) {
			t.Errorf("greeting %q missing", g.product)
		}
	}
	for _, k := range sshKnown {
		if !slices.Contains(names, k.product) {
			t.Errorf("ssh %q missing", k.product)
		}
	}
	var sip Open
	sipRead([]byte("SIP/2.0 200 OK\r\nServer: Asterisk PBX 20.5.0\r\n\r\n"), &sip)
	ssdp, _ := parseSSDP([]byte("HTTP/1.1 200 OK\r\nSERVER: Linux/5.15 UPnP/1.1 MiniUPnPd/2.3.3\r\n\r\n"), nil)
	req := stunBinding()
	sw := "coturn-4.5.2 'dan Eider'"
	rep := append([]byte{0x01, 0x01, 0, 0}, req[4:20]...)
	rep = append(rep, 0x80, 0x22, 0, byte(len(sw)))
	rep = append(rep, sw...)
	for len(rep)%4 != 0 {
		rep = append(rep, 0)
	}
	binary.BigEndian.PutUint16(rep[2:], uint16(len(rep)-20))
	stun, _ := parseSTUN(rep, req)
	for _, got := range []string{sip.Product, ssdp.product, stun.product} {
		if !slices.Contains(headerProducts, got) {
			t.Errorf("a reader names %q from a header, headerProducts has %v", got, headerProducts)
		}
	}
	for _, h := range headerProducts {
		if !slices.Contains(names, h) {
			t.Errorf("header name %q missing", h)
		}
	}
}
