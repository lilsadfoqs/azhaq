package brutecol

import (
	"bytes"
	"compress/gzip"
	_ "embed"
	"io"
	"slices"
	"strings"
	"sync"
)

//go:embed words/subdomains-top1million-110000.txt.gz
var builtinWords []byte

var builtin = sync.OnceValue(func() []string {
	zr, err := gzip.NewReader(bytes.NewReader(builtinWords))
	if err != nil {
		panic("brutecol: the built-in word list: " + err.Error())
	}
	raw, err := io.ReadAll(zr)
	if err != nil {
		panic("brutecol: the built-in word list: " + err.Error())
	}
	return strings.Fields(string(raw))
})

// DefaultWords are the words `run` guesses names from unless -dns-brute names
// a file or says none: SecLists' subdomains-top1million-110000 (MIT), the list
// a brute-force step is usually given, most common first. Its first 5,000
// lines are the list shipped before. See words/NOTICE.
func DefaultWords() []string {
	return slices.Clone(builtin())
}
