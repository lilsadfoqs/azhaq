package webextract

import (
	"math"
	"math/rand"
	"sort"
	"strings"
	"testing"
)

// split is one way n characters can fall among the symbols of an alphabet
// (a partition of n): its entropy, and the chance that a uniformly random
// string of n characters falls that way.
type split struct{ h, p float64 }

// splitsOf lists every split of n characters over a symbols, least random
// first. It is exact: no sampling.
func splitsOf(n, a int) []split {
	lg := func(x int) float64 { v, _ := math.Lgamma(float64(x) + 1); return v }
	var out []split
	var parts []int
	var walk func(left, max int)
	walk = func(left, max int) {
		if left > 0 {
			for c := min(left, max); c >= 1; c-- {
				parts = append(parts, c)
				walk(left-c, c)
				parts = parts[:len(parts)-1]
			}
			return
		}
		k := len(parts)
		if k > a {
			return
		}
		// n!/prod(c!) orderings of the characters, times the ways to give
		// the counts to symbols: a!/((a-k)! prod(multiplicity!)).
		lp := lg(n) + lg(a) - lg(a-k) - float64(n)*math.Log(float64(a))
		var h float64
		for i, c := range parts {
			lp -= lg(c)
			f := float64(c) / float64(n)
			h -= f * math.Log2(f)
			if i == 0 || parts[i-1] != c {
				m := 0
				for _, d := range parts {
					if d == c {
						m++
					}
				}
				lp -= lg(m)
			}
		}
		out = append(out, split{h, math.Exp(lp)})
	}
	walk(n, n)
	sort.Slice(out, func(i, j int) bool { return out[i].h < out[j].h })
	return out
}

// exactFloor is the least entropy such that at most 0.1% of random strings
// fall under it.
func exactFloor(n, a int) float64 {
	var below float64
	for _, s := range splitsOf(n, a) {
		if below+s.p > 0.001+1e-12 {
			return s.h
		}
		below += s.p
	}
	return math.Log2(float64(n))
}

// exactBelow is the share of random strings of n characters over a symbols
// with entropy under floor.
func exactBelow(n, a int, floor float64) float64 {
	var below float64
	for _, s := range splitsOf(n, a) {
		if s.h < floor {
			below += s.p
		}
	}
	return below
}

func roundDown(f float64) float64 { return math.Floor(f*1000) / 1000 }

// The floor of each alphabet and length is computed here, not typed: the
// table in secrets.go must hold it (rounded down to 0.001, and never above
// MinSecretEntropy), for every length from MinSecretLen to 45, which is past
// where hex reaches 3.2; it keeps at least 99.9% of random values (exactly,
// and in a simulation with a fixed generator, within sampling error) and is not lower than needed.
func TestEntropyFloorsKeepRandomValues(t *testing.T) {
	const alnum = 62
	for n := MinSecretLen; n <= 45; n++ {
		hexV := strings.Repeat("a", n)         // hex
		b64V := strings.Repeat("a", n-1) + "G" // letters and digits: base64's characters
		if valueAlphabet(hexV) != alphaHex || valueAlphabet(b64V) != alphaBase64 {
			t.Fatal("alphabets of the probes")
		}
		want := math.Min(MinSecretEntropy, roundDown(exactFloor(n, 16)))
		if got := entropyFloor(hexV); got != want {
			t.Errorf("hex, %d characters: floor %v, computed %v", n, got, want)
		}
		if got := entropyFloor(hexV); exactBelow(n, 16, got) > 0.001 {
			t.Errorf("hex, %d characters: floor %v leaves out %.4f%% of random values", n, got, 100*exactBelow(n, 16, got))
		}
		// The 62 letters and digits give lower entropies than the 64 characters
		// of base64 (+ / or - _): the floor is the lower of the two, so it keeps
		// 99.9% of both.
		want = math.Min(MinSecretEntropy, roundDown(math.Min(exactFloor(n, alnum), exactFloor(n, 64))))
		got := entropyFloor(b64V)
		if got != want {
			t.Errorf("base64, %d characters: floor %v, computed %v", n, got, want)
		}
		for _, a := range []int{alnum, 64} {
			if b := exactBelow(n, a, got); b > 0.001 {
				t.Errorf("base64 over %d symbols, %d characters: floor %v leaves out %.4f%%", a, n, got, 100*b)
			}
		}
	}

	rng := rand.New(rand.NewSource(1007))
	for _, c := range []struct {
		name, alphabet string
	}{{"hex", hexLower}, {"letters and digits", b64}, {"base64", b64 + "+/"}, {"base64url", b64 + "-_"}} {
		for _, n := range []int{10, 12, 16, 20, 24, 32, 40} {
			const trials = 100000
			pass := 0
			for i := 0; i < trials; i++ {
				b := make([]byte, n)
				for j := range b {
					b[j] = c.alphabet[rng.Intn(len(c.alphabet))]
				}
				v := string(b)
				if entropy(v) >= entropyFloor(v) {
					pass++
				}
			}
			// The exact check above is 99.9% flat; a sample of this size reads
			// within 4 standard errors (0.01%) of the truth.
			if rate := float64(pass) / trials; rate < 0.999-4*math.Sqrt(0.001*0.999/trials) {
				t.Errorf("%s, %d characters: %.3f%% of %d random values pass, want 99.9%% within 4 standard errors", c.name, n, 100*rate, trials)
			}
		}
	}
}

// What the floors change for letters and digits (10 to 20 characters): the
// share of random values under the old single floor, and under the table.
func TestEntropyFloorsOnLettersAndDigits(t *testing.T) {
	for n := MinSecretLen; n <= 20; n++ {
		v := strings.Repeat("a", n-1) + "G"
		t.Logf("%d letters and digits: %.2f%% under %v, %.3f%% under %v", n,
			100*exactBelow(n, 62, MinSecretEntropy), MinSecretEntropy, 100*exactBelow(n, 62, entropyFloor(v)), entropyFloor(v))
	}
}
