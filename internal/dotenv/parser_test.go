package dotenv

import (
	"strings"
	"testing"
)

func TestLiteral(t *testing.T) {
	m, e := Parse(strings.NewReader("# synthetic\nTOKEN=synthetic-only\nEMPTY=\n"))
	if e != nil || m["TOKEN"] != "synthetic-only" || m["EMPTY"] != "" {
		t.Fatal("literal parsing failed")
	}
}
func TestReject(t *testing.T) {
	for _, s := range []string{"A=x\nA=y", "export A=x", "A=$HOME", "A='value'", "A=back\\slash", "A=x\x00", "A=x\r\n", "broken", "", "#bad\x00\nA=x", "#bad\r\nA=x", "#\xff\nA=x"} {
		if _, e := Parse(strings.NewReader(s)); e == nil {
			t.Fatal("unsafe record accepted")
		}
	}
}
func FuzzParse(f *testing.F) {
	f.Add("TOKEN=synthetic")
	f.Fuzz(func(t *testing.T, s string) {
		m, e := Parse(strings.NewReader(s))
		if e == nil {
			for k := range m {
				if !name.MatchString(k) {
					t.Fatal("invalid name")
				}
			}
		}
	})
}
