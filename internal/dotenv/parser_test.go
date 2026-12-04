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
func TestLegacyReject(t *testing.T) {
	for _, s := range []string{"A=x\nA=y", "export A=x", "A=$HOME", "A='value'", "A=back\\slash", "A=x\x00", "A=x\r\n", "broken", "", "#bad\x00\nA=x", "#bad\r\nA=x", "#\xff\nA=x"} {
		if _, e := ParseLegacy(strings.NewReader(s)); e == nil {
			t.Fatal("unsafe record accepted")
		}
	}
}

func TestCommonSyntaxAndLiteralEvaluation(t *testing.T) {
	input := "\ufeff # comment\r\nexport TOKEN = \"synthetic value # literal\" # note\r\nEMPTY=\r\nPATH_VALUE=C:\\synthetic\\folder\r\nSINGLE='literal $HOME `command`'\r\nDOUBLE=\"line1\\nline2\\r\\t\\\"\\\\\"\r\nMULTI='first\r\nsecond'\r\nURL=https://example.test/#fragment # comment\r\n"
	m, e := Parse(strings.NewReader(input))
	if e != nil {
		t.Fatal(e)
	}
	want := map[string]string{"TOKEN": "synthetic value # literal", "EMPTY": "", "PATH_VALUE": `C:\synthetic\folder`, "SINGLE": "literal $HOME `command`", "DOUBLE": "line1\nline2\r\t\"\\", "MULTI": "first\nsecond", "URL": "https://example.test/#fragment"}
	if len(m) != len(want) {
		t.Fatal("wrong name count")
	}
	for k, v := range want {
		if m[k] != v {
			t.Fatalf("wrong parsed value for synthetic key %s", k)
		}
	}
}

func TestCommonRefusesAmbiguousOrUnsafeInput(t *testing.T) {
	for _, input := range []string{"A=x\na=y", "A=x\nA=y", "A=\"unterminated", "A='unterminated", "A=\"x\"tail", "A=\"bad\\q\"", "A=x\rB=y", "A=x\x00", "#\xff\nA=x", "export 2A=x", "# only comment", "A=\"" + strings.Repeat("x", 65537) + "\""} {
		if _, e := Parse(strings.NewReader(input)); e == nil {
			t.Fatal("ambiguous input accepted")
		}
	}
}

func TestLegacyTrailingWhitespaceRetained(t *testing.T) {
	m, e := ParseLegacy(strings.NewReader("A=synthetic  \n"))
	if e != nil || m["A"] != "synthetic  " {
		t.Fatal("legacy semantics changed")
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
