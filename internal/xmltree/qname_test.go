package xmltree

import "testing"

func TestLocalNamesMustBeValid(t *testing.T) {
	for doc, ok := range map[string]bool{
		`<r xmlns:a="u"><a:b/></r>`:  true,
		`<r xmlns:a="u"><a:_0/></r>`: true,
		`<r xmlns:a="u"><a:0/></r>`:  false,
		`<r xmlns:0="u"/>`:           false,
		`<r xmlns:a="u" a:-x="1"/>`:  false,
		`<r xmlns:a="u"><a:.b/></r>`: false,
	} {
		if _, err := Parse([]byte(doc)); (err == nil) != ok {
			t.Errorf("%s: %v", doc, err)
		}
	}
}
