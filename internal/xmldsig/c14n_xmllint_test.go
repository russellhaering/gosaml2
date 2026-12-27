package xmldsig

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/russellhaering/gosaml2/v2/internal/testutil/require"
	"github.com/russellhaering/gosaml2/v2/internal/xmltree"
)

// TestCanonicalizationMatchesXMLLint compares canonical forms with libxml2, for
// documents whose attributes use prefixes declared on ancestors.
func TestCanonicalizationMatchesXMLLint(t *testing.T) {
	xmllint, err := exec.LookPath("xmllint")
	if err != nil {
		t.Skip("xmllint is not installed")
	}
	docs := map[string]string{
		"order by URI not prefix": `<r xmlns:z="urn:a" xmlns:b="urn:z" z:q="" b:q=""><c b:x="2" z:x="1" z:a="3"/></r>`,
		"xml attributes":          `<r xmlns:z="urn:a" xmlns:a="urn:zzz" z:q="" a:q=""><c z:x="1" xml:lang="en" a:x="2" xml:space="preserve" plain=""/></r>`,
		"same URI two prefixes":   `<r xmlns:p="urn:x" xmlns:a="urn:x" p:q="" a:r=""><c p:a="1" a:b="2" p:c="3"/></r>`,
		"redeclared":              `<r xmlns:p="urn:z" xmlns:a="urn:m" p:q="" a:q=""><c xmlns:p="urn:a" p:x="1" a:x="2"><d a:x="1" p:x="2"/></c><d a:x="1" p:x="2"/></r>`,
		"default namespace":       `<r xmlns="urn:d" xmlns:p="urn:a"><c xmlns="" p:x="1"><d xmlns="urn:d" y=""/></c></r>`,
	}
	for name, doc := range docs {
		file := filepath.Join(t.TempDir(), "in.xml")
		require.NoError(t, os.WriteFile(file, []byte(doc), 0o600))
		for flag, c := range map[string]Canonicalizer{
			"--c14n":     MakeC14N10WithCommentsCanonicalizer(),
			"--c14n11":   MakeC14N11WithCommentsCanonicalizer(),
			"--exc-c14n": MakeC14N10ExclusiveWithCommentsCanonicalizerWithPrefixList(""),
		} {
			t.Run(name+flag, func(t *testing.T) {
				var want bytes.Buffer
				cmd := exec.Command(xmllint, flag, file)
				cmd.Stdout = &want
				require.NoError(t, cmd.Run())
				parsed, err := xmltree.Parse([]byte(doc))
				require.NoError(t, err)
				got, err := c.Canonicalize(parsed.Root())
				require.NoError(t, err)
				require.Equal(t, want.String(), string(got))
			})
		}
	}
}
