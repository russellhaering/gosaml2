package sp

import (
	"context"
	"strings"
	"testing"

	"github.com/russellhaering/gosaml2/v2/internal/testutil/require"
)

func TestNameIDQualifiersAndNameIDAttribute(t *testing.T) {
	sp, _ := securityTestSP(t)
	sp.RequestTracker = nil
	x := makeValidResponse(sp)
	x = strings.Replace(x, `<saml2:NameID Format=`, `<saml2:NameID NameQualifier="idp" SPNameQualifier="sp" Format=`, 1)
	x = strings.Replace(x, `</saml2:AttributeStatement>`, `<saml2:Attribute Name="eptid"><saml2:AttributeValue><saml2:NameID NameQualifier="q">opaque</saml2:NameID></saml2:AttributeValue></saml2:Attribute></saml2:AttributeStatement>`, 1)

	info, err := sp.RetrieveAssertionInfo(context.Background(), encodeResponse(signResponse(t, x, sp)))
	require.NoError(t, err)
	require.Equal(t, "opaque", info.Values.Get("eptid"))
	require.Equal(t, []string{"opaque"}, info.Values.GetAll("eptid"))
	require.Equal(t, "q", info.Values["eptid"].Values[0].NameID.NameQualifier)
	nameID := info.Assertions[0].Subject.NameID
	require.Equal(t, "idp", nameID.NameQualifier)
	require.Equal(t, "sp", nameID.SPNameQualifier)
}
