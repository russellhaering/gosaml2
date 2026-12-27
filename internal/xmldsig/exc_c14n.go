package xmldsig

import (
	"strings"

	xmltree "github.com/russellhaering/gosaml2/v2/internal/xmltree"
)

// TransformExcC14n transforms the passed element into xml-exc-c14n form.
func TransformExcC14n(el *xmltree.Element, inclusiveNamespacesPrefixList string, comments bool) error {
	prefixes := strings.Fields(inclusiveNamespacesPrefixList)
	prefixSet := make(map[string]struct{}, len(prefixes))

	for _, prefix := range prefixes {
		if prefix == "#default" {
			prefix = defaultPrefix
		}
		prefixSet[prefix] = struct{}{}
	}

	// Namespaces declared by el's ancestors are in scope, but have not been
	// output.
	scope, err := NSBuildParentContext(el)
	if err != nil {
		return err
	}
	err = transformExcC14n(scope, NewDefaultNSContext(), el, prefixSet, comments, true)
	if err != nil {
		return err
	}

	return nil
}

func transformExcC14n(ctx, declared NSContext, el *xmltree.Element, inclusiveNamespaces map[string]struct{}, comments, apex bool) error {
	if err := ctx.CheckLimit(); err != nil {
		return err
	}

	scope, err := ctx.SubContext(el)
	if err != nil {
		return err
	}

	visiblyUtilizedPrefixes := map[string]struct{}{
		el.Space: {},
	}

	// Prefixes in the PrefixList are output wherever they are in scope, even if
	// they are not used. Below the first element, the scope only changes where
	// something is declared, which the loop over the attributes handles.
	if apex {
		for prefix := range scope.prefixes {
			if _, ok := inclusiveNamespaces[prefix]; ok {
				visiblyUtilizedPrefixes[prefix] = struct{}{}
			}
		}
	}

	filteredAttrs := []xmltree.Attr{}

	// Filter out all namespace declarations
	for _, attr := range el.Attr {
		switch {
		case attr.Space == xmlnsPrefix:
			if _, ok := inclusiveNamespaces[attr.Key]; ok {
				visiblyUtilizedPrefixes[attr.Key] = struct{}{}
			}

		case attr.Space == defaultPrefix && attr.Key == xmlnsPrefix:
			if _, ok := inclusiveNamespaces[defaultPrefix]; ok {
				visiblyUtilizedPrefixes[defaultPrefix] = struct{}{}
			}

		default:
			if attr.Space != defaultPrefix {
				visiblyUtilizedPrefixes[attr.Space] = struct{}{}
			}

			filteredAttrs = append(filteredAttrs, attr)
		}
	}

	el.Attr = filteredAttrs

	// Declare all visibly utilized prefixes that are in-scope but haven't
	// been declared in the canonicalized form yet. These might have been
	// declared on this element but then filtered out above, or they might
	// have been declared on an ancestor (before canonicalization) which
	// didn't visibly utilize and thus had them removed.
	//
	// declared is copied lazily, on the first prefix this element actually
	// emits: copying it for every element would make the per-element cost
	// proportional to the number of ancestor declarations, which the
	// element-count limit does not bound.
	declaredCopied := false
	for prefix := range visiblyUtilizedPrefixes {
		// Skip redundant declarations - they have to already have the same
		// value.
		if declaredNamespace, ok := declared.prefixes[prefix]; ok {
			if value, ok := scope.prefixes[prefix]; ok && declaredNamespace == value {
				continue
			}
		}

		namespace, err := scope.LookupPrefix(prefix)
		if err != nil {
			return err
		}

		if !declaredCopied {
			declared = declared.Copy()
			declaredCopied = true
		}

		el.Attr = append(el.Attr, declared.declare(prefix, namespace))
	}

	sortAttrsInScope(el.Attr, func(prefix string) (string, bool) {
		uri, ok := scope.prefixes[prefix]
		return uri, ok
	})

	if !comments {
		c := 0
		for c < len(el.Child) {
			if _, ok := el.Child[c].(*xmltree.Comment); ok {
				el.RemoveChildAt(c)
			} else {
				c++
			}
		}
	}

	// Transform child elements
	for _, child := range el.ChildElements() {
		err := transformExcC14n(scope, declared, child, inclusiveNamespaces, comments, false)
		if err != nil {
			return err
		}
	}

	return nil
}
