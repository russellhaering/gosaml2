package xmldsig

import (
	"errors"
	"fmt"

	xmltree "github.com/russellhaering/gosaml2/v2/internal/xmltree"
)

const (
	defaultPrefix = ""
	xmlnsPrefix   = "xmlns"
	xmlPrefix     = "xml"

	XMLNamespace   = "http://www.w3.org/XML/1998/namespace"
	XMLNSNamespace = "http://www.w3.org/2000/xmlns/"
)

// maxInScopeNamespaces bounds the number of distinct namespace prefixes that may
// be in scope at once. A scope is copied by every element that declares a
// namespace, so without a bound a deep chain of declarations followed by many
// such elements costs declarations*elements. Real SAML messages use about ten.
const maxInScopeNamespaces = 256

// maxInScopeNamespaceSize bounds the combined length in bytes of the prefixes
// and namespaces in scope, which canonicalization can repeat on every element.
const maxInScopeNamespaceSize = 16 * 1024

func NewDefaultNSContext() NSContext {
	defaultLimit := 1000
	return NSContext{
		prefixes: map[string]string{
			defaultPrefix: "",
			xmlPrefix:     XMLNamespace,
			xmlnsPrefix:   XMLNSNamespace,
		},
		limit: &defaultLimit,
	}
}

var (
	EmptyNSContext = NSContext{}

	ErrReservedNamespace       = errors.New("disallowed declaration of reserved namespace")
	ErrInvalidDefaultNamespace = errors.New("invalid default namespace declaration")
	ErrTraversalHalted         = errors.New("traversal halted")
	ErrTraversalLimit          = errors.New("traversal limit reached")
	ErrNamespaceLimit          = errors.New("namespace declaration limit exceeded")
	ErrElementNotFound         = errors.New("element not found")
)

type ErrUndeclaredNSPrefix struct {
	Prefix string
}

func (e ErrUndeclaredNSPrefix) Error() string {
	return fmt.Sprintf("undeclared namespace prefix: '%s'", e.Prefix)
}

type NSContext struct {
	prefixes map[string]string
	limit    *int
}

// CheckLimit checks the traversal limit before calling the handler function
func (ctx NSContext) CheckLimit() error {
	if *ctx.limit <= 0 {
		return ErrTraversalLimit
	}
	*ctx.limit--

	return nil
}

func (ctx NSContext) Copy() NSContext {
	prefixes := make(map[string]string, len(ctx.prefixes)+4)
	for k, v := range ctx.prefixes {
		prefixes[k] = v
	}

	return NSContext{prefixes: prefixes, limit: ctx.limit}
}

func (ctx NSContext) declare(prefix, namespace string) xmltree.Attr {
	ctx.prefixes[prefix] = namespace

	switch prefix {
	case defaultPrefix:
		return xmltree.Attr{
			Key:   xmlnsPrefix,
			Value: namespace,
		}

	default:
		return xmltree.Attr{
			Space: xmlnsPrefix,
			Key:   prefix,
			Value: namespace,
		}
	}
}

// declaresNamespace reports whether el carries any namespace declaration.
func declaresNamespace(el *xmltree.Element) bool {
	for _, attr := range el.Attr {
		if attr.Space == xmlnsPrefix || (attr.Space == defaultPrefix && attr.Key == xmlnsPrefix) {
			return true
		}
	}
	return false
}

// SubContext returns the namespace scope in effect inside el.
//
// An element that declares nothing shares its parent's prefix map rather than
// copying it. Copying unconditionally makes the per-element cost proportional
// to the number of in-scope ancestor declarations, so a document with a deep
// chain of declarations followed by many cheap elements costs
// declarations*elements -- and the traversal limit bounds the element count,
// not the per-element cost. Sharing is safe because a context is only ever
// mutated (via declare) immediately after being copied, which below happens
// only when el actually declares something.
func (ctx NSContext) SubContext(el *xmltree.Element) (NSContext, error) {
	if !declaresNamespace(el) {
		return ctx, nil
	}

	// The subcontext should inherit existing declared prefixes
	newCtx := ctx.Copy()

	// Merge new namespace declarations on top of existing ones.
	for _, attr := range el.Attr {
		if attr.Space == xmlnsPrefix {
			// This attribute is a namespace declaration of the form "xmlns:<prefix>"

			// The 'xml' namespace may only be re-declared with the name 'http://www.w3.org/XML/1998/namespace'
			if attr.Key == xmlPrefix && attr.Value != XMLNamespace {
				return ctx, ErrReservedNamespace
			}

			// The 'xmlns' namespace may not be re-declared
			if attr.Key == xmlnsPrefix {
				return ctx, ErrReservedNamespace
			}

			newCtx.declare(attr.Key, attr.Value)
		} else if attr.Space == defaultPrefix && attr.Key == xmlnsPrefix {
			// This attribute is a default namespace declaration

			// The xmlns namespace value may not be declared as the default namespace
			if attr.Value == XMLNSNamespace {
				return ctx, ErrInvalidDefaultNamespace
			}

			newCtx.declare(defaultPrefix, attr.Value)
		}
	}

	if len(newCtx.prefixes) > maxInScopeNamespaces {
		return ctx, ErrNamespaceLimit
	}
	size := 0
	for prefix, uri := range newCtx.prefixes {
		size += len(prefix) + len(uri)
	}
	if size > maxInScopeNamespaceSize {
		return ctx, ErrNamespaceLimit
	}

	return newCtx, nil
}

// Prefixes returns a copy of this context's prefix map.
func (ctx NSContext) Prefixes() map[string]string {
	prefixes := make(map[string]string, len(ctx.prefixes))
	for k, v := range ctx.prefixes {
		prefixes[k] = v
	}

	return prefixes
}

// LookupPrefix attempts to find a declared namespace for the specified prefix. If the prefix
// is an empty string this will be the default namespace for this context. If the prefix is
// undeclared in this context an ErrUndeclaredNSPrefix will be returned.
func (ctx NSContext) LookupPrefix(prefix string) (string, error) {
	if namespace, ok := ctx.prefixes[prefix]; ok {
		return namespace, nil
	}

	return "", ErrUndeclaredNSPrefix{
		Prefix: prefix,
	}
}

// NSIterHandler is a function which is invoked with a element and its surrounding
// NSContext during traversals.
type NSIterHandler func(NSContext, *xmltree.Element) error

// NSTraverse traverses an element tree, invoking the passed handler for each element
// in the tree.
func NSTraverse(ctx NSContext, el *xmltree.Element, handle NSIterHandler) error {
	err := ctx.CheckLimit()
	if err != nil {
		return err
	}

	ctx, err = ctx.SubContext(el)
	if err != nil {
		return err
	}

	err = handle(ctx, el)
	if err != nil {
		return err
	}

	// Recursively traverse child elements.
	for _, child := range el.ChildElements() {
		err := NSTraverse(ctx, child, handle)
		if err != nil {
			return err
		}
	}

	return nil
}

// NSDetach makes a copy of the passed element, and declares any namespaces in
// the passed context onto the new element before returning it.
func NSDetach(ctx NSContext, el *xmltree.Element) (*xmltree.Element, error) {
	ctx, err := ctx.SubContext(el)
	if err != nil {
		return nil, err
	}

	el = el.Copy()

	// Build a new attribute list
	attrs := make([]xmltree.Attr, 0, len(el.Attr))

	// First copy over anything that isn't a namespace declaration
	for _, attr := range el.Attr {
		if attr.Space == xmlnsPrefix {
			continue
		}

		if attr.Space == defaultPrefix && attr.Key == xmlnsPrefix {
			continue
		}

		attrs = append(attrs, attr)
	}

	// Append all in-context namespace declarations
	for prefix, namespace := range ctx.prefixes {
		// Skip the implicit "xml" and "xmlns" prefix declarations
		if prefix == xmlnsPrefix || prefix == xmlPrefix {
			continue
		}

		// Skip empty default namespace - it is the initial state and
		// does not need to be declared.
		if prefix == defaultPrefix && namespace == "" {
			continue
		}

		if prefix != defaultPrefix {
			attrs = append(attrs, xmltree.Attr{
				Space: xmlnsPrefix,
				Key:   prefix,
				Value: namespace,
			})
		} else {
			attrs = append(attrs, xmltree.Attr{
				Key:   xmlnsPrefix,
				Value: namespace,
			})
		}
	}

	SortAttrs(attrs)

	el.Attr = attrs

	return el, nil
}

// NSSelectOne behaves identically to NSSelectOneCtx, but uses DefaultNSContext as the
// surrounding context.
func NSSelectOne(el *xmltree.Element, namespace, tag string) (*xmltree.Element, error) {
	return NSSelectOneCtx(NewDefaultNSContext(), el, namespace, tag)
}

// NSSelectOneCtx conducts a depth-first search for an element with the specified namespace
// and tag. If such an element is found, a new *xmltree.Element is returned which is a
// copy of the found element, but with all in-context namespace declarations attached
// to the element as attributes.
func NSSelectOneCtx(ctx NSContext, el *xmltree.Element, namespace, tag string) (*xmltree.Element, error) {
	var found *xmltree.Element

	err := NSFindIterateCtx(ctx, el, namespace, tag, func(ctx NSContext, el *xmltree.Element) error {
		var err error

		found, err = NSDetach(ctx, el)
		if err != nil {
			return err
		}

		return ErrTraversalHalted
	})
	if err != nil {
		return nil, err
	}

	if found == nil {
		return nil, ErrElementNotFound
	}

	return found, nil
}

// NSFindIterate behaves identically to NSFindIterateCtx, but uses DefaultNSContext
// as the surrounding context.
func NSFindIterate(el *xmltree.Element, namespace, tag string, handle NSIterHandler) error {
	return NSFindIterateCtx(NewDefaultNSContext(), el, namespace, tag, handle)
}

// NSFindIterateCtx conducts a depth-first traversal searching for elements with the
// specified tag in the specified namespace. It uses the passed NSContext for prefix
// lookups. For each such element, the passed handler function is invoked. If the
// handler function returns an error traversal is immediately halted. If the error
// returned by the handler is  ErrTraversalHalted then nil will be returned by
// NSFindIterate. If any other error is returned by the handler, that error will be
// returned by NSFindIterate.
func NSFindIterateCtx(ctx NSContext, el *xmltree.Element, namespace, tag string, handle NSIterHandler) error {
	err := NSTraverse(ctx, el, func(ctx NSContext, el *xmltree.Element) error {
		_ctx, err := ctx.SubContext(el)
		if err != nil {
			return err
		}

		currentNS, err := _ctx.LookupPrefix(el.Space)
		if err != nil {
			return err
		}

		// Base case, el is the sought after element.
		if currentNS == namespace && el.Tag == tag {
			return handle(ctx, el)
		}

		return nil
	})

	if err != nil && err != ErrTraversalHalted {
		return err
	}

	return nil
}

// NSFindOne behaves identically to NSFindOneCtx, but uses DefaultNSContext for
// context.
func NSFindOne(el *xmltree.Element, namespace, tag string) (*xmltree.Element, error) {
	return NSFindOneCtx(NewDefaultNSContext(), el, namespace, tag)
}

// NSFindOneCtx conducts a depth-first search for the specified element. If such an element
// is found a reference to it is returned.
func NSFindOneCtx(ctx NSContext, el *xmltree.Element, namespace, tag string) (*xmltree.Element, error) {
	var found *xmltree.Element

	err := NSFindIterateCtx(ctx, el, namespace, tag, func(ctx NSContext, el *xmltree.Element) error {
		found = el
		return ErrTraversalHalted
	})
	if err != nil {
		return nil, err
	}

	return found, nil
}

// NSIterateChildren iterates the children of an element, invoking the passed
// handler with each direct child of the element, and the context surrounding
// that child.
func NSIterateChildren(ctx NSContext, el *xmltree.Element, handle NSIterHandler) error {
	ctx, err := ctx.SubContext(el)
	if err != nil {
		return err
	}

	// Iterate the child elements.
	for _, child := range el.ChildElements() {
		err := ctx.CheckLimit()
		if err != nil {
			return err
		}

		err = handle(ctx, child)
		if err != nil {
			return err
		}
	}

	return nil
}

// NSFindIterateChildrenCtx takes an element and its surrounding context, and iterates
// the children of that element searching for an element matching the passed namespace
// and tag. For each such element that is found, handle is invoked with the matched
// element and its own surrounding context.
func NSFindChildrenIterateCtx(ctx NSContext, el *xmltree.Element, namespace, tag string, handle NSIterHandler) error {
	err := NSIterateChildren(ctx, el, func(ctx NSContext, el *xmltree.Element) error {
		_ctx, err := ctx.SubContext(el)
		if err != nil {
			return err
		}

		currentNS, err := _ctx.LookupPrefix(el.Space)
		if err != nil {
			return err
		}

		// Base case, el is the sought after element.
		if currentNS == namespace && el.Tag == tag {
			return handle(ctx, el)
		}

		return nil
	})

	if err != nil && err != ErrTraversalHalted {
		return err
	}

	return nil
}

// NSFindOneChild behaves identically to NSFindOneChildCtx, but uses
// DefaultNSContext for context.
func NSFindOneChild(el *xmltree.Element, namespace, tag string) (*xmltree.Element, error) {
	return NSFindOneChildCtx(NewDefaultNSContext(), el, namespace, tag)
}

// NSFindOneCtx conducts a depth-first search for the specified element. If such an
// element is found a reference to it is returned.
func NSFindOneChildCtx(ctx NSContext, el *xmltree.Element, namespace, tag string) (*xmltree.Element, error) {
	var found *xmltree.Element

	err := NSFindChildrenIterateCtx(ctx, el, namespace, tag, func(ctx NSContext, el *xmltree.Element) error {
		found = el
		return ErrTraversalHalted
	})

	if err != nil && err != ErrTraversalHalted {
		return nil, err
	}

	return found, nil
}

// NSBuildParentContext recurses upward from an element in order to build an NSContext
// for its immediate parent. If the element has no parent DefaultNSContext
// is returned.
func NSBuildParentContext(el *xmltree.Element) (NSContext, error) {
	parent := el.Parent()
	if parent == nil {
		return NewDefaultNSContext(), nil
	}

	ctx, err := NSBuildParentContext(parent)
	if err != nil {
		return ctx, err
	}

	return ctx.SubContext(parent)
}
