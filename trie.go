package views

import "net/netip"

type trieNode struct {
	children [2]*trieNode
	hasValue bool
	viewName string
	prefix   netip.Prefix
	order    int
}

// prefixTrie is an uncompressed bitwise trie supporting O(32) IPv4 and O(128)
// IPv6 longest-prefix match with declaration-order tie-breaking and zero
// allocations on lookup.
//
// Design note: each internal level consumes one bit per node. For typical
// split-horizon subnet tables (IPv4 CIDRs and shared IPv6 /32-/64 allocations),
// memory overhead is minimal and the implementation stays small and auditable.
// If future workloads require tens of thousands of sparse IPv6 /128 host routes,
// memory can be reduced without changing callers by moving the leaf fields
// behind a *trieEntry pointer and/or adding PATRICIA path compression.
type prefixTrie struct {
	v4    *trieNode
	v6    *trieNode
	count int
}

func (t *prefixTrie) insert(p netip.Prefix, viewName string, order int) {
	p = p.Masked()
	addr := p.Addr().Unmap()
	bits := p.Bits()

	var node *trieNode
	if addr.Is4() {
		if t.v4 == nil {
			t.v4 = &trieNode{}
		}
		node = t.v4
		b := addr.As4()
		for i := 0; i < bits; i++ {
			bit := (b[i>>3] >> (7 - uint(i&7))) & 1
			if node.children[bit] == nil {
				node.children[bit] = &trieNode{}
			}
			node = node.children[bit]
		}
	} else if addr.Is6() {
		if t.v6 == nil {
			t.v6 = &trieNode{}
		}
		node = t.v6
		b := addr.As16()
		for i := 0; i < bits; i++ {
			bit := (b[i>>3] >> (7 - uint(i&7))) & 1
			if node.children[bit] == nil {
				node.children[bit] = &trieNode{}
			}
			node = node.children[bit]
		}
	} else {
		return
	}

	// Declaration order breaks equal-length identical-prefix ties deterministically.
	if !node.hasValue || order < node.order {
		if !node.hasValue {
			t.count++
		}
		node.hasValue = true
		node.viewName = viewName
		node.prefix = p
		node.order = order
	}
}

func (t *prefixTrie) lookup(ip netip.Addr) (string, netip.Prefix, bool) {
	if t == nil || !ip.IsValid() {
		return "", netip.Prefix{}, false
	}
	ip = ip.Unmap()

	var best *trieNode
	if ip.Is4() {
		node := t.v4
		if node == nil {
			return "", netip.Prefix{}, false
		}
		b := ip.As4()
		for i := 0; i < 32 && node != nil; i++ {
			if node.hasValue {
				best = node
			}
			bit := (b[i>>3] >> (7 - uint(i&7))) & 1
			node = node.children[bit]
		}
		if node != nil && node.hasValue {
			best = node
		}
	} else if ip.Is6() {
		node := t.v6
		if node == nil {
			return "", netip.Prefix{}, false
		}
		b := ip.As16()
		for i := 0; i < 128 && node != nil; i++ {
			if node.hasValue {
				best = node
			}
			bit := (b[i>>3] >> (7 - uint(i&7))) & 1
			node = node.children[bit]
		}
		if node != nil && node.hasValue {
			best = node
		}
	}

	if best == nil {
		return "", netip.Prefix{}, false
	}
	return best.viewName, best.prefix, true
}
