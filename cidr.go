package main

import (
	"encoding/binary"
	"fmt"
	"math/big"
	"net/netip"
	"slices"
	"strings"
)

type cidrInfo struct {
	CIDR      string `json:"cidr"`
	Network   string `json:"network"`
	Broadcast string `json:"broadcast,omitempty"`
	Netmask   string `json:"netmask,omitempty"`
	First     string `json:"first"`
	Last      string `json:"last"`
	Total     string `json:"total"`
	Usable    string `json:"usable,omitempty"`
}

func parseCIDR(raw string) (netip.Prefix, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return netip.Prefix{}, fmt.Errorf("empty CIDR input")
	}
	p, err := netip.ParsePrefix(s)
	if err != nil {
		return netip.Prefix{}, fmt.Errorf("invalid CIDR %q: %w", s, err)
	}
	return p.Masked(), nil
}

func inspect(raw string) (cidrInfo, error) {
	p, err := parseCIDR(raw)
	if err != nil {
		return cidrInfo{}, err
	}

	addr := p.Addr()
	bits := p.Bits()
	hostBits := addr.BitLen() - bits

	total := new(big.Int).Lsh(big.NewInt(1), uint(hostBits))

	netAddr := addr
	last := lastAddr(p)
	first := netAddr
	lastUsable := last

	info := cidrInfo{
		CIDR:    p.String(),
		Network: netAddr.String(),
		Total:   total.String(),
	}

	if addr.Is4() {
		usable := new(big.Int).Set(total)
		info.Broadcast = last.String()
		info.Netmask = ipv4Mask(bits).String()

		switch {
		case bits <= 30:
			first = netAddr.Next()
			lastUsable = last.Prev()
			usable.Sub(usable, big.NewInt(2))
		case bits == 31:
			usable.SetInt64(2)
		case bits == 32:
			usable.SetInt64(1)
		}
		info.Usable = usable.String()
	}

	info.First = first.String()
	info.Last = lastUsable.String()
	return info, nil
}

func lastAddr(p netip.Prefix) netip.Addr {
	b := p.Masked().Addr().AsSlice()
	for i := p.Bits(); i < len(b)*8; i++ {
		b[i/8] |= 1 << (7 - (i % 8))
	}
	addr, ok := netip.AddrFromSlice(b)
	if !ok {
		panic("netip.AddrFromSlice: unexpected slice length")
	}
	return addr
}

func ipv4Mask(bits int) netip.Addr {
	var mask uint32
	if bits > 0 {
		mask = ^uint32(0) << (32 - bits)
	}
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], mask)
	return netip.AddrFrom4(b)
}

const maxSplitBits = 16

func splitCIDR(p netip.Prefix, targetBits int) ([]netip.Prefix, error) {
	p = p.Masked()
	maxBits := p.Addr().BitLen()
	if targetBits < p.Bits() || targetBits > maxBits {
		return nil, fmt.Errorf("cannot split %s into /%d (must be between %d and %d)", p, targetBits, p.Bits(), maxBits)
	}
	diff := targetBits - p.Bits()
	if diff > maxSplitBits {
		return nil, fmt.Errorf("splitting %s into /%d produces too many subnets (max %d)", p, targetBits, 1<<maxSplitBits)
	}

	count := 1 << diff
	out := make([]netip.Prefix, 0, count)
	cur := netip.PrefixFrom(p.Addr(), targetBits)
	for i := 0; i < count; i++ {
		out = append(out, cur)
		if i+1 < count {
			cur = netip.PrefixFrom(lastAddr(cur).Next(), targetBits)
		}
	}
	return out, nil
}

func mergeCIDRs(prefixes []netip.Prefix) []netip.Prefix {
	var v4, v6 []netip.Prefix
	for _, p := range prefixes {
		p = p.Masked()
		if p.Addr().Is4() {
			v4 = append(v4, p)
		} else {
			v6 = append(v6, p)
		}
	}
	return append(mergeFamily(v4), mergeFamily(v6)...)
}

func mergeFamily(prefixes []netip.Prefix) []netip.Prefix {
	if len(prefixes) == 0 {
		return nil
	}
	slices.SortFunc(prefixes, func(a, b netip.Prefix) int {
		if c := a.Addr().Compare(b.Addr()); c != 0 {
			return c
		}
		return a.Bits() - b.Bits()
	})

	out := make([]netip.Prefix, 0, len(prefixes))
	for _, p := range prefixes {
		if len(out) > 0 && out[len(out)-1].Overlaps(p) {
			continue
		}
		out = append(out, p)
		for len(out) >= 2 && areSiblings(out[len(out)-2], out[len(out)-1]) {
			left := out[len(out)-2]
			out = out[:len(out)-1]
			out[len(out)-1] = netip.PrefixFrom(left.Addr(), left.Bits()-1)
		}
	}
	return out
}

func areSiblings(a, b netip.Prefix) bool {
	if a.Bits() != b.Bits() || a.Bits() == 0 {
		return false
	}
	parent := netip.PrefixFrom(a.Addr(), a.Bits()-1).Masked()
	return parent.Addr() == a.Addr() && parent.Contains(b.Addr())
}
