package redact

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"net/netip"
	"strings"

	"github.com/yetone/magpie/internal/lazyre"
)

// ActionMaskIPPartial is the custom-rule action that masks IP addresses by
// shuffling their prefix while preserving a configurable number of trailing
// segments.
const (
	ActionMaskIPPartial = "mask_ip_partial"

	IPScopeAll     = "all"
	IPScopePrivate = "private"
	IPScopePublic  = "public"

	defaultKeepSuffixIPv4 = 1
	defaultKeepSuffixIPv6 = 1
	maxKeepSuffixIPv4     = 2
	maxKeepSuffixIPv6     = 3
	ipPartialMaxRetries   = 64
)

// IPPartialConfig configures partial IP preservation and prefix shuffling.
// When nil or Enabled is false, existing public-IP placeholder behavior is
// untouched.
type IPPartialConfig struct {
	Enabled        bool   `json:"enabled,omitempty"`
	Scope          string `json:"scope,omitempty"`          // "all" (default) | "private" | "public"
	KeepSuffixIPv4 *int   `json:"keepSuffixIPv4,omitempty"` // default 1, range 0..2
	KeepSuffixIPv6 *int   `json:"keepSuffixIPv6,omitempty"` // default 1, range 0..3
	ShufflePrefix  *bool  `json:"shufflePrefix,omitempty"`  // default true
}

func (c *IPPartialConfig) active() bool {
	return c != nil && c.Enabled
}

func (c *IPPartialConfig) scope() string {
	if c == nil || c.Scope == "" {
		return IPScopeAll
	}
	return c.Scope
}

func (c *IPPartialConfig) keepV4() int {
	if c == nil || c.KeepSuffixIPv4 == nil {
		return defaultKeepSuffixIPv4
	}
	return *c.KeepSuffixIPv4
}

func (c *IPPartialConfig) keepV6() int {
	if c == nil || c.KeepSuffixIPv6 == nil {
		return defaultKeepSuffixIPv6
	}
	return *c.KeepSuffixIPv6
}

func (c *IPPartialConfig) shuffle() bool {
	if c == nil || c.ShufflePrefix == nil {
		return true
	}
	return *c.ShufflePrefix
}

func (c *IPPartialConfig) coversPublic() bool {
	if !c.active() {
		return false
	}
	sc := c.scope()
	return sc == IPScopeAll || sc == IPScopePublic
}

// CheckIPPartial validates and normalizes cfg. A nil cfg is valid (disabled).
func CheckIPPartial(cfg *IPPartialConfig) (*IPPartialConfig, error) {
	if cfg == nil {
		return nil, nil
	}
	out := *cfg
	out.Scope = strings.ToLower(strings.TrimSpace(out.Scope))
	switch out.Scope {
	case "", IPScopeAll, IPScopePrivate, IPScopePublic:
	default:
		return nil, fmt.Errorf("invalid IP partial scope %q: must be all, private, or public", cfg.Scope)
	}
	if out.KeepSuffixIPv4 != nil {
		v := *out.KeepSuffixIPv4
		if v < 0 || v > maxKeepSuffixIPv4 {
			return nil, fmt.Errorf("IPv4 keep_suffix_segments must be 0 to %d, not %d", maxKeepSuffixIPv4, v)
		}
		cp := v
		out.KeepSuffixIPv4 = &cp
	}
	if out.KeepSuffixIPv6 != nil {
		v := *out.KeepSuffixIPv6
		if v < 0 || v > maxKeepSuffixIPv6 {
			return nil, fmt.Errorf("IPv6 keep_suffix_segments must be 0 to %d, not %d", maxKeepSuffixIPv6, v)
		}
		cp := v
		out.KeepSuffixIPv6 = &cp
	}
	if out.ShufflePrefix != nil {
		cp := *out.ShufflePrefix
		out.ShufflePrefix = &cp
	}
	if !out.Enabled && out.Scope == "" && out.KeepSuffixIPv4 == nil && out.KeepSuffixIPv6 == nil && out.ShufflePrefix == nil {
		return nil, nil
	}
	return &out, nil
}

// ipPartialKey identifies a canonical IP + masking parameters in memory.
type ipPartialKey struct {
	addr    netip.Addr
	keepV4  int
	keepV6  int
	shuffle bool
}

// ipPartials maps a canonical IP + params to its generated masked IP;
// guarded by mu, as values and shapes are, and never written to disk.
var ipPartials = map[ipPartialKey]string{}

var (
	ipPartialV4Re = lazyre.New(`(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?:\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}`)
	ipPartialV6Re = lazyre.New(`(?:[0-9A-Fa-f]{1,4}(?::[0-9A-Fa-f]{0,4}){2,7}|::(?:[0-9A-Fa-f]{1,4}(?::[0-9A-Fa-f]{1,4})*))`)

	cgnatPrefix    = netip.MustParsePrefix("100.64.0.0/10")
	ipv4ZeroPrefix = netip.MustParsePrefix("0.0.0.0/8")
	ipv4ClassE     = netip.MustParsePrefix("240.0.0.0/4")
	ipv6DocPrefix  = netip.MustParsePrefix("2001:db8::/32")
	ipv4Broadcast  = netip.MustParseAddr("255.255.255.255")
)

// ipv4Boundary checks that s[a:b] is a standalone dotted quad, not a version
// number (v1.2.3.4, version 1.2.3.4, Chrome/120.0.6099.109) or longer dotted
// number (1.2.3.4.5). Ports (:8080) and CIDR masks (/24) are allowed right
// after it.
func ipv4Boundary(s string, a, b int) bool {
	if a > 0 {
		c := s[a-1]
		if strings.IndexByte(alnum+"._-~^", c) >= 0 {
			return false
		}
		// version pin ==1.2.3.4 (allow single = as in host=192.168.1.1)
		if c == '=' && a >= 2 && s[a-2] == '=' {
			return false
		}
		if c == '/' && a >= 2 && strings.IndexByte(alnum+"._-", s[a-2]) >= 0 {
			return false
		}
	}
	if b < len(s) {
		c := s[b]
		if strings.IndexByte(alnum+"_-", c) >= 0 || c == '.' && b+1 < len(s) && s[b+1] >= '0' && s[b+1] <= '9' {
			return false
		}
	}
	before := strings.ToLower(strings.TrimRight(s[max(0, a-16):a], " \t:=\"'"))
	for _, w := range []string{"version", "ver", "release", "build", "rev", "版本"} {
		if strings.HasSuffix(before, w) && (len(before) == len(w) || strings.IndexByte(alnum+"_", before[len(before)-len(w)-1]) < 0) {
			return false
		}
	}
	return true
}

// ipv6Boundary checks that s[a:b] is a standalone IPv6 literal, allowing
// surrounding brackets ([ipv6]:8080) and trailing CIDR (/64) while rejecting
// adjacent hex/alnum/colon/underscore characters (such as C++/Rust :: paths).
func ipv6Boundary(s string, a, b int) bool {
	if a > 0 && strings.IndexByte(alnum+":_", s[a-1]) >= 0 {
		return false
	}
	if b < len(s) && strings.IndexByte(alnum+":_", s[b]) >= 0 {
		return false
	}
	return true
}

// isPrivateIP reports whether a is a private, link-local, or CGNAT address
// (IPv4 or IPv6). Loopback addresses (127.0.0.0/8, ::1) are intentionally
// excluded so localhost URLs/flags remain intact.
func isPrivateIP(a netip.Addr) bool {
	a = a.Unmap()
	return a.IsPrivate() || a.IsLinkLocalUnicast() || cgnatPrefix.Contains(a)
}

// isPublicIPForPartial reports whether a is a valid unicast public address
// eligible for partial IP masking (including RFC 5737 / RFC 3849 ranges, while
// skipping well-known public DNS resolvers and non-unicast/reserved ranges).
func isPublicIPForPartial(a netip.Addr) bool {
	a = a.Unmap()
	if !a.IsValid() || a.IsLoopback() || a.IsUnspecified() || a.IsMulticast() || a.IsLinkLocalMulticast() || a.IsInterfaceLocalMulticast() {
		return false
	}
	if a == ipv4Broadcast || ipv4ZeroPrefix.Contains(a) || ipv4ClassE.Contains(a) {
		return false
	}
	if isPrivateIP(a) || resolvers[a.String()] {
		return false
	}
	if a.Is6() && a.As16()[0]&0xe0 != 0x20 { // global unicast 2000::/3
		return false
	}
	return true
}

// ipInScope reports whether a matches scope ("all", "private", or "public").
func ipInScope(a netip.Addr, scope string) bool {
	a = a.Unmap()
	if !a.IsValid() || a.IsLoopback() || a.IsUnspecified() || a.IsMulticast() || a.IsLinkLocalMulticast() || a.IsInterfaceLocalMulticast() {
		return false
	}
	if a == ipv4Broadcast || ipv4ZeroPrefix.Contains(a) || ipv4ClassE.Contains(a) {
		return false
	}
	switch scope {
	case IPScopePrivate:
		return isPrivateIP(a)
	case IPScopePublic:
		return isPublicIPForPartial(a)
	default: // IPScopeAll
		return isPrivateIP(a) || isPublicIPForPartial(a)
	}
}

// ipPartialActive reports whether o enables partial IP masking either via the
// top-level IPPartial setting or via a custom rule with ActionMaskIPPartial.
func (o Options) ipPartialActive() bool {
	if o.IPPartial.active() {
		return true
	}
	if o.Secrets {
		for _, r := range o.Rules {
			if r.Action == ActionMaskIPPartial {
				return true
			}
		}
	}
	return false
}

// ipPartialCoversPublic reports whether any active partial IP configuration in
// o covers public IPs, in which case the legacy public-ip- rule is skipped.
func (o Options) ipPartialCoversPublic() bool {
	if o.IPPartial.coversPublic() {
		return true
	}
	if o.Secrets {
		for _, r := range o.Rules {
			if r.Action == ActionMaskIPPartial {
				sc := r.Scope
				if sc == "" || sc == IPScopeAll || sc == IPScopePublic {
					return true
				}
			}
		}
	}
	return false
}

// collectContextIPs scans texts and returns the set of all canonical valid IPs
// present, used to ensure shuffled IPs never collide with real IPs in the same
// request.
func collectContextIPs(texts []string) map[netip.Addr]bool {
	out := map[netip.Addr]bool{}
	for _, s := range texts {
		collectIPsIn(s, out)
	}
	return out
}

func collectIPsIn(s string, out map[netip.Addr]bool) {
	if strings.Contains(s, ".") {
		for _, m := range ipPartialV4Re.FindAllStringIndex(s, -1) {
			if !ipv4Boundary(s, m[0], m[1]) {
				continue
			}
			if a, err := netip.ParseAddr(s[m[0]:m[1]]); err == nil {
				out[a.Unmap()] = true
			}
		}
	}
	if strings.Contains(s, ":") {
		for _, m := range ipPartialV6Re.FindAllStringIndex(s, -1) {
			if !ipv6Boundary(s, m[0], m[1]) {
				continue
			}
			if a, err := netip.ParseAddr(s[m[0]:m[1]]); err == nil && a.Is6() {
				out[a.Unmap()] = true
			}
		}
	}
}

// ipPartialSpans finds IPv4 and IPv6 spans matching cfg in s.
func ipPartialSpans(s string, cfg *IPPartialConfig, kind, by string) []span {
	if cfg == nil {
		return nil
	}
	scope := cfg.scope()
	var out []span
	if strings.Contains(s, ".") {
		for _, m := range ipPartialV4Re.FindAllStringIndex(s, -1) {
			a, b := m[0], m[1]
			if !ipv4Boundary(s, a, b) {
				continue
			}
			ip, err := netip.ParseAddr(s[a:b])
			if err != nil || !ip.Is4() || !ipInScope(ip, scope) {
				continue
			}
			out = append(out, span{start: a, end: b, kind: kind, by: by})
		}
	}
	if strings.Contains(s, ":") {
		for _, m := range ipPartialV6Re.FindAllStringIndex(s, -1) {
			a, b := m[0], m[1]
			if !ipv6Boundary(s, a, b) {
				continue
			}
			ip, err := netip.ParseAddr(s[a:b])
			if err != nil || !ip.Is6() || !ipInScope(ip, scope) {
				continue
			}
			out = append(out, span{start: a, end: b, kind: kind, by: by})
		}
	}
	return out
}

// ipPartialFor returns the IPPartialConfig that applies to span f and value v,
// or nil if f should be masked by the standard placeholder/standIn path.
func (o Options) ipPartialFor(f span, v string) *IPPartialConfig {
	a, err := netip.ParseAddr(v)
	if err != nil {
		return nil
	}
	if f.by == ByYours && o.Secrets {
		for _, r := range o.Rules {
			if r.Action == ActionMaskIPPartial && RuleKind(r.Kind) == f.kind {
				cfg := ruleIPPartialConfig(r)
				if ipInScope(a, cfg.scope()) {
					return cfg
				}
			}
		}
	}
	if f.kind == "IP" && o.IPPartial.active() && ipInScope(a, o.IPPartial.scope()) {
		return o.IPPartial
	}
	return nil
}

// validShuffledV4 ensures a generated IPv4 address is a valid unicast address
// outside special/reserved ranges (0.0.0.0/8, 127.0.0.0/8, 169.254.0.0/16,
// 224.0.0.0/4 multicast, 240.0.0.0/4 reserved, 255.255.255.255 broadcast).
func validShuffledV4(b [4]byte) bool {
	if b[0] == 0 || b[0] == 127 || b[0] >= 224 {
		return false
	}
	if b[0] == 169 && b[1] == 254 {
		return false
	}
	return true
}

// generatePartialIP derives the attempt-th candidate masked IP for orig under
// cfg using HMAC key k (which must be obtained before acquiring mu).
func generatePartialIP(orig netip.Addr, cfg *IPPartialConfig, k []byte, attempt int) (netip.Addr, bool) {
	orig = orig.Unmap()
	if orig.Is4() {
		keep := cfg.keepV4()
		if keep < 0 {
			keep = 0
		}
		if keep > maxKeepSuffixIPv4 {
			keep = maxKeepSuffixIPv4
		}
		ob := orig.As4()
		var cb [4]byte
		copy(cb[4-keep:], ob[4-keep:])
		if cfg.shuffle() {
			h := hmac.New(sha256.New, k)
			fmt.Fprintf(h, "ip-partial-v4\x00%s\x00%d\x00", orig.String(), keep)
			var ctr [8]byte
			binary.BigEndian.PutUint64(ctr[:], uint64(attempt))
			h.Write(ctr[:])
			sum := h.Sum(nil)
			for j := 0; j < 4-keep; j++ {
				cb[j] = sum[j]
			}
		} else {
			// deterministic non-shuffled safe prefix (10.x.y.<suffix>), stepping
			// on collision retries
			base := [4]byte{10, byte((attempt >> 8) & 0xff), byte(attempt & 0xff), byte((attempt + 1) & 0xff)}
			for j := 0; j < 4-keep; j++ {
				cb[j] = base[j]
			}
		}
		if !validShuffledV4(cb) {
			return netip.Addr{}, false
		}
		cand := netip.AddrFrom4(cb)
		if cand == orig {
			return netip.Addr{}, false
		}
		return cand, true
	}

	if orig.Is6() {
		keep := cfg.keepV6()
		if keep < 0 {
			keep = 0
		}
		if keep > maxKeepSuffixIPv6 {
			keep = maxKeepSuffixIPv6
		}
		ob := orig.As16()
		var cb [16]byte
		prefixBytes := 16 - 2*keep
		copy(cb[prefixBytes:], ob[prefixBytes:])
		if cfg.shuffle() {
			h := hmac.New(sha256.New, k)
			fmt.Fprintf(h, "ip-partial-v6\x00%s\x00%d\x00", orig.String(), keep)
			var ctr [8]byte
			binary.BigEndian.PutUint64(ctr[:], uint64(attempt))
			h.Write(ctr[:])
			sum := h.Sum(nil)
			copy(cb[:prefixBytes], sum[:prefixBytes])
		} else {
			cb[0], cb[1] = 0x20, 0x01
			cb[2], cb[3] = 0x0d, 0xb9
			for j := 4; j < prefixBytes; j++ {
				cb[j] = 0
			}
			if prefixBytes >= 6 {
				cb[prefixBytes-2] = byte((attempt >> 8) & 0xff)
				cb[prefixBytes-1] = byte(attempt & 0xff)
			}
		}
		// Force global unicast 2000::/3 so output is always a valid unicast
		// IPv6 address (never ::, ::1, fe80::/10, ff00::/8, or fc00::/7).
		cb[0] = (cb[0] & 0x1f) | 0x20
		cand := netip.AddrFrom16(cb)
		if cand == orig || ipv6DocPrefix.Contains(cand) || !cand.IsValid() || cand.IsUnspecified() || cand.IsMulticast() {
			return netip.Addr{}, false
		}
		return cand, true
	}

	return netip.Addr{}, false
}

// ipPartialStandIn returns the masked IP for v under cfg, reusing any existing
// in-memory mapping for the same canonical IP and retrying on collisions with
// ctxIPs or existing mapped values. Panics if no collision-free address can be
// generated so the gateway's fail-closed 503 handler aborts the request rather
// than leaking plaintext.
func ipPartialStandIn(v string, cfg *IPPartialConfig, ctxIPs map[netip.Addr]bool, remember bool) string {
	a, err := netip.ParseAddr(v)
	if err != nil {
		panic(fmt.Errorf("redact: invalid IP for partial masking: %w", err))
	}
	a = a.Unmap()
	norm := a.String()
	pk := ipPartialKey{
		addr:    a,
		keepV4:  cfg.keepV4(),
		keepV6:  cfg.keepV6(),
		shuffle: cfg.shuffle(),
	}

	k := key()
	if !remember {
		for i := 0; i < ipPartialMaxRetries; i++ {
			cand, ok := generatePartialIP(a, cfg, k, i)
			if !ok {
				continue
			}
			if ctxIPs[cand] {
				continue
			}
			return cand.String()
		}
		panic(fmt.Errorf("redact: unable to generate collision-free partial IP for preview"))
	}

	mu.Lock()
	defer mu.Unlock()
	if existing, ok := ipPartials[pk]; ok {
		if _, live := values[existing]; live {
			if ea, err := netip.ParseAddr(existing); err == nil && !ctxIPs[ea.Unmap()] {
				touch(existing)
				return existing
			}
		}
	}
	for i := 0; i < ipPartialMaxRetries; i++ {
		candAddr, ok := generatePartialIP(a, cfg, k, i)
		if !ok {
			continue
		}
		if ctxIPs[candAddr] {
			continue
		}
		cand := candAddr.String()
		if _, taken := values[cand]; taken {
			continue
		}
		makeRoom()
		values[cand] = norm
		kinds["IP_PARTIAL"] = true
		shapes[cand] = "IP_PARTIAL"
		ipPartials[pk] = cand
		addKnown(cand, norm)
		touch(cand)
		return cand
	}
	panic(fmt.Errorf("redact: unable to generate collision-free partial IP after %d attempts", ipPartialMaxRetries))
}

// wholeIP checks that s[a:z], a masked IP stand-in, is a standalone IP token:
// for IPv4 it allows trailing :port and /cidr and sentence-ending dots while
// rejecting adjacent letters/digits/_/- or dotted continuations; for IPv6 it
// rejects adjacent hex/alnum/_/: while allowing [ipv6]:port and ipv6/cidr.
func wholeIP(s string, a, z int, isV6 bool) bool {
	if isV6 {
		if a > 0 && strings.IndexByte(alnum+":_", s[a-1]) >= 0 {
			return false
		}
		if z < len(s) && strings.IndexByte(alnum+":_", s[z]) >= 0 {
			return false
		}
		return true
	}
	return wholeAddr(s, a, z)
}
