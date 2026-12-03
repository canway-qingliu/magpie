package redact

import (
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
)

func intPtr(v int) *int    { return &v }
func boolPtr(v bool) *bool { return &v }

func TestIPPartialPrivateIPv4AndPortCIDR(t *testing.T) {
	Forget()
	t.Cleanup(Forget)

	o := Options{
		IPPartial: &IPPartialConfig{
			Enabled:        true,
			Scope:          IPScopeAll,
			KeepSuffixIPv4: intPtr(1),
		},
	}

	in := "connect 192.168.1.100:8080 and subnet 10.0.0.0/24, repeat 192.168.1.100, loopback 127.0.0.1, linklocal 169.254.10.20"
	masked, n := Mask(in, o)
	if n != 4 {
		t.Fatalf("masked count = %d, want 4; masked=%q", n, masked)
	}
	for _, orig := range []string{"192.168.1.100", "10.0.0.0", "169.254.10.20"} {
		if strings.Contains(masked, orig) {
			t.Fatalf("masked output still contains original IP %s: %q", orig, masked)
		}
	}
	if !strings.Contains(masked, "127.0.0.1") {
		t.Fatalf("loopback 127.0.0.1 should not be masked: %q", masked)
	}
	if !strings.Contains(masked, ":8080") {
		t.Fatalf("port :8080 was lost in %q", masked)
	}
	if !strings.Contains(masked, "/24") {
		t.Fatalf("CIDR /24 was lost in %q", masked)
	}

	// Verify suffix .100 preserved and both occurrences mapped identically
	parts := strings.Fields(masked)
	firstHost := strings.TrimSuffix(parts[1], ":8080")
	repeatHost := strings.TrimSuffix(parts[6], ",")
	if firstHost != repeatHost {
		t.Fatalf("same IP mapped inconsistently: %q vs %q", firstHost, repeatHost)
	}
	addr, err := netip.ParseAddr(firstHost)
	if err != nil || !addr.Is4() {
		t.Fatalf("masked IP %q is not valid IPv4: %v", firstHost, err)
	}
	if !validShuffledV4(addr.As4()) {
		t.Fatalf("masked IP %q fell into reserved range", firstHost)
	}
	if addr.As4()[3] != 100 {
		t.Fatalf("masked IP %q did not preserve last octet 100", firstHost)
	}

	// Restore back to exact original
	restored := Restore(masked, false)
	if restored != in {
		t.Fatalf("Restore mismatch:\n got: %q\nwant: %q", restored, in)
	}
}

func TestIPPartialKeepTwoSegments(t *testing.T) {
	Forget()
	t.Cleanup(Forget)

	o := Options{
		IPPartial: &IPPartialConfig{
			Enabled:        true,
			Scope:          IPScopePrivate,
			KeepSuffixIPv4: intPtr(2),
		},
	}
	masked, n := Mask("db=192.168.42.99", o)
	if n != 1 {
		t.Fatalf("got n=%d, want 1", n)
	}
	gotIP := strings.TrimPrefix(masked, "db=")
	addr, err := netip.ParseAddr(gotIP)
	if err != nil || !addr.Is4() {
		t.Fatalf("invalid masked IP %q", gotIP)
	}
	b := addr.As4()
	if b[2] != 42 || b[3] != 99 {
		t.Fatalf("expected last 2 octets .42.99 preserved, got %q", gotIP)
	}
	if gotIP == "192.168.42.99" {
		t.Fatalf("prefix was not shuffled")
	}
	if Restore(masked, false) != "db=192.168.42.99" {
		t.Fatalf("restore failed: %q", Restore(masked, false))
	}
}

func TestIPPartialPublicMutualExclusion(t *testing.T) {
	Forget()
	t.Cleanup(Forget)

	// When IPPartial covers public IPs, legacy public-ip- placeholder must be skipped.
	o := Options{
		Personal: true,
		Kinds:    map[string]bool{"ip": true},
		IPPartial: &IPPartialConfig{
			Enabled: true,
			Scope:   IPScopeAll,
		},
	}
	masked, n := Mask("edge 203.0.113.45 and prod 93.184.216.34", o)
	if n != 2 {
		t.Fatalf("got n=%d, want 2; masked=%q", n, masked)
	}
	if strings.Contains(masked, "public-ip-") {
		t.Fatalf("legacy public-ip- rule should be skipped when IPPartial covers public: %q", masked)
	}
	if strings.Contains(masked, "203.0.113.45") || strings.Contains(masked, "93.184.216.34") {
		t.Fatalf("original public IP leaked: %q", masked)
	}
	if got := Restore(masked, false); got != "edge 203.0.113.45 and prod 93.184.216.34" {
		t.Fatalf("restore mismatch: %q", got)
	}

	// When IPPartial scope is private-only, public IPs still use legacy public-ip- placeholder.
	Forget()
	oPriv := Options{
		Personal: true,
		Kinds:    map[string]bool{"ip": true},
		IPPartial: &IPPartialConfig{
			Enabled: true,
			Scope:   IPScopePrivate,
		},
	}
	masked2, n2 := Mask("lan 192.168.1.50 wan 93.184.216.34", oPriv)
	if n2 != 2 {
		t.Fatalf("got n=%d, want 2; masked=%q", n2, masked2)
	}
	if !strings.Contains(masked2, "public-ip-") {
		t.Fatalf("expected legacy public-ip- for public IP under private-only scope: %q", masked2)
	}
	if strings.Contains(masked2, "192.168.1.50") {
		t.Fatalf("private IP leaked: %q", masked2)
	}
	if got := Restore(masked2, false); got != "lan 192.168.1.50 wan 93.184.216.34" {
		t.Fatalf("restore mismatch: %q", got)
	}
}

func TestIPPartialIPv6NormalizationAndCompressed(t *testing.T) {
	Forget()
	t.Cleanup(Forget)

	o := Options{
		IPPartial: &IPPartialConfig{
			Enabled:        true,
			Scope:          IPScopeAll,
			KeepSuffixIPv6: intPtr(1),
		},
	}
	// Case variants and expanded form of the same IPv6 must map to the exact same masked IPv6.
	// Loopback ::1 must stay unmasked.
	in := "a=2001:db8::1 b=2001:DB8::1 c=2001:0db8:0000:0000:0000:0000:0000:0001 d=2001:db8:85a3:: e=[fe80::42]:8443 f=::1"
	masked, n := Mask(in, o)
	if n != 5 {
		t.Fatalf("got n=%d, want 5; masked=%q", n, masked)
	}
	if !strings.Contains(masked, "f=::1") {
		t.Fatalf("loopback ::1 should not be masked: %q", masked)
	}
	fields := strings.Fields(masked)
	a := strings.TrimPrefix(fields[0], "a=")
	b := strings.TrimPrefix(fields[1], "b=")
	c := strings.TrimPrefix(fields[2], "c=")
	if a != b || b != c {
		t.Fatalf("equivalent IPv6 forms mapped differently: a=%q b=%q c=%q", a, b, c)
	}
	pa, err := netip.ParseAddr(a)
	if err != nil || !pa.Is6() {
		t.Fatalf("masked IPv6 %q is not valid IPv6: %v", a, err)
	}
	b16 := pa.As16()
	if b16[14] != 0 || b16[15] != 1 {
		t.Fatalf("expected last 16-bit group 0x0001 preserved, got %q", a)
	}
	// Verify trailing-empty compressed IPv6 (2001:db8:85a3::) produced valid IPv6
	d := strings.TrimPrefix(fields[3], "d=")
	if pd, err := netip.ParseAddr(d); err != nil || !pd.Is6() {
		t.Fatalf("masked 2001:db8:85a3:: is invalid IPv6: %q (%v)", d, err)
	}
	// Verify [fe80::42]:8443 kept brackets and port
	if !strings.HasPrefix(fields[4], "e=[") || !strings.HasSuffix(fields[4], "]:8443") {
		t.Fatalf("brackets/port lost on IPv6: %q", fields[4])
	}
	// Verify restore (canonical lowercase IPv6)
	restored := Restore(masked, false)
	if !strings.Contains(restored, "a=2001:db8::1") || !strings.Contains(restored, "e=[fe80::42]:8443") || !strings.Contains(restored, "f=::1") {
		t.Fatalf("IPv6 restore failed: %q", restored)
	}
}

func TestIPPartialVersionAndBoundarySafety(t *testing.T) {
	Forget()
	t.Cleanup(Forget)

	o := Options{
		IPPartial: &IPPartialConfig{Enabled: true, Scope: IPScopeAll},
	}
	in := "release v1.2.3.4, version 10.2.3.4, long 1.2.3.4.5, Chrome/120.0.6099.109, std::vector"
	masked, n := Mask(in, o)
	if n != 0 || masked != in {
		t.Fatalf("false positive masking: n=%d masked=%q", n, masked)
	}
}

func TestIPPartialCollisionAvoidance(t *testing.T) {
	Forget()
	t.Cleanup(Forget)

	cfg := &IPPartialConfig{Enabled: true, Scope: IPScopeAll, KeepSuffixIPv4: intPtr(1)}
	orig := netip.MustParseAddr("192.168.1.100")

	// Find what attempt 0 would generate, and inject it into the same input as a real IP!
	k := key()
	var firstCand netip.Addr
	for i := 0; i < ipPartialMaxRetries; i++ {
		if c, ok := generatePartialIP(orig, cfg, k, i); ok {
			firstCand = c
			break
		}
	}
	if !firstCand.IsValid() {
		t.Fatal("failed to find first candidate")
	}

	// Put firstCand in the context alongside orig; orig must NOT map to firstCand.
	in := "primary=" + orig.String() + " secondary=" + firstCand.String()
	masked, n := Mask(in, Options{IPPartial: cfg})
	if n != 2 {
		t.Fatalf("expected 2 masked IPs, got %d: %q", n, masked)
	}
	parts := strings.Fields(masked)
	m1 := strings.TrimPrefix(parts[0], "primary=")
	m2 := strings.TrimPrefix(parts[1], "secondary=")
	if m1 == firstCand.String() {
		t.Fatalf("collision! primary %s was masked to real IP %s present in context", orig, firstCand)
	}
	if m1 == m2 {
		t.Fatalf("two distinct IPs mapped to the same masked IP %q", m1)
	}
	if got := Restore(masked, false); got != in {
		t.Fatalf("restore mismatch after collision avoidance:\n got: %q\nwant: %q", got, in)
	}
}

func TestIPPartialStreamingCrossChunkAndToolCalls(t *testing.T) {
	Forget()
	t.Cleanup(Forget)

	o := Options{
		IPPartial: &IPPartialConfig{Enabled: true, Scope: IPScopeAll, KeepSuffixIPv4: intPtr(1)},
	}
	reqBody := []byte(`{"messages":[{"role":"user","content":"check 192.168.1.100:8080 and 2001:db8::9"}]}`)
	maskedBody, n := MaskJSON(reqBody, o)
	if n != 2 {
		t.Fatalf("MaskJSON count = %d, want 2; body=%s", n, maskedBody)
	}
	if strings.Contains(string(maskedBody), "192.168.1.100") || strings.Contains(string(maskedBody), "2001:db8::9") {
		t.Fatalf("MaskJSON leaked original IP: %s", maskedBody)
	}

	// Extract the generated masked IPs from maskedBody
	s := string(maskedBody)
	i1 := strings.Index(s, "check ") + len("check ")
	i2 := strings.Index(s[i1:], ":8080")
	maskedV4 := s[i1 : i1+i2]
	j1 := strings.Index(s, "and ") + len("and ")
	j2 := strings.Index(s[j1:], `"`)
	maskedV6 := s[j1 : j1+j2]

	// Split maskedV4 and maskedV6 right in the middle across SSE chunks (both text and tool arguments)
	v4a, v4b := maskedV4[:len(maskedV4)/2], maskedV4[len(maskedV4)/2:]
	v6a, v6b := maskedV6[:len(maskedV6)/2], maskedV6[len(maskedV6)/2:]

	rec := httptest.NewRecorder()
	rec.Header().Set("Content-Type", "text/event-stream")
	rw := NewWriter(rec)

	events := []string{
		"data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"ping " + v4a + "\"}}]}\n\n",
		"data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"" + v4b + ":8080 and " + v6a + "\"}}]}\n\n",
		"data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"" + v6b + "\"}}]}\n\n",
		"data: {\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"function\":{\"arguments\":\"{\\\"host\\\":\\\"" + v4a + "\"}}]}}]}\n\n",
		"data: {\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"function\":{\"arguments\":\"" + v4b + "\\\"}\"}}]}}]}\n\n",
	}
	for _, ev := range events {
		if _, err := rw.Write([]byte(ev)); err != nil {
			t.Fatalf("Write error: %v", err)
		}
	}
	rw.Finish()

	out := rec.Body.String()
	if !strings.Contains(out, "192.168.1.100:8080") {
		t.Fatalf("cross-chunk IPv4 was not restored in SSE text: %s", out)
	}
	if !strings.Contains(out, "2001:db8::9") {
		t.Fatalf("cross-chunk IPv6 was not restored in SSE text: %s", out)
	}
	if !strings.Contains(out, `"arguments":"{\"host\":\""`) || !strings.Contains(out, `"arguments":"192.168.1.100\"}"`) {
		t.Fatalf("cross-chunk IPv4 was not restored in tool call arguments: %s", out)
	}
	if strings.Contains(out, maskedV4) || strings.Contains(out, maskedV6) {
		t.Fatalf("masked IP remained in SSE output: %s", out)
	}
}

func TestIPPartialCustomRuleAndValidation(t *testing.T) {
	Forget()
	t.Cleanup(Forget)

	rules, err := CheckRules([]Rule{
		{Kind: "CORP_IP", Action: ActionMaskIPPartial, Scope: IPScopePrivate, KeepSuffixSegments: intPtr(2)},
	})
	if err != nil {
		t.Fatalf("CheckRules failed: %v", err)
	}
	if len(rules) != 1 {
		t.Fatalf("expected 1 rule, got %d", len(rules))
	}

	masked, n := Mask("lan 10.20.30.40 wan 93.184.216.34", Options{Secrets: true, Rules: rules})
	if n != 1 {
		t.Fatalf("expected 1 private IP masked by custom rule, got %d: %q", n, masked)
	}
	if strings.Contains(masked, "10.20.30.40") || !strings.Contains(masked, ".30.40") || !strings.Contains(masked, "93.184.216.34") {
		t.Fatalf("unexpected custom rule output: %q", masked)
	}
	if Restore(masked, false) != "lan 10.20.30.40 wan 93.184.216.34" {
		t.Fatalf("custom rule restore failed: %q", Restore(masked, false))
	}

	// Validation rejections
	if _, err := CheckIPPartial(&IPPartialConfig{Enabled: true, Scope: "bogus"}); err == nil {
		t.Fatal("expected error for invalid scope")
	}
	if _, err := CheckIPPartial(&IPPartialConfig{Enabled: true, KeepSuffixIPv4: intPtr(3)}); err == nil {
		t.Fatal("expected error for IPv4 keep_suffix > 2")
	}
	if _, err := CheckIPPartial(&IPPartialConfig{Enabled: true, KeepSuffixIPv6: intPtr(4)}); err == nil {
		t.Fatal("expected error for IPv6 keep_suffix > 3")
	}
	if _, err := CheckRules([]Rule{{Kind: "X", Action: "unknown_action", Prefix: "abc"}}); err == nil {
		t.Fatal("expected error for unknown action")
	}
}

func TestIPPartialExemptRanges(t *testing.T) {
	Forget()
	t.Cleanup(Forget)

	exempt := []string{
		// Loopback
		"127.0.0.1",
		"127.0.0.2:8080",
		"127.255.255.254",
		"::1",
		"[::1]:8787",
		// Unspecified / zero network
		"0.0.0.0",
		"0.0.0.0:8787",
		"0.1.2.3",
		"::",
		// Broadcast
		"255.255.255.255",
		// Multicast
		"224.0.0.1",
		"239.255.255.250",
		"ff02::1",
		// Class E reserved
		"240.0.0.1",
		// Public DNS resolvers
		"8.8.8.8",
		"8.8.4.4",
		"1.1.1.1",
		"1.0.0.1",
		"9.9.9.9",
		"114.114.114.114",
		"223.5.5.5",
		"2001:4860:4860::8888",
		"2606:4700:4700::1111",
	}

	for _, scope := range []string{IPScopeAll, IPScopePrivate, IPScopePublic} {
		o := Options{
			IPPartial: &IPPartialConfig{
				Enabled: true,
				Scope:   scope,
			},
		}
		for _, ip := range exempt {
			in := "host " + ip + " ok"
			masked, n := Mask(in, o)
			if n != 0 || masked != in {
				t.Errorf("scope=%s: exempt IP %q was unexpectedly masked: n=%d masked=%q", scope, ip, n, masked)
			}
		}
	}
}
