package hosts

import (
	"net/netip"
	"path/filepath"
	"testing"
)

func TestStrictHostsParserAndReadFailure(t *testing.T) {
	body := []byte("\ufeff192.0.2.1 One.Example alias.example # comment\r\n::ffff:192.0.2.2 alias.example.\n2001:db8::1 alias.example\ninvalid alias.example\n192.0.2.3 not-alias.example\n")
	ips := ParseStaticHost(body, "ALIAS.EXAMPLE.")
	if len(ips) != 3 || ips[0] != netip.MustParseAddr("192.0.2.1") || ips[1] != netip.MustParseAddr("192.0.2.2") || !ips[2].Is6() {
		t.Fatalf("pins: %v", ips)
	}
	old := hostsFilePath
	hostsFilePath = filepath.Join(t.TempDir(), "missing-hosts")
	t.Cleanup(func() { hostsFilePath = old })
	if _, err := LookupStaticHostStrict("alias.example"); err == nil {
		t.Fatal("missing hosts treated as no restriction")
	}
}
