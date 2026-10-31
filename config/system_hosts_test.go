package config

import "testing"

func TestSystemHostsDirectOnlyConfig(t *testing.T) {
	for _, use := range []bool{false, true} {
		for _, system := range []bool{false, true} {
			cfg := DefaultRawConfig()
			cfg.DNS.SystemHostsDirectOnly, cfg.DNS.UseHosts, cfg.DNS.UseSystemHosts = true, use, system
			got, err := parseDNS(cfg, nil)
			if use && system {
				if err != nil || !got.SystemHostsDirectOnly {
					t.Fatalf("valid hosts policy rejected: %v", err)
				}
			} else if err == nil {
				t.Fatalf("unsafe hosts policy accepted: use=%v system=%v", use, system)
			}
		}
	}
}
