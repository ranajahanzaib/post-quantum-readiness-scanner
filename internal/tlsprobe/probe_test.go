package tlsprobe

import (
	"context"
	"testing"
)

func TestProbeRejectsMalformedTargetWithoutNetworkScan(t *testing.T) {
	for _, target := range []string{"localhost", "https://example.org", "example.org", "-option:443", "bad host:443"} {
		o := Probe(context.Background(), target)
		if o.Error == "" {
			t.Fatalf("%s was accepted", target)
		}
	}
}

func TestProbeAllowsExplicitLocalTargets(t *testing.T) {
	for _, target := range []string{"localhost:1", "127.0.0.1:1"} {
		o := Probe(context.Background(), target)
		if o.Error == "" {
			t.Fatalf("expected closed local port to fail: %s", target)
		}
		if o.Error == "endpoint must be a hostname:port" || o.Error == "hostname or IP address is required" {
			t.Fatalf("explicit local target was rejected before dialing: %s", target)
		}
	}
}
