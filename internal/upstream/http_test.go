package upstream_test

import (
	"testing"

	"github.com/Oscarbol09/mcp-redoubt/internal/upstream"
)

func TestValidateEndpointURL_EnforcesHTTPSAndNoUserinfo(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		raw     string
		wantErr bool
	}{
		{name: "https remote accepted", raw: "https://mcp.example.com/mcp", wantErr: false},
		{name: "http loopback accepted", raw: "http://127.0.0.1:9090/mcp", wantErr: false},
		{name: "http localhost accepted", raw: "http://localhost:9090/mcp", wantErr: false},
		{name: "http remote rejected", raw: "http://mcp.example.com/mcp", wantErr: true},
		{name: "embedded userinfo rejected", raw: "https://user:pass@mcp.example.com/mcp", wantErr: true},
		{name: "unsupported scheme rejected", raw: "ftp://mcp.example.com/mcp", wantErr: true},
		{name: "missing host rejected", raw: "https:///mcp", wantErr: true},
		{name: "empty hostname rejected", raw: "https://:443/mcp", wantErr: true},
		{name: "mapped address rejected", raw: "https://[::ffff:127.0.0.1]/mcp", wantErr: true},
		{name: "scoped address rejected", raw: "https://[fe80::1%25eth0]/mcp", wantErr: true},
	}

	for _, tc := range tests {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			_, err := upstream.ValidateEndpointURL(tc.raw)
			if (err != nil) != tc.wantErr {
				t.Fatalf("ValidateEndpointURL(%q) err = %v, wantErr = %v", tc.raw, err, tc.wantErr)
			}
		})
	}
}
