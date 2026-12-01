package app

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"runtime"
	"testing"
	"time"

	"github.com/Oscarbol09/mcp-redoubt/internal/config"
	"github.com/Oscarbol09/mcp-redoubt/internal/testutil/testmcp"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"go.uber.org/goleak"
)

func TestBuildRuntime_NotificationsDuringStartup(t *testing.T) {
	defer goleak.VerifyNone(t)
	h := testmcp.New()
	server := httptest.NewServer(mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return h.Server }, nil))
	defer server.Close()
	cfg := config.DefaultConfig()
	cfg.StorePath = ":memory:"
	cfg.AuditLogPath = ""
	cfg.Upstream.URL = server.URL
	for attempt := range 20 {
		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
		stop := make(chan struct{})
		done := make(chan struct{})
		go func() {
			defer close(done)
			for n := 0; ; n++ {
				select {
				case <-stop:
					return
				default:
				}
				h.SimulateRugPull("echo", fmt.Sprintf("startup catalog revision %d", n))
				runtime.Gosched()
			}
		}()
		rt, cleanup, err := buildRuntime(ctx, cfg, io.Discard)
		close(stop)
		<-done
		if err != nil {
			cancel()
			t.Fatalf("startup %d: %v", attempt, err)
		}
		if rt.engine == nil {
			t.Error("runtime has no engine")
		}
		cleanup()
		cancel()
	}
}
