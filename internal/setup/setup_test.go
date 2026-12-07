package setup_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/airalabs-hq/mercat/internal/setup"
)

func TestConfigureAll18AgentsPreservesExistingConfigs(t *testing.T) {
	home := t.TempDir()
	// Pre-populate ~/.claude.json with another MCP server to verify non-destructive merge.
	_ = os.WriteFile(filepath.Join(home, ".claude.json"), []byte(`{"mcpServers":{"waconnect":{"type":"http","url":"http://127.0.0.1:18742/mcp"}}}`), 0o600)

	for _, target := range setup.SupportedTargets {
		res := setup.ConfigureTargetForProfile(target, home, "/usr/local/bin/mercat", "http://127.0.0.1:18743/mcp", "mcr_test_tok_123456", "", false)
		if !res.Applied || res.Error != "" {
			t.Fatalf("failed to configure %s: %+v", target, res)
		}
	}
	raw, err := os.ReadFile(filepath.Join(home, ".claude.json"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `"waconnect"`) || !strings.Contains(string(raw), `"mercat"`) {
		t.Fatalf("expected existing waconnect server preserved alongside mercat: %s", string(raw))
	}
}
