package launcherconfig

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/sipeed/picoclaw/web/backend/middleware"
)

func TestLoadReturnsFallbackWhenMissing(t *testing.T) {
	path := filepath.Join(t.TempDir(), "launcher-config.json")
	fallback := Config{Port: 19999, Public: true}

	got, err := Load(path, fallback)
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if got.Port != fallback.Port || got.Public != fallback.Public {
		t.Fatalf("Load() = %+v, want %+v", got, fallback)
	}
}

func TestSaveAndLoadRoundTrip(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "launcher-config.json")
	want := Config{
		Port:         18080,
		Public:       true,
		AllowedCIDRs: []string{"192.168.1.0/24", "10.0.0.0/8"},
	}

	if err := Save(path, want); err != nil {
		t.Fatalf("Save() error = %v", err)
	}
	got, err := Load(path, Default())
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if got.Port != want.Port || got.Public != want.Public {
		t.Fatalf("Load() = %+v, want %+v", got, want)
	}
	if len(got.AllowedCIDRs) != len(want.AllowedCIDRs) {
		t.Fatalf("allowed_cidrs len = %d, want %d", len(got.AllowedCIDRs), len(want.AllowedCIDRs))
	}
	for i := range want.AllowedCIDRs {
		if got.AllowedCIDRs[i] != want.AllowedCIDRs[i] {
			t.Fatalf("allowed_cidrs[%d] = %q, want %q", i, got.AllowedCIDRs[i], want.AllowedCIDRs[i])
		}
	}

	stat, err := os.Stat(path)
	if err != nil {
		t.Fatalf("Stat() error = %v", err)
	}
	if perm := stat.Mode().Perm(); perm != 0o600 {
		t.Fatalf("file perm = %o, want 600", perm)
	}
}

func TestValidateRejectsInvalidPort(t *testing.T) {
	if err := Validate(Config{Port: 0, Public: false}); err == nil {
		t.Fatal("Validate() expected error for port 0")
	}
	if err := Validate(Config{Port: 65536, Public: false}); err == nil {
		t.Fatal("Validate() expected error for port 65536")
	}
}

func TestValidateRejectsInvalidCIDR(t *testing.T) {
	err := Validate(Config{
		Port:         18800,
		AllowedCIDRs: []string{"192.168.1.0/24", "not-a-cidr"},
	})
	if err == nil {
		t.Fatal("Validate() expected error for invalid CIDR")
	}
}

func TestEnsureDashboardSecrets_GeneratesAndPersists(t *testing.T) {
	t.Setenv(EnvDashboardToken, "")
	dir := t.TempDir()
	path := filepath.Join(dir, "launcher-config.json")
	cfg := Config{Port: 18801, Public: false}

	tok, key, saved, newTok, err := EnsureDashboardSecrets(path, &cfg)
	if err != nil {
		t.Fatalf("EnsureDashboardSecrets() error = %v", err)
	}
	if !saved || !newTok || tok == "" || len(key) != 32 {
		t.Fatalf("unexpected first run: saved=%v newTok=%v tok=%q keyLen=%d", saved, newTok, tok, len(key))
	}
	if cfg.DashboardToken == "" || cfg.AuthSigningKey == "" {
		t.Fatal("cfg should hold persisted secrets")
	}
	mac := middleware.SessionCookieValue(key, tok)
	if mac == "" {
		t.Fatal("empty session mac")
	}

	// Second run: load from disk, no new persisted token.
	cfg2, err := Load(path, Default())
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	tok2, key2, saved2, newTok2, err := EnsureDashboardSecrets(path, &cfg2)
	if err != nil {
		t.Fatalf("EnsureDashboardSecrets() second error = %v", err)
	}
	if tok2 != tok || string(key2) != string(key) || saved2 || newTok2 {
		t.Fatalf("second run drift: tok=%q vs %q saved=%v newTok=%v", tok, tok2, saved2, newTok2)
	}
}

func TestEnsureDashboardSecrets_EnvOverridesFile(t *testing.T) {
	t.Setenv(EnvDashboardToken, "env-only-token-override")
	dir := t.TempDir()
	path := filepath.Join(dir, "launcher-config.json")
	cfg := Config{Port: 18802, Public: false, DashboardToken: "file-token"}

	tok, signingKey, saved, newTok, err := EnsureDashboardSecrets(path, &cfg)
	_ = signingKey
	_ = saved
	_ = newTok
	if err != nil {
		t.Fatalf("EnsureDashboardSecrets() error = %v", err)
	}
	if tok != "env-only-token-override" {
		t.Fatalf("token = %q, want env value", tok)
	}
}

func TestNormalizeCIDRs(t *testing.T) {
	got := NormalizeCIDRs([]string{" 192.168.1.0/24 ", "", "10.0.0.0/8", "192.168.1.0/24"})
	want := []string{"192.168.1.0/24", "10.0.0.0/8"}
	if len(got) != len(want) {
		t.Fatalf("len(got) = %d, want %d", len(got), len(want))
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("got[%d] = %q, want %q", i, got[i], want[i])
		}
	}
}
