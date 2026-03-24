package launcherconfig

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
)

const (
	// FileName is the launcher-specific settings file name.
	FileName = "launcher-config.json"
	// DefaultPort is the default port for the web launcher.
	DefaultPort = 18800

	// EnvDashboardToken overrides the persisted dashboard token when non-empty.
	EnvDashboardToken = "PICOCLAW_LAUNCHER_TOKEN"
)

// Config stores launch parameters for the web backend service.
type Config struct {
	Port         int      `json:"port"`
	Public       bool     `json:"public"`
	AllowedCIDRs []string `json:"allowed_cidrs,omitempty"`
	// DashboardToken is the shared secret for browser access to the launcher UI.
	// When empty on first run, a random value is generated and saved.
	DashboardToken string `json:"dashboard_token,omitempty"`
	// AuthSigningKey is a hex-encoded 32-byte secret used to derive the session cookie value.
	AuthSigningKey string `json:"auth_signing_key,omitempty"`
}

// Default returns default launcher settings.
func Default() Config {
	return Config{Port: DefaultPort, Public: false}
}

// Validate checks if launcher settings are valid.
func Validate(cfg Config) error {
	if cfg.Port < 1 || cfg.Port > 65535 {
		return fmt.Errorf("port %d is out of range (1-65535)", cfg.Port)
	}
	for _, cidr := range cfg.AllowedCIDRs {
		if _, _, err := net.ParseCIDR(cidr); err != nil {
			return fmt.Errorf("invalid CIDR %q", cidr)
		}
	}
	return nil
}

// EnsureDashboardSecrets ensures auth_signing_key and (unless env overrides) a persisted
// dashboard_token exist. It returns the effective token (env wins over file), signing key
// bytes, whether the config file was written, whether a new random dashboard_token was
// persisted this run, and any error.
func EnsureDashboardSecrets(
	path string,
	cfg *Config,
) (effectiveToken string, signingKey []byte, saved bool, newPersistedDashboardToken bool, err error) {
	if cfg == nil {
		return "", nil, false, false, fmt.Errorf("nil config")
	}

	changed := false
	var newDashTok bool

	if strings.TrimSpace(cfg.AuthSigningKey) == "" {
		if regErr := regenerateAuthSigningKey(cfg); regErr != nil {
			return "", nil, false, false, regErr
		}
		changed = true
	}
	signingKey, err = hex.DecodeString(cfg.AuthSigningKey)
	if err != nil || len(signingKey) != 32 {
		if regErr := regenerateAuthSigningKey(cfg); regErr != nil {
			return "", nil, false, false, regErr
		}
		changed = true
		signingKey, err = hex.DecodeString(cfg.AuthSigningKey)
		if err != nil || len(signingKey) != 32 {
			return "", nil, false, false, fmt.Errorf("invalid auth_signing_key")
		}
	}

	effectiveToken = strings.TrimSpace(os.Getenv(EnvDashboardToken))
	if effectiveToken == "" {
		if strings.TrimSpace(cfg.DashboardToken) == "" {
			tok, genErr := randomDashboardToken()
			if genErr != nil {
				return "", nil, false, false, genErr
			}
			cfg.DashboardToken = tok
			changed = true
			newDashTok = true
		}
		effectiveToken = cfg.DashboardToken
	}

	if changed {
		if err := Save(path, *cfg); err != nil {
			return "", nil, false, false, err
		}
		return effectiveToken, signingKey, true, newDashTok, nil
	}
	return effectiveToken, signingKey, false, false, nil
}

func regenerateAuthSigningKey(cfg *Config) error {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return err
	}
	cfg.AuthSigningKey = hex.EncodeToString(buf)
	return nil
}

func randomDashboardToken() (string, error) {
	buf := make([]byte, 24)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}

// NormalizeCIDRs trims entries, removes empty values, and deduplicates CIDRs.
func NormalizeCIDRs(cidrs []string) []string {
	if len(cidrs) == 0 {
		return nil
	}
	out := make([]string, 0, len(cidrs))
	seen := make(map[string]struct{}, len(cidrs))
	for _, raw := range cidrs {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			continue
		}
		if _, ok := seen[trimmed]; ok {
			continue
		}
		seen[trimmed] = struct{}{}
		out = append(out, trimmed)
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// PathForAppConfig returns launcher-config path near the app config file.
func PathForAppConfig(appConfigPath string) string {
	dir := filepath.Dir(appConfigPath)
	if dir == "" || dir == "." {
		dir = "."
	}
	return filepath.Join(dir, FileName)
}

// Load reads launcher settings; fallback is returned when file does not exist.
func Load(path string, fallback Config) (Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return fallback, nil
		}
		return Config{}, err
	}

	cfg := fallback
	if err := json.Unmarshal(data, &cfg); err != nil {
		return Config{}, err
	}
	cfg.AllowedCIDRs = NormalizeCIDRs(cfg.AllowedCIDRs)
	if err := Validate(cfg); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

// Save writes launcher settings to disk.
func Save(path string, cfg Config) error {
	cfg.AllowedCIDRs = NormalizeCIDRs(cfg.AllowedCIDRs)
	if err := Validate(cfg); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	return os.WriteFile(path, data, 0o600)
}
