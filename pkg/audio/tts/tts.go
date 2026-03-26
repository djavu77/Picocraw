package tts

import (
	"context"
	"io"
	"strings"

	"github.com/sipeed/picoclaw/pkg/config"
)

type TTSProvider interface {
	Name() string
	Synthesize(ctx context.Context, text string) (io.ReadCloser, error)
}

func DetectTTS(cfg *config.Config) TTSProvider {
	for _, mc := range cfg.ModelList {
		if strings.Contains(strings.ToLower(mc.ModelName), "tts") && mc.APIKey() != "" {
			return NewOpenAITTSProvider(mc.APIKey(), mc.APIBase, mc.Proxy)
		}
	}
	return nil
}
