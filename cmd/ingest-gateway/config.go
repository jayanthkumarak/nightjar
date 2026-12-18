package main

import (
	"errors"
	"fmt"
	"net/url"
	"os"
	"strings"

	"github.com/jayanthkumarak/nightjar/internal/hmac"
)

type config struct {
	HTTPAddr            string
	DatabaseDSN         string
	IngestBaseURL       string
	SecretEncryptionKey []byte
}

func loadConfig(getenv func(string) string) (config, error) {
	addr := strings.TrimSpace(getenv("NJ_HTTP_ADDR"))
	if addr == "" {
		addr = ":8081"
	}
	dsn := strings.TrimSpace(getenv("NJ_DATABASE_DSN"))
	if dsn == "" {
		return config{}, errors.New("NJ_DATABASE_DSN is required")
	}
	rawBaseURL := strings.TrimSpace(getenv("NJ_INGEST_BASE_URL"))
	if rawBaseURL == "" {
		return config{}, errors.New("NJ_INGEST_BASE_URL is required")
	}
	parsed, err := url.Parse(rawBaseURL)
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
		return config{}, fmt.Errorf("NJ_INGEST_BASE_URL must be a valid http(s) URL: %q", rawBaseURL)
	}
	rawKey := getenv("NJ_SECRET_ENCRYPTION_KEY")
	key, err := hmac.ParseMasterKey(rawKey)
	if err != nil {
		return config{}, fmt.Errorf("NJ_SECRET_ENCRYPTION_KEY invalid: %w", err)
	}
	return config{
		HTTPAddr:            addr,
		DatabaseDSN:         dsn,
		IngestBaseURL:       strings.TrimRight(rawBaseURL, "/"),
		SecretEncryptionKey: key,
	}, nil
}

func loadConfigFromEnv() (config, error) {
	return loadConfig(os.Getenv)
}
