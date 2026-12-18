package main

import (
	"errors"
	"fmt"
	"net/url"
	"os"
	"strconv"
	"strings"

	"github.com/jayanthkumarak/nightjar/internal/hmac"
)

const (
	defaultKafkaClientID        = "nightjar-ingest-gateway"
	defaultMaxCompressedBytes   = int64(4194304)
	defaultMaxDecompressedBytes = int64(8388608)
	defaultRatePerSecond        = 5000
	defaultRateBurst            = 20000
	// maxBodyOverhead is the small allowance above the compressed cap given
	// to http.MaxBytesReader so the ingest 413 path (which names the cap),
	// not the reader, decides bodies near the boundary.
	maxBodyOverhead = int64(64 << 10)
)

type config struct {
	HTTPAddr            string
	DatabaseDSN         string
	IngestBaseURL       string
	SecretEncryptionKey []byte

	KafkaBrokers         []string
	KafkaClientID        string
	RedisAddr            string
	MaxCompressedBytes   int64
	MaxDecompressedBytes int64
	RatePerSecond        int
	RateBurst            int
	DeviceRatePerSecond  int
}

func parsePositiveInt(raw, name string, def int) (int, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return def, nil
	}
	v, err := strconv.Atoi(trimmed)
	if err != nil || v <= 0 {
		return 0, fmt.Errorf("%s must be a positive integer, got %q", name, raw)
	}
	return v, nil
}

func parseNonNegativeInt(raw, name string, def int) (int, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return def, nil
	}
	v, err := strconv.Atoi(trimmed)
	if err != nil || v < 0 {
		return 0, fmt.Errorf("%s must be a non-negative integer, got %q", name, raw)
	}
	return v, nil
}

func parsePositiveInt64(raw, name string, def int64) (int64, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return def, nil
	}
	v, err := strconv.ParseInt(trimmed, 10, 64)
	if err != nil || v <= 0 {
		return 0, fmt.Errorf("%s must be a positive integer, got %q", name, raw)
	}
	return v, nil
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

	rawBrokers := strings.TrimSpace(getenv("NJ_KAFKA_BROKERS"))
	if rawBrokers == "" {
		return config{}, errors.New("NJ_KAFKA_BROKERS is required")
	}
	var brokers []string
	for _, b := range strings.Split(rawBrokers, ",") {
		if trimmed := strings.TrimSpace(b); trimmed != "" {
			brokers = append(brokers, trimmed)
		}
	}
	if len(brokers) == 0 {
		return config{}, errors.New("NJ_KAFKA_BROKERS is required")
	}

	redisAddr := strings.TrimSpace(getenv("NJ_REDIS_ADDR"))
	if redisAddr == "" {
		return config{}, errors.New("NJ_REDIS_ADDR is required")
	}

	clientID := strings.TrimSpace(getenv("NJ_KAFKA_CLIENT_ID"))
	if clientID == "" {
		clientID = defaultKafkaClientID
	}

	maxCompressed, err := parsePositiveInt64(getenv("NJ_INGEST_MAX_COMPRESSED_BYTES"), "NJ_INGEST_MAX_COMPRESSED_BYTES", defaultMaxCompressedBytes)
	if err != nil {
		return config{}, err
	}
	maxDecompressed, err := parsePositiveInt64(getenv("NJ_INGEST_MAX_DECOMPRESSED_BYTES"), "NJ_INGEST_MAX_DECOMPRESSED_BYTES", defaultMaxDecompressedBytes)
	if err != nil {
		return config{}, err
	}
	ratePerSecond, err := parsePositiveInt(getenv("NJ_INGEST_RATE_PER_SECOND"), "NJ_INGEST_RATE_PER_SECOND", defaultRatePerSecond)
	if err != nil {
		return config{}, err
	}
	rateBurst, err := parsePositiveInt(getenv("NJ_INGEST_RATE_BURST"), "NJ_INGEST_RATE_BURST", defaultRateBurst)
	if err != nil {
		return config{}, err
	}
	deviceRate, err := parseNonNegativeInt(getenv("NJ_INGEST_DEVICE_RATE_PER_SECOND"), "NJ_INGEST_DEVICE_RATE_PER_SECOND", 0)
	if err != nil {
		return config{}, err
	}

	return config{
		HTTPAddr:             addr,
		DatabaseDSN:          dsn,
		IngestBaseURL:        strings.TrimRight(rawBaseURL, "/"),
		SecretEncryptionKey:  key,
		KafkaBrokers:         brokers,
		KafkaClientID:        clientID,
		RedisAddr:            redisAddr,
		MaxCompressedBytes:   maxCompressed,
		MaxDecompressedBytes: maxDecompressed,
		RatePerSecond:        ratePerSecond,
		RateBurst:            rateBurst,
		DeviceRatePerSecond:  deviceRate,
	}, nil
}

func loadConfigFromEnv() (config, error) {
	return loadConfig(os.Getenv)
}
