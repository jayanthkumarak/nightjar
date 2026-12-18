package main

import (
	"errors"
	"os"
	"strings"
)

type config struct {
	HTTPAddr    string
	DatabaseDSN string
}

func loadConfig(getenv func(string) string) (config, error) {
	addr := strings.TrimSpace(getenv("NJ_HTTP_ADDR"))
	if addr == "" {
		addr = ":8080"
	}
	dsn := strings.TrimSpace(getenv("NJ_DATABASE_DSN"))
	if dsn == "" {
		return config{}, errors.New("NJ_DATABASE_DSN is required")
	}
	return config{
		HTTPAddr:    addr,
		DatabaseDSN: dsn,
	}, nil
}

func loadConfigFromEnv() (config, error) {
	return loadConfig(os.Getenv)
}
