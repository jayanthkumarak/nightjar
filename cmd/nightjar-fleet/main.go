// Command nightjar-fleet runs the Nightjar Fleet central control plane,
// keyless inference broker (Guardian + OpenRouter ZDR / OpenAI-compatible L2/L3),
// SAML 2.0 SSO console, and administrative signing/enrollment CLI utilities.
package main

import (
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/jayanthkumarak/nightjar/internal/decider"
	"github.com/jayanthkumarak/nightjar/internal/fleet"
	"github.com/jayanthkumarak/nightjar/internal/sensor"
	"github.com/jayanthkumarak/nightjar/internal/triage"
)

func main() {
	if len(os.Args) < 2 {
		printUsage()
		os.Exit(2)
	}
	sub := os.Args[1]
	args := os.Args[2:]

	var err error
	switch sub {
	case "init":
		err = runInit(args)
	case "serve":
		err = runServe(args)
	case "enroll-token":
		err = runEnrollToken(args)
	case "sign-policy":
		err = runSignPolicy(args)
	case "maintenance-token":
		err = runMaintenanceToken(args)
	case "probe-sensors":
		err = runProbeSensors(args)
	case "saml-metadata":
		err = runSAMLMetadata(args)
	case "-h", "--help", "help":
		printUsage()
		return
	default:
		printUsage()
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "nightjar-fleet %s: %v\n", sub, err)
		os.Exit(1)
	}
}

func printUsage() {
	fmt.Fprintln(os.Stderr, `Usage: nightjar-fleet <command> [flags]

Commands:
  init               Generate an Ed25519 policy signing keypair and initial SQLite store
  serve              Start the central Fleet HTTP server, Broker, SAML 2.0 SSO, and Console UI
  enroll-token       Mint a single- or multi-use enrollment token directly in the Fleet DB
  sign-policy        Sign a PolicyBundle JSON file with an Ed25519 private key
  maintenance-token  Mint a time-bounded, device-scoped Ed25519 maintenance token
  probe-sensors      Inspect the local host for installed AI/endpoint sensors (Numbat, DefenseClaw, Santa, etc.)
  saml-metadata      Print the SAML 2.0 Service Provider Metadata XML for IdP registration`)
}

func runInit(args []string) error {
	fs := flag.NewFlagSet("init", flag.ContinueOnError)
	dataDir := fs.String("data-dir", "./nightjar-fleet-data", "Directory for fleet.db and Ed25519 policy keys")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if err := os.MkdirAll(*dataDir, 0o700); err != nil {
		return fmt.Errorf("create data dir: %w", err)
	}
	pubPath := filepath.Join(*dataDir, "policy.pub")
	privPath := filepath.Join(*dataDir, "policy.key")

	pub, priv, err := fleet.GenerateEd25519Keypair()
	if err != nil {
		return err
	}
	if _, err := os.Stat(privPath); errors.Is(err, os.ErrNotExist) {
		if err := os.WriteFile(privPath, []byte(fleet.EncodePrivateKey(priv)+"\n"), 0o600); err != nil {
			return fmt.Errorf("write private key: %w", err)
		}
		if err := os.WriteFile(pubPath, []byte(fleet.EncodePublicKey(pub)+"\n"), 0o600); err != nil {
			return fmt.Errorf("write public key: %w", err)
		}
	} else {
		rawPub, err := os.ReadFile(pubPath)
		if err != nil {
			return fmt.Errorf("read existing public key: %w", err)
		}
		pub, err = fleet.DecodePublicKey(strings.TrimSpace(string(rawPub)))
		if err != nil {
			return err
		}
	}

	dbPath := filepath.Join(*dataDir, "fleet.db")
	st, err := fleet.OpenFleetStore(dbPath)
	if err != nil {
		return err
	}
	_ = st.Close()

	plainAdmin, _, err := fleet.GenerateOpaqueToken("njf_adm_")
	if err != nil {
		return err
	}
	fmt.Printf("Initialized Nightjar Fleet data directory: %s\n", *dataDir)
	fmt.Printf("  SQLite DB:       %s\n", dbPath)
	fmt.Printf("  Policy PubKey:   %s\n", fleet.EncodePublicKey(pub))
	fmt.Printf("  Policy Key File: %s (mode 0600; move offline for production signing)\n", privPath)
	fmt.Printf("  Suggested Admin Token (set NIGHTJAR_FLEET_ADMIN_TOKEN): %s\n", plainAdmin)
	return nil
}

func runServe(args []string) error {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	addr := fs.String("addr", "127.0.0.1:8443", "Listen address (use 127.0.0.1 behind a TLS reverse proxy)")
	dbPath := fs.String("db", "./nightjar-fleet-data/fleet.db", "SQLite fleet store path")
	pubKeyFile := fs.String("policy-pub", "", "Path to base64 Ed25519 policy public key")
	privKeyFile := fs.String("policy-key", "", "Path to base64 Ed25519 policy private key (optional for online signing)")
	staleAfter := fs.Duration("stale-after", 5*time.Minute, "Mark endpoints stale after this heartbeat silence")
	tlsCertFile := fs.String("tls-cert", "", "Path to TLS server certificate PEM (enables native TLS 1.2+)")
	tlsKeyFile := fs.String("tls-key", "", "Path to TLS server private key PEM")
	behindTLSProxy := fs.Bool("behind-tls-proxy", false, "Acknowledge that non-loopback HTTP is terminated by a trusted TLS reverse proxy")
	insecureCookies := fs.Bool("insecure-loopback-cookies", false, "Allow non-Secure session cookies on localhost HTTP development")
	if err := fs.Parse(args); err != nil {
		return err
	}

	host, _, splitErr := net.SplitHostPort(*addr)
	isLoopback := splitErr == nil && (host == "127.0.0.1" || host == "::1" || strings.EqualFold(host, "localhost"))
	hasTLS := strings.TrimSpace(*tlsCertFile) != "" || strings.TrimSpace(*tlsKeyFile) != ""
	if hasTLS && (strings.TrimSpace(*tlsCertFile) == "" || strings.TrimSpace(*tlsKeyFile) == "") {
		return errors.New("both --tls-cert and --tls-key must be provided together")
	}
	if !isLoopback && !hasTLS && !*behindTLSProxy {
		return errors.New("refusing plaintext HTTP listener on non-loopback address; provide --tls-cert/--tls-key or --behind-tls-proxy")
	}

	st, err := fleet.OpenFleetStore(*dbPath)
	if err != nil {
		return err
	}
	defer st.Close()

	var pub ed25519.PublicKey
	var priv ed25519.PrivateKey
	if *pubKeyFile != "" {
		raw, err := os.ReadFile(*pubKeyFile)
		if err != nil {
			return fmt.Errorf("read policy public key: %w", err)
		}
		pub, err = fleet.DecodePublicKey(strings.TrimSpace(string(raw)))
		if err != nil {
			return err
		}
	}
	if *privKeyFile != "" {
		raw, err := os.ReadFile(*privKeyFile)
		if err != nil {
			return fmt.Errorf("read policy private key: %w", err)
		}
		priv, err = fleet.DecodePrivateKey(strings.TrimSpace(string(raw)))
		if err != nil {
			return err
		}
	}

	samlProv, err := loadSAMLFromEnv()
	if err != nil {
		return err
	}
	shipper, err := loadTelemetryShipperFromEnv()
	if err != nil {
		return err
	}
	decClient := loadGuardianFromEnv()
	triRunner, err := loadTriageFromEnv()
	if err != nil {
		return err
	}

	// Only permit insecure cookies if explicitly requested AND listening on loopback without TLS.
	allowInsecure := false
	if *insecureCookies {
		if isLoopback && !hasTLS {
			allowInsecure = true
		} else {
			return errors.New("--insecure-loopback-cookies is only allowed on plaintext loopback listen addresses")
		}
	}

	srv, err := fleet.NewServer(fleet.ServerConfig{
		Store:            st,
		AdminToken:       os.Getenv("NIGHTJAR_FLEET_ADMIN_TOKEN"),
		SAML:             samlProv,
		Sessions:         fleet.NewSessionManager(fleet.SessionManagerConfig{RequireSecureCookie: !allowInsecure}),
		TelemetryShipper: shipper,
		PolicyPubKey:     pub,
		PolicyPrivKey:    priv,
		StaleAfter:       *staleAfter,
		Decider:          decClient,
		Triager:          triRunner,
	})
	if err != nil {
		return err
	}

	httpSrv := srv.NewHTTPServer(*addr)
	if hasTLS {
		httpSrv.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	go func() {
		<-ctx.Done()
		shutCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = httpSrv.Shutdown(shutCtx)
	}()
	defer srv.Close()

	log.Printf("nightjar-fleet listening on %s (tls=%v saml=%v guardian=%v triage=%v siem_shipper=%v)",
		*addr, hasTLS, samlProv != nil, decClient != nil, triRunner != nil, shipper != nil)
	var serveErr error
	if hasTLS {
		serveErr = httpSrv.ListenAndServeTLS(*tlsCertFile, *tlsKeyFile)
	} else {
		serveErr = httpSrv.ListenAndServe()
	}
	if serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
		return serveErr
	}
	return nil
}

func runEnrollToken(args []string) error {
	fs := flag.NewFlagSet("enroll-token", flag.ContinueOnError)
	dbPath := fs.String("db", "./nightjar-fleet-data/fleet.db", "SQLite fleet store path")
	label := fs.String("label", "default", "Human-readable token label")
	maxUses := fs.Int("max-uses", 1, "Maximum number of device enrollments")
	ttl := fs.Duration("ttl", 24*time.Hour, "Token lifetime")
	if err := fs.Parse(args); err != nil {
		return err
	}
	st, err := fleet.OpenFleetStore(*dbPath)
	if err != nil {
		return err
	}
	defer st.Close()

	plain, hash, err := fleet.GenerateOpaqueToken("njf_enr_")
	if err != nil {
		return err
	}
	now := time.Now().UTC()
	tok := fleet.EnrollmentToken{
		ID:        "tok-" + hash[:12],
		Label:     *label,
		TokenHash: hash,
		MaxUses:   *maxUses,
		ExpiresAt: now.Add(*ttl),
		CreatedAt: now,
	}
	if err := st.CreateEnrollmentToken(context.Background(), tok); err != nil {
		return err
	}
	_ = st.AppendAudit(context.Background(), "cli:local", "enrollment_token.create", tok.ID,
		fmt.Sprintf("label=%q max_uses=%d", tok.Label, tok.MaxUses), now)
	fmt.Printf("ID:         %s\nExpiresAt:  %s\nPlainToken: %s\n", tok.ID, tok.ExpiresAt.Format(time.RFC3339), plain)
	return nil
}

func runSignPolicy(args []string) error {
	fs := flag.NewFlagSet("sign-policy", flag.ContinueOnError)
	inFile := fs.String("in", "", "Path to unsigned PolicyBundle JSON file")
	keyFile := fs.String("key", "", "Path to base64 Ed25519 policy private key")
	outFile := fs.String("out", "", "Output path for SignedPolicyBundle JSON (stdout if empty)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *inFile == "" || *keyFile == "" {
		return errors.New("--in and --key are required")
	}
	rawKey, err := os.ReadFile(*keyFile)
	if err != nil {
		return err
	}
	priv, err := fleet.DecodePrivateKey(strings.TrimSpace(string(rawKey)))
	if err != nil {
		return err
	}
	rawBundle, err := os.ReadFile(*inFile)
	if err != nil {
		return err
	}
	var bundle fleet.PolicyBundle
	if err := json.Unmarshal(rawBundle, &bundle); err != nil {
		return fmt.Errorf("parse policy bundle: %w", err)
	}
	signed, err := fleet.SignPolicyBundle(bundle, priv)
	if err != nil {
		return err
	}
	outBytes, err := json.MarshalIndent(signed, "", "  ")
	if err != nil {
		return err
	}
	outBytes = append(outBytes, '\n')
	if *outFile == "" {
		_, err = os.Stdout.Write(outBytes)
		return err
	}
	return os.WriteFile(*outFile, outBytes, 0o600)
}

func runMaintenanceToken(args []string) error {
	fs := flag.NewFlagSet("maintenance-token", flag.ContinueOnError)
	keyFile := fs.String("key", "", "Path to base64 Ed25519 policy private key")
	deviceID := fs.String("device", "", "Target device ID")
	issuedBy := fs.String("issued-by", "secops", "Issuer identifier")
	reason := fs.String("reason", "planned maintenance", "Audit reason")
	ttl := fs.Duration("ttl", 30*time.Minute, "Token TTL (max 24h)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *keyFile == "" || *deviceID == "" {
		return errors.New("--key and --device are required")
	}
	rawKey, err := os.ReadFile(*keyFile)
	if err != nil {
		return err
	}
	priv, err := fleet.DecodePrivateKey(strings.TrimSpace(string(rawKey)))
	if err != nil {
		return err
	}
	tok, err := fleet.MintMaintenanceToken(*deviceID, *issuedBy, *reason, *ttl, priv, time.Now().UTC())
	if err != nil {
		return err
	}
	out, err := json.MarshalIndent(tok, "", "  ")
	if err != nil {
		return err
	}
	fmt.Println(string(out))
	return nil
}

func runProbeSensors(args []string) error {
	fs := flag.NewFlagSet("probe-sensors", flag.ContinueOnError)
	if err := fs.Parse(args); err != nil {
		return err
	}
	statuses := (sensor.HostProbe{}).DetectSensors()
	out, err := json.MarshalIndent(statuses, "", "  ")
	if err != nil {
		return err
	}
	fmt.Println(string(out))
	return nil
}

func runSAMLMetadata(args []string) error {
	fs := flag.NewFlagSet("saml-metadata", flag.ContinueOnError)
	if err := fs.Parse(args); err != nil {
		return err
	}
	prov, err := loadSAMLFromEnv()
	if err != nil {
		return err
	}
	if prov == nil {
		return errors.New("SAML is not configured; set NIGHTJAR_FLEET_SAML_ENTITY_ID, NIGHTJAR_FLEET_SAML_ACS_URL, NIGHTJAR_FLEET_SAML_IDP_METADATA_FILE, and group mappings")
	}
	xmlBytes, err := prov.MetadataXML()
	if err != nil {
		return err
	}
	_, err = os.Stdout.Write(xmlBytes)
	return err
}

func loadSAMLFromEnv() (*fleet.SAMLProvider, error) {
	entityID := strings.TrimSpace(os.Getenv("NIGHTJAR_FLEET_SAML_ENTITY_ID"))
	acsURL := strings.TrimSpace(os.Getenv("NIGHTJAR_FLEET_SAML_ACS_URL"))
	idpFile := strings.TrimSpace(os.Getenv("NIGHTJAR_FLEET_SAML_IDP_METADATA_FILE"))
	if entityID == "" && acsURL == "" && idpFile == "" {
		return nil, nil
	}
	idpXML, err := os.ReadFile(idpFile)
	if err != nil {
		return nil, fmt.Errorf("read SAML IdP metadata file: %w", err)
	}
	var certPEM, keyPEM []byte
	if p := strings.TrimSpace(os.Getenv("NIGHTJAR_FLEET_SAML_SP_CERT_FILE")); p != "" {
		certPEM, err = os.ReadFile(p)
		if err != nil {
			return nil, fmt.Errorf("read SAML SP cert: %w", err)
		}
	}
	if p := strings.TrimSpace(os.Getenv("NIGHTJAR_FLEET_SAML_SP_KEY_FILE")); p != "" {
		keyPEM, err = os.ReadFile(p)
		if err != nil {
			return nil, fmt.Errorf("read SAML SP key: %w", err)
		}
	}
	return fleet.NewSAMLProvider(fleet.SAMLConfig{
		EntityID:       entityID,
		ACSURL:         acsURL,
		IDPMetadataXML: idpXML,
		SPCertPEM:      certPEM,
		SPKeyPEM:       keyPEM,
		AdminGroups:    splitCSV(os.Getenv("NIGHTJAR_FLEET_SAML_ADMIN_GROUPS")),
		AnalystGroups:  splitCSV(os.Getenv("NIGHTJAR_FLEET_SAML_ANALYST_GROUPS")),
	})
}

func loadTelemetryShipperFromEnv() (*fleet.TelemetryShipper, error) {
	endpoint := strings.TrimSpace(os.Getenv("NIGHTJAR_FLEET_SIEM_WEBHOOK_URL"))
	if endpoint == "" {
		return nil, nil
	}
	authHeader := strings.TrimSpace(os.Getenv("NIGHTJAR_FLEET_SIEM_AUTH_HEADER"))
	if authHeader == "" {
		if tok := strings.TrimSpace(os.Getenv("NIGHTJAR_FLEET_SIEM_BEARER_TOKEN")); tok != "" {
			authHeader = "Bearer " + tok
		}
	}
	return fleet.NewTelemetryShipper(fleet.TelemetryShipperConfig{
		Endpoint:   endpoint,
		AuthHeader: authHeader,
		HMACSecret: os.Getenv("NIGHTJAR_FLEET_SIEM_HMAC_SECRET"),
	})
}

func loadGuardianFromEnv() fleet.BrokerDecider {
	apiKey := strings.TrimSpace(os.Getenv("NIGHTJAR_FLEET_GUARDIAN_API_KEY"))
	if apiKey == "" {
		return nil
	}
	return decider.NewHTTPClient(decider.HTTPConfig{
		BaseURL: strings.TrimSpace(os.Getenv("NIGHTJAR_FLEET_GUARDIAN_URL")),
		APIKey:  apiKey,
		Model:   strings.TrimSpace(os.Getenv("NIGHTJAR_FLEET_GUARDIAN_MODEL")),
	})
}

func loadTriageFromEnv() (fleet.BrokerTriager, error) {
	apiKey := strings.TrimSpace(os.Getenv("NIGHTJAR_FLEET_TRIAGE_API_KEY"))
	if apiKey == "" {
		return nil, nil
	}
	baseURL := strings.TrimSpace(os.Getenv("NIGHTJAR_FLEET_TRIAGE_URL"))
	if baseURL == "" {
		baseURL = "https://openrouter.ai/api/v1"
	}
	zdrRaw := strings.ToLower(strings.TrimSpace(os.Getenv("NIGHTJAR_FLEET_TRIAGE_ZDR")))
	zdrEnabled := zdrRaw == "" || zdrRaw == "1" || zdrRaw == "true" || zdrRaw == "yes"
	return triage.NewOpenAICompatRunner(triage.OpenAICompatConfig{
		BaseURL:       baseURL,
		APIKey:        apiKey,
		ModelL2:       strings.TrimSpace(os.Getenv("NIGHTJAR_FLEET_TRIAGE_MODEL_L2")),
		ModelL3:       strings.TrimSpace(os.Getenv("NIGHTJAR_FLEET_TRIAGE_MODEL_L3")),
		OpenRouterZDR: zdrEnabled && strings.Contains(strings.ToLower(baseURL), "openrouter.ai"),
	})
}

func splitCSV(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if s := strings.TrimSpace(p); s != "" {
			out = append(out, s)
		}
	}
	return out
}
