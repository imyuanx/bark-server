package apns

import (
	"crypto/ecdsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"runtime"
	"strings"
	"sync"

	"github.com/mritd/logger"
	"github.com/sideshow/apns2"
	"github.com/sideshow/apns2/token"
	"golang.org/x/net/http2"
)

// Environment variables and the optional JSON file that configure the macOS APNs
// provider token. These are independent of the embedded official iOS/watchOS key.
const (
	envMacKeyFile        = "BARK_MACOS_APNS_KEY_FILE"
	envMacKey            = "BARK_MACOS_APNS_KEY"
	envMacKeyID          = "BARK_MACOS_APNS_KEY_ID"
	envMacTeamID         = "BARK_MACOS_APNS_TEAM_ID"
	envMacTopic          = "BARK_MACOS_APNS_TOPIC"
	envMacConfig         = "BARK_MACOS_APNS_CONFIG"
	defaultMacConfigFile = "macos-apns.json"
)

// ErrMacOSNotConfigured is returned when no macOS APNs settings are present.
// Incomplete or unreadable settings return a different error that names the problem.
var ErrMacOSNotConfigured = errors.New("macOS APNs is not configured: set BARK_MACOS_APNS_KEY_FILE (or BARK_MACOS_APNS_KEY), BARK_MACOS_APNS_KEY_ID, BARK_MACOS_APNS_TEAM_ID, and BARK_MACOS_APNS_TOPIC, or set BARK_MACOS_APNS_CONFIG to a local JSON file (macos-apns.json in the working directory is used when present)")

// macOS devices use a second APNs provider token. This pool is never filled with
// the official iOS/watchOS key, topic, key ID, or team ID. When the settings are
// missing or invalid, macOS registration and delivery fail and the official pool
// is left unchanged.
var (
	macMu      sync.RWMutex
	macClients chan *apns2.Client
	macTopic   string
	macErr     error = ErrMacOSNotConfigured
)

type macOSFileConfig struct {
	KeyFile string `json:"key_file"`
	Key     string `json:"key"`
	KeyID   string `json:"key_id"`
	TeamID  string `json:"team_id"`
	Topic   string `json:"topic"`
}

type macOSSettings struct {
	KeyFile  string
	KeyPEM   string
	KeyID    string
	TeamID   string
	Topic    string
	fromFile bool
}

// ReloadMacOS loads macOS APNs credentials and rebuilds only the macOS client pool.
// Official iOS and watchOS clients are not modified. A missing configuration returns
// ErrMacOSNotConfigured. Present but incomplete or invalid settings return a descriptive error.
func ReloadMacOS(maxClientCount int) error {
	if maxClientCount < 1 {
		maxClientCount = 1
	}

	cfg, err := loadMacOSSettings()
	if err != nil {
		setMacOSDisabled(err)
		logMacOSLoad(err)
		return err
	}
	authKey, err := cfg.parseAuthKey()
	if err != nil {
		setMacOSDisabled(err)
		logMacOSLoad(err)
		return err
	}
	rootCAs, err := macOSRootCAs()
	if err != nil {
		err = fmt.Errorf("macOS APNs certificates: %w", err)
		setMacOSDisabled(err)
		logMacOSLoad(err)
		return err
	}

	pool := make(chan *apns2.Client, maxClientCount)
	for i := 0; i < min(runtime.NumCPU(), maxClientCount); i++ {
		pool <- newMacOSClient(authKey, cfg.KeyID, cfg.TeamID, rootCAs)
		logger.Infof("create macos apns client: %d", i)
	}

	macMu.Lock()
	macClients = pool
	macTopic = cfg.Topic
	macErr = nil
	macMu.Unlock()
	logger.Info("init macos apns client success...")
	return nil
}

// SetMacOSClientCount rebuilds the macOS pool at the requested size.
// It does not change the official pool and ignores macOS configuration errors
// so iOS and watchOS startup is unaffected.
func SetMacOSClientCount(maxClientCount int) {
	if maxClientCount < 1 {
		return
	}
	_ = ReloadMacOS(maxClientCount)
}

// MacOSReady reports whether macOS registration and delivery can use the macOS APNs client.
func MacOSReady() error {
	macMu.RLock()
	defer macMu.RUnlock()
	if macErr != nil {
		return macErr
	}
	if macClients == nil || macTopic == "" {
		return ErrMacOSNotConfigured
	}
	return nil
}

func setMacOSDisabled(err error) {
	macMu.Lock()
	macClients = nil
	macTopic = ""
	macErr = err
	macMu.Unlock()
}

func logMacOSLoad(err error) {
	if err == nil || errors.Is(err, ErrMacOSNotConfigured) {
		return
	}
	logger.Warnf("macOS APNs is disabled; iOS and watchOS delivery is unchanged: %v", err)
}

func loadMacOSSettings() (macOSSettings, error) {
	var cfg macOSSettings
	configPath := strings.TrimSpace(os.Getenv(envMacConfig))
	explicitPath := configPath != ""
	if !explicitPath {
		if _, err := os.Stat(defaultMacConfigFile); err == nil {
			configPath = defaultMacConfigFile
		}
	}
	if configPath != "" {
		fileCfg, err := readMacOSFile(configPath)
		if err != nil {
			return macOSSettings{}, err
		}
		cfg = fileCfg
		cfg.fromFile = true
	}

	overrideNonEmpty(&cfg.KeyFile, os.Getenv(envMacKeyFile))
	overrideNonEmpty(&cfg.KeyPEM, os.Getenv(envMacKey))
	overrideNonEmpty(&cfg.KeyID, os.Getenv(envMacKeyID))
	overrideNonEmpty(&cfg.TeamID, os.Getenv(envMacTeamID))
	overrideNonEmpty(&cfg.Topic, os.Getenv(envMacTopic))
	cfg.KeyFile = strings.TrimSpace(cfg.KeyFile)
	cfg.KeyPEM = strings.TrimSpace(cfg.KeyPEM)
	cfg.KeyID = strings.TrimSpace(cfg.KeyID)
	cfg.TeamID = strings.TrimSpace(cfg.TeamID)
	cfg.Topic = strings.TrimSpace(cfg.Topic)

	if cfg.empty() {
		if cfg.fromFile || explicitPath {
			return macOSSettings{}, cfg.incomplete()
		}
		return macOSSettings{}, ErrMacOSNotConfigured
	}
	if err := cfg.validate(); err != nil {
		return macOSSettings{}, err
	}
	return cfg, nil
}

func overrideNonEmpty(dst *string, envVal string) {
	if strings.TrimSpace(envVal) != "" {
		*dst = envVal
	}
}

func readMacOSFile(path string) (macOSSettings, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return macOSSettings{}, fmt.Errorf("macOS APNs config file %q: %w", path, err)
	}
	var fileCfg macOSFileConfig
	if err := json.Unmarshal(data, &fileCfg); err != nil {
		return macOSSettings{}, fmt.Errorf("macOS APNs config file %q is invalid JSON: %w", path, err)
	}
	return macOSSettings{
		KeyFile: fileCfg.KeyFile,
		KeyPEM:  fileCfg.Key,
		KeyID:   fileCfg.KeyID,
		TeamID:  fileCfg.TeamID,
		Topic:   fileCfg.Topic,
	}, nil
}

func (c macOSSettings) empty() bool {
	return c.KeyFile == "" && c.KeyPEM == "" && c.KeyID == "" && c.TeamID == "" && c.Topic == ""
}

func (c macOSSettings) missing() []string {
	var missing []string
	if c.KeyFile == "" && c.KeyPEM == "" {
		missing = append(missing, "key file or key PEM ("+envMacKeyFile+" or "+envMacKey+")")
	}
	if c.KeyID == "" {
		missing = append(missing, "key id ("+envMacKeyID+")")
	}
	if c.TeamID == "" {
		missing = append(missing, "team id ("+envMacTeamID+")")
	}
	if c.Topic == "" {
		missing = append(missing, "topic ("+envMacTopic+")")
	}
	return missing
}

func (c macOSSettings) incomplete() error {
	return fmt.Errorf("macOS APNs configuration is incomplete: missing %s", strings.Join(c.missing(), ", "))
}

func (c macOSSettings) validate() error {
	if missing := c.missing(); len(missing) > 0 {
		return c.incomplete()
	}
	return nil
}

// parseAuthKey loads the macOS .p8. A key file is preferred when both a path and
// a PEM are set. The official embedded key is never consulted.
func (c macOSSettings) parseAuthKey() (*ecdsa.PrivateKey, error) {
	if c.KeyFile != "" {
		key, err := token.AuthKeyFromFile(c.KeyFile)
		if err != nil {
			return nil, fmt.Errorf("macOS APNs key file %q is invalid: %w", c.KeyFile, err)
		}
		return key, nil
	}
	key, err := token.AuthKeyFromBytes([]byte(c.KeyPEM))
	if err != nil {
		return nil, fmt.Errorf("macOS APNs key PEM is invalid: %w", err)
	}
	return key, nil
}

func macOSRootCAs() (*x509.CertPool, error) {
	var rootCAs *x509.CertPool
	var err error
	if runtime.GOOS == "windows" {
		rootCAs = x509.NewCertPool()
	} else {
		rootCAs, err = x509.SystemCertPool()
		if err != nil {
			return nil, err
		}
	}
	for _, ca := range apnsCAs {
		rootCAs.AppendCertsFromPEM([]byte(ca))
	}
	return rootCAs, nil
}

func newMacOSClient(authKey *ecdsa.PrivateKey, keyID, teamID string, rootCAs *x509.CertPool) *apns2.Client {
	return &apns2.Client{
		Token: &token.Token{
			AuthKey: authKey,
			KeyID:   keyID,
			TeamID:  teamID,
		},
		HTTPClient: &http.Client{
			Transport: &http2.Transport{
				DialTLS: apns2.DialTLS,
				TLSClientConfig: &tls.Config{
					RootCAs: rootCAs,
				},
			},
			Timeout: apns2.HTTPClientTimeout,
		},
		Host: apns2.HostProduction,
	}
}

func acquireMacClient() (*apns2.Client, string, error) {
	macMu.RLock()
	ch := macClients
	notificationTopic := macTopic
	err := macErr
	macMu.RUnlock()
	if err != nil {
		return nil, "", err
	}
	if ch == nil || notificationTopic == "" {
		return nil, "", ErrMacOSNotConfigured
	}
	client := <-ch
	ch <- client
	return client, notificationTopic, nil
}

func officialClient() *apns2.Client {
	client := <-clients
	clients <- client
	return client
}

// selectClient chooses the APNs client and topic for a stored device type.
// macos uses only the macOS pool. Every other value, including ios, watchos,
// and legacy empty records, keeps the original official client and topic rules.
func selectClient(deviceType string) (*apns2.Client, string, error) {
	if strings.ToLower(deviceType) == "macos" {
		return acquireMacClient()
	}
	notificationTopic := topic
	if deviceType == "watchos" {
		notificationTopic = watchOSTopic
	}
	return officialClient(), notificationTopic, nil
}
