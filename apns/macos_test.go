package apns

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sideshow/apns2"
)

func isolateMacOSConfig(t *testing.T) {
	t.Helper()
	t.Chdir(t.TempDir())
	for _, name := range []string{envMacKeyFile, envMacKey, envMacKeyID, envMacTeamID, envMacTopic, envMacConfig} {
		t.Setenv(name, "")
	}
	t.Cleanup(func() {
		_ = ReloadMacOS(1)
	})
	if err := ReloadMacOS(1); !errors.Is(err, ErrMacOSNotConfigured) {
		t.Fatalf("reset macOS APNs: %v", err)
	}
}

func generateTestAuthKeyPEM(t *testing.T) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate test key: %v", err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatalf("marshal test key: %v", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
}

func writeTestAuthKeyFile(t *testing.T, dir string) string {
	t.Helper()
	path := filepath.Join(dir, "AuthKey_TESTONLY.p8")
	if err := os.WriteFile(path, generateTestAuthKeyPEM(t), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func setMacPlaceholders(t *testing.T, keyFile, keyPEM string) {
	t.Helper()
	t.Setenv(envMacKeyFile, keyFile)
	t.Setenv(envMacKey, keyPEM)
	t.Setenv(envMacKeyID, "YOUR_KEY_ID")
	t.Setenv(envMacTeamID, "YOUR_TEAM_ID")
	t.Setenv(envMacTopic, "me.example.YourMacApp")
}

func assertOfficialRoute(t *testing.T, deviceType, wantTopic string) {
	t.Helper()
	client, gotTopic, err := selectClient(deviceType)
	if err != nil {
		t.Fatalf("select %s: %v", deviceType, err)
	}
	if client == nil || client.Token == nil || client.Token.AuthKey == nil {
		t.Fatalf("select %s returned an empty official client", deviceType)
	}
	if gotTopic != wantTopic || client.Token.KeyID != keyID || client.Token.TeamID != teamID {
		t.Fatalf("device type %s did not keep the official APNs client and topic", deviceType)
	}
}

func selectWithin(t *testing.T, deviceType string) (*apns2.Client, string) {
	t.Helper()
	type result struct {
		client *apns2.Client
		topic  string
		err    error
	}
	ch := make(chan result, 1)
	go func() {
		client, topic, err := selectClient(deviceType)
		ch <- result{client, topic, err}
	}()
	select {
	case res := <-ch:
		if res.err != nil {
			t.Fatalf("select %s: %v", deviceType, res.err)
		}
		if res.client == nil || res.client.Token == nil || res.client.Token.AuthKey == nil {
			t.Fatalf("select %s returned an empty client", deviceType)
		}
		return res.client, res.topic
	case <-time.After(2 * time.Second):
		t.Fatalf("select %s blocked", deviceType)
		return nil, ""
	}
}

func TestMacOSAbsentKeepsOfficialRoutes(t *testing.T) {
	isolateMacOSConfig(t)
	t.Setenv(envMacKeyID, "   ")

	if err := ReloadMacOS(1); !errors.Is(err, ErrMacOSNotConfigured) {
		t.Fatalf("expected not configured, got %v", err)
	}
	if err := MacOSReady(); !errors.Is(err, ErrMacOSNotConfigured) {
		t.Fatalf("MacOSReady: %v", err)
	}
	_, _, err := selectClient("macos")
	if !errors.Is(err, ErrMacOSNotConfigured) {
		t.Fatalf("macos select: %v", err)
	}
	_, _, err = selectClient("MacOS")
	if !errors.Is(err, ErrMacOSNotConfigured) {
		t.Fatalf("MacOS select: %v", err)
	}
	assertOfficialRoute(t, "", topic)
	assertOfficialRoute(t, "ios", topic)
	assertOfficialRoute(t, "IOS", topic)
	assertOfficialRoute(t, "watchos", watchOSTopic)
}

func TestMacOSIncompleteDoesNotFallBack(t *testing.T) {
	isolateMacOSConfig(t)
	t.Setenv(envMacKeyID, "YOUR_KEY_ID")
	err := ReloadMacOS(1)
	if err == nil || errors.Is(err, ErrMacOSNotConfigured) || !strings.Contains(err.Error(), "incomplete") {
		t.Fatalf("expected incomplete configuration, got %v", err)
	}
	if !strings.Contains(err.Error(), "topic") || !strings.Contains(err.Error(), "team id") || !strings.Contains(err.Error(), "key file") {
		t.Fatalf("incomplete error should name the missing fields: %v", err)
	}
	_, _, macErr := selectClient("macos")
	if macErr == nil || errors.Is(macErr, ErrMacOSNotConfigured) {
		t.Fatalf("macos select: %v", macErr)
	}
	assertOfficialRoute(t, "ios", topic)
	assertOfficialRoute(t, "watchos", watchOSTopic)
}

func TestMacOSInvalidKeyDoesNotChangeOfficialClient(t *testing.T) {
	isolateMacOSConfig(t)
	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	bad := filepath.Join(dir, "bad.p8")
	if err := os.WriteFile(bad, []byte("not a key"), 0o600); err != nil {
		t.Fatal(err)
	}
	setMacPlaceholders(t, bad, "")
	err = ReloadMacOS(1)
	if err == nil || !strings.Contains(err.Error(), "invalid") {
		t.Fatalf("expected invalid key, got %v", err)
	}
	if MacOSReady() == nil {
		t.Fatal("macos ready after invalid key")
	}
	assertOfficialRoute(t, "ios", topic)
	assertOfficialRoute(t, "watchos", watchOSTopic)
	_, _, macErr := selectClient("macos")
	if macErr == nil || !strings.Contains(macErr.Error(), "invalid") {
		t.Fatalf("macos select: %v", macErr)
	}
}

func TestMacOSConfiguredClientIsSeparate(t *testing.T) {
	isolateMacOSConfig(t)
	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	keyPath := writeTestAuthKeyFile(t, dir)
	// A key file wins over a PEM, including a PEM that is not a key.
	setMacPlaceholders(t, keyPath, "not-a-pem")
	if err := ReloadMacOS(1); err != nil {
		t.Fatal(err)
	}
	if err := MacOSReady(); err != nil {
		t.Fatal(err)
	}

	official, officialTopic := selectWithin(t, "ios")
	watch, watchTopic := selectWithin(t, "watchos")
	mac, macTopic := selectWithin(t, "macos")
	macAgain, macTopicAgain := selectWithin(t, "MacOS")

	if officialTopic != topic || official.Token.KeyID != keyID || official.Token.TeamID != teamID {
		t.Fatal("ios delivery did not keep the official APNs client and topic")
	}
	if watchTopic != watchOSTopic || watch.Token.KeyID != keyID || watch.Token.TeamID != teamID {
		t.Fatal("watchOS delivery did not keep the official APNs client and topic")
	}
	if mac.Token.KeyID != "YOUR_KEY_ID" || mac.Token.TeamID != "YOUR_TEAM_ID" || macTopic != "me.example.YourMacApp" {
		t.Fatalf("macos route topic=%s key=%s team=%s", macTopic, mac.Token.KeyID, mac.Token.TeamID)
	}
	if macAgain.Token.KeyID != mac.Token.KeyID || macTopicAgain != macTopic {
		t.Fatal("second macos selection did not reuse the macOS pool")
	}
	if mac.Token.KeyID == keyID || mac.Token.TeamID == teamID || mac.Token.AuthKey.Equal(official.Token.AuthKey) {
		t.Fatal("macos delivery reused official APNs credentials")
	}
	if watch.Token.AuthKey.Equal(mac.Token.AuthKey) {
		t.Fatal("watchOS delivery reused the macOS APNs key")
	}

	if err := ReCreateAPNS(2); err != nil {
		t.Fatal(err)
	}
	assertOfficialRoute(t, "ios", topic)
	again, againTopic := selectWithin(t, "macos")
	if againTopic != "me.example.YourMacApp" || again.Token.KeyID != "YOUR_KEY_ID" || again.Token.AuthKey.Equal(official.Token.AuthKey) {
		t.Fatal("recreating the official pool changed macOS delivery")
	}
}

func TestMacOSConfigFileEnvOverrideAndPEM(t *testing.T) {
	isolateMacOSConfig(t)
	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	keyPath := writeTestAuthKeyFile(t, dir)
	body := `{
		"key_file": "` + keyPath + `",
		"key_id": "FILE_KEY_ID",
		"team_id": "YOUR_TEAM_ID",
		"topic": "me.example.FromFile"
	}`
	if err := os.WriteFile(filepath.Join(dir, defaultMacConfigFile), []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := ReloadMacOS(1); err != nil {
		t.Fatal(err)
	}
	mac, macTopic := selectWithin(t, "macos")
	if macTopic != "me.example.FromFile" || mac.Token.KeyID != "FILE_KEY_ID" || mac.Token.TeamID != "YOUR_TEAM_ID" {
		t.Fatalf("file route topic=%s key=%s team=%s", macTopic, mac.Token.KeyID, mac.Token.TeamID)
	}
	official, _ := selectWithin(t, "ios")
	if mac.Token.AuthKey.Equal(official.Token.AuthKey) || mac.Token.KeyID == keyID {
		t.Fatal("file-configured macos client reused official credentials")
	}

	t.Setenv(envMacTopic, "me.example.YourMacApp")
	t.Setenv(envMacKeyID, "YOUR_KEY_ID")
	if err := ReloadMacOS(1); err != nil {
		t.Fatal(err)
	}
	mac, macTopic = selectWithin(t, "macos")
	if macTopic != "me.example.YourMacApp" || mac.Token.KeyID != "YOUR_KEY_ID" || mac.Token.TeamID != "YOUR_TEAM_ID" {
		t.Fatalf("overridden route topic=%s key=%s team=%s", macTopic, mac.Token.KeyID, mac.Token.TeamID)
	}

	if err := os.Remove(filepath.Join(dir, defaultMacConfigFile)); err != nil {
		t.Fatal(err)
	}
	t.Setenv(envMacKeyFile, "")
	t.Setenv(envMacConfig, "")
	t.Setenv(envMacKey, string(generateTestAuthKeyPEM(t)))
	t.Setenv(envMacKeyID, "YOUR_KEY_ID")
	t.Setenv(envMacTeamID, "YOUR_TEAM_ID")
	t.Setenv(envMacTopic, "me.example.YourMacApp")
	if err := ReloadMacOS(1); err != nil {
		t.Fatal(err)
	}
	// Drop the PEM before later failure output can include it.
	t.Setenv(envMacKey, "")
	// Removing the env var does not unload the client already built from it.
	mac, macTopic = selectWithin(t, "macos")
	official, _ = selectWithin(t, "ios")
	if macTopic != "me.example.YourMacApp" || mac.Token.KeyID != "YOUR_KEY_ID" || mac.Token.TeamID != "YOUR_TEAM_ID" {
		t.Fatalf("pem route topic=%s key=%s team=%s", macTopic, mac.Token.KeyID, mac.Token.TeamID)
	}
	if mac.Token.AuthKey.Equal(official.Token.AuthKey) || mac.Token.KeyID == keyID || mac.Token.TeamID == teamID {
		t.Fatal("pem-configured macos client reused official credentials")
	}
}

func TestMacOSExplicitConfigMustBeReadable(t *testing.T) {
	isolateMacOSConfig(t)
	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv(envMacConfig, filepath.Join(dir, "missing.json"))
	t.Setenv(envMacKeyID, "YOUR_KEY_ID")
	t.Setenv(envMacTeamID, "YOUR_TEAM_ID")
	t.Setenv(envMacTopic, "me.example.YourMacApp")
	err = ReloadMacOS(1)
	if err == nil || errors.Is(err, ErrMacOSNotConfigured) || !strings.Contains(err.Error(), "config file") {
		t.Fatalf("expected unreadable config file, got %v", err)
	}
	if _, _, macErr := selectClient("macos"); macErr == nil {
		t.Fatal("macos selected a client without a readable config file")
	}
	assertOfficialRoute(t, "ios", topic)
	assertOfficialRoute(t, "watchos", watchOSTopic)
}

func TestEmptyMacOSFileIsIncomplete(t *testing.T) {
	isolateMacOSConfig(t)
	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, defaultMacConfigFile), []byte(`{}`), 0o600); err != nil {
		t.Fatal(err)
	}
	err = ReloadMacOS(1)
	if err == nil || errors.Is(err, ErrMacOSNotConfigured) || !strings.Contains(err.Error(), "incomplete") {
		t.Fatalf("expected incomplete file, got %v", err)
	}
	assertOfficialRoute(t, "ios", topic)
}

func TestExampleMacOSFilesArePlaceholders(t *testing.T) {
	exampleJSON, err := filepath.Abs("../macos-apns.example.json")
	if err != nil {
		t.Fatal(err)
	}
	exampleEnv, err := filepath.Abs("../.env.macos.example")
	if err != nil {
		t.Fatal(err)
	}
	readme, err := filepath.Abs("../README.md")
	if err != nil {
		t.Fatal(err)
	}
	apiDoc, err := filepath.Abs("../docs/API_V2.md")
	if err != nil {
		t.Fatal(err)
	}

	keyFragment := apnsPrivateKey
	if i := strings.Index(keyFragment, "\n"); i >= 0 {
		keyFragment = keyFragment[i+1:]
	}
	if i := strings.Index(keyFragment, "\n"); i >= 0 {
		keyFragment = keyFragment[:i]
	}

	placeholders := []string{"YOUR_KEY_ID", "YOUR_TEAM_ID", "me.example.YourMacApp", "/path/to/AuthKey_XXXXXXXXXX.p8"}
	for _, path := range []string{exampleJSON, exampleEnv, readme} {
		body, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		assertNoSecretMaterial(t, path, string(body), keyFragment)
		for _, needle := range placeholders {
			if !strings.Contains(string(body), needle) {
				t.Fatalf("%s is missing placeholder %s", path, needle)
			}
		}
	}
	apiBody, err := os.ReadFile(apiDoc)
	if err != nil {
		t.Fatal(err)
	}
	assertNoSecretMaterial(t, apiDoc, string(apiBody), keyFragment)
	if !strings.Contains(string(apiBody), "macos") || !strings.Contains(string(apiBody), envMacKeyFile) {
		t.Fatalf("%s does not document macos configuration", apiDoc)
	}

	isolateMacOSConfig(t)
	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	exampleCopy, err := os.ReadFile(exampleJSON)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "macos-apns.example.json"), exampleCopy, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := ReloadMacOS(1); !errors.Is(err, ErrMacOSNotConfigured) {
		t.Fatalf("example filename was treated as live config: %v", err)
	}

	t.Setenv(envMacConfig, exampleJSON)
	err = ReloadMacOS(1)
	if err == nil {
		t.Fatal("placeholder example config enabled macOS delivery")
	}
	if MacOSReady() == nil {
		t.Fatal("macos became ready from the example file")
	}
	assertOfficialRoute(t, "ios", topic)
	assertOfficialRoute(t, "watchos", watchOSTopic)
}

func assertNoSecretMaterial(t *testing.T, path, body, keyFragment string) {
	t.Helper()
	if strings.Contains(body, "BEGIN PRIVATE KEY") || strings.Contains(body, "BEGIN EC PRIVATE KEY") || (keyFragment != "" && strings.Contains(body, keyFragment)) {
		t.Fatalf("%s contains private key material", path)
	}
	if strings.Contains(body, keyID) || strings.Contains(body, teamID) || strings.Contains(body, topic) || strings.Contains(body, watchOSTopic) {
		t.Fatalf("%s contains official APNs identifiers", path)
	}
}
