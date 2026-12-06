package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/finb/bark-server/v2/apns"
	"github.com/finb/bark-server/v2/database"
)

func useTempConfigDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	t.Chdir(dir)
	for _, name := range []string{
		"BARK_MACOS_APNS_KEY_FILE",
		"BARK_MACOS_APNS_KEY",
		"BARK_MACOS_APNS_KEY_ID",
		"BARK_MACOS_APNS_TEAM_ID",
		"BARK_MACOS_APNS_TOPIC",
		"BARK_MACOS_APNS_CONFIG",
	} {
		t.Setenv(name, "")
	}
	t.Cleanup(func() {
		if deviceToken != "" {
			_, _ = db.SaveDeviceTokenByKey(key, deviceToken, database.DeviceTypeIOS)
		} else {
			_ = db.DeleteDeviceByKey(key)
		}
		_ = apns.ReloadMacOS(1)
	})
	if err := apns.ReloadMacOS(1); !errors.Is(err, apns.ErrMacOSNotConfigured) {
		t.Fatalf("reset macOS APNs: %v", err)
	}
	return dir
}

func writeRegistrationKey(t *testing.T, dir string) string {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	encoded := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	path := filepath.Join(dir, "AuthKey_TESTONLY.p8")
	if err := os.WriteFile(path, encoded, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func enableTestMacOS(t *testing.T, dir string) {
	t.Helper()
	t.Setenv("BARK_MACOS_APNS_KEY_FILE", writeRegistrationKey(t, dir))
	t.Setenv("BARK_MACOS_APNS_KEY_ID", "YOUR_KEY_ID")
	t.Setenv("BARK_MACOS_APNS_TEAM_ID", "YOUR_TEAM_ID")
	t.Setenv("BARK_MACOS_APNS_TOPIC", "me.example.YourMacApp")
	if err := apns.ReloadMacOS(1); err != nil {
		t.Fatal(err)
	}
}

type registerBody struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
	Data    struct {
		DeviceKey   string `json:"device_key"`
		DeviceToken string `json:"device_token"`
		DeviceType  string `json:"device_type"`
	} `json:"data"`
}

func registerRequest(t *testing.T, method, url, body string, asJSON bool) (int, registerBody) {
	t.Helper()
	req, err := http.NewRequest(method, url, bytes.NewBufferString(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Host = "127.0.0.1"
	if asJSON {
		req.Header.Set("Content-Type", "application/json")
	}
	res, err := app.Test(req, 2000)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	raw, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatal(err)
	}
	var parsed registerBody
	if err := json.Unmarshal(raw, &parsed); err != nil {
		t.Fatalf("status %d decode: %v", res.StatusCode, err)
	}
	return res.StatusCode, parsed
}

func registerJSON(t *testing.T, token, deviceType string) (int, registerBody) {
	t.Helper()
	payload := map[string]string{
		"device_key":   key,
		"device_token": token,
	}
	if deviceType != "" {
		payload["device_type"] = deviceType
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	return registerRequest(t, http.MethodPost, "/register", string(raw), true)
}

func TestMacOSRegistrationRefusedWhenUnconfigured(t *testing.T) {
	useTempConfigDir(t)
	status, body := registerJSON(t, "ios-token-aaaa", "ios")
	if status != 200 || body.Data.DeviceType != database.DeviceTypeIOS {
		t.Fatalf("ios register status=%d type=%s message=%s", status, body.Data.DeviceType, body.Message)
	}

	status, body = registerRequest(t, http.MethodGet, "/register?key="+key+"&devicetoken=mac-token-cccc&device_type=macos", "", false)
	if status != 503 || body.Code != 503 || !strings.Contains(body.Message, "macOS APNs is not configured") {
		t.Fatalf("macos register status=%d code=%d message=%s", status, body.Code, body.Message)
	}
	if strings.Contains(body.Message, "me.fin.bark") {
		t.Fatalf("refusal mentioned the official topic: %s", body.Message)
	}

	record, err := db.DeviceTokenByKey(key)
	if err != nil {
		t.Fatal(err)
	}
	if record.Token != "ios-token-aaaa" || record.Type != database.DeviceTypeIOS {
		t.Fatalf("unconfigured macos registration changed the device: %+v", record)
	}
}

func TestOfficialRegistrationSurvivesInvalidMacOSConfig(t *testing.T) {
	dir := useTempConfigDir(t)
	bad := filepath.Join(dir, "bad.p8")
	if err := os.WriteFile(bad, []byte("not a key"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("BARK_MACOS_APNS_KEY_FILE", bad)
	t.Setenv("BARK_MACOS_APNS_KEY_ID", "YOUR_KEY_ID")
	t.Setenv("BARK_MACOS_APNS_TEAM_ID", "YOUR_TEAM_ID")
	t.Setenv("BARK_MACOS_APNS_TOPIC", "me.example.YourMacApp")
	if err := apns.ReloadMacOS(1); err == nil {
		t.Fatal("invalid macOS key was accepted")
	}

	status, body := registerJSON(t, "ios-token-bbbb", "ios")
	if status != 200 || body.Data.DeviceType != database.DeviceTypeIOS || body.Data.DeviceToken != "ios-token-bbbb" {
		t.Fatalf("ios register status=%d body=%+v", status, body)
	}
	status, body = registerJSON(t, "watch-token-bbbb", "WatchOS")
	if status != 200 || body.Data.DeviceType != database.DeviceTypeWatchOS {
		t.Fatalf("watchos register status=%d type=%s message=%s", status, body.Data.DeviceType, body.Message)
	}
	status, body = registerJSON(t, "mac-token-bbbb", "macos")
	if status != 503 || !strings.Contains(body.Message, "macOS APNs") {
		t.Fatalf("macos register status=%d message=%s", status, body.Message)
	}

	record, err := db.DeviceTokenByKey(key)
	if err != nil {
		t.Fatal(err)
	}
	if record.Token != "watch-token-bbbb" || record.Type != database.DeviceTypeWatchOS {
		t.Fatalf("failed macos registration changed the watch: %+v", record)
	}

	status, body = registerJSON(t, "nope-token", "android")
	if status != 400 || !strings.Contains(body.Message, "invalid device type") {
		t.Fatalf("android register status=%d message=%s", status, body.Message)
	}
	record, err = db.DeviceTokenByKey(key)
	if err != nil {
		t.Fatal(err)
	}
	if record.Type != database.DeviceTypeWatchOS || record.Token != "watch-token-bbbb" {
		t.Fatalf("invalid device type changed the device: %+v", record)
	}
}

func TestMacOSRegistrationStoresTypeAndPushDoesNotFallBack(t *testing.T) {
	dir := useTempConfigDir(t)
	enableTestMacOS(t, dir)

	status, body := registerJSON(t, "ios-token-dddd", "")
	if status != 200 || body.Data.DeviceType != database.DeviceTypeIOS {
		t.Fatalf("default register status=%d type=%s message=%s", status, body.Data.DeviceType, body.Message)
	}
	status, body = registerJSON(t, "watch-token-dddd", "watchos")
	if status != 200 || body.Data.DeviceType != database.DeviceTypeWatchOS {
		t.Fatalf("watchos register status=%d type=%s message=%s", status, body.Data.DeviceType, body.Message)
	}

	status, body = registerJSON(t, "mac-token-dddd", "MacOS")
	if status != 200 || body.Code != 200 || body.Data.DeviceType != database.DeviceTypeMacOS || body.Data.DeviceToken != "mac-token-dddd" || body.Data.DeviceKey != key {
		t.Fatalf("macos register status=%d body=%+v", status, body)
	}
	record, err := db.DeviceTokenByKey(key)
	if err != nil {
		t.Fatal(err)
	}
	if record.Type != database.DeviceTypeMacOS || record.Token != "mac-token-dddd" {
		t.Fatalf("stored record = %+v", record)
	}

	for _, name := range []string{
		"BARK_MACOS_APNS_KEY_FILE",
		"BARK_MACOS_APNS_KEY",
		"BARK_MACOS_APNS_KEY_ID",
		"BARK_MACOS_APNS_TEAM_ID",
		"BARK_MACOS_APNS_TOPIC",
		"BARK_MACOS_APNS_CONFIG",
	} {
		t.Setenv(name, "")
	}
	if err := apns.ReloadMacOS(1); !errors.Is(err, apns.ErrMacOSNotConfigured) {
		t.Fatalf("disable after register: %v", err)
	}

	type pushResult struct {
		code int
		err  error
	}
	done := make(chan pushResult, 1)
	go func() {
		code, err := push(map[string]interface{}{
			"device_key":  key,
			"device_type": "ios",
			"title":       "title",
			"body":        "body",
		})
		done <- pushResult{code, err}
	}()
	var result pushResult
	select {
	case result = <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("push blocked; macos delivery may have called APNs")
	}
	if result.err == nil || result.code != 500 || !strings.Contains(result.err.Error(), "macOS APNs is not configured") {
		t.Fatalf("push code=%d err=%v", result.code, result.err)
	}
	if strings.Contains(result.err.Error(), "me.fin.bark") {
		t.Fatalf("push fell back to the official topic: %v", result.err)
	}

	record, err = db.DeviceTokenByKey(key)
	if err != nil {
		t.Fatal(err)
	}
	if record.Type != database.DeviceTypeMacOS || record.Token != "mac-token-dddd" {
		t.Fatalf("push mutated the macos device: %+v", record)
	}
}

func TestMacOSPushRefusesPartialConfig(t *testing.T) {
	dir := useTempConfigDir(t)
	enableTestMacOS(t, dir)
	status, body := registerJSON(t, "mac-token-eeee", "macos")
	if status != 200 || body.Data.DeviceType != database.DeviceTypeMacOS {
		t.Fatalf("register status=%d message=%s", status, body.Message)
	}

	t.Setenv("BARK_MACOS_APNS_TOPIC", "")
	if err := apns.ReloadMacOS(1); err == nil || !strings.Contains(err.Error(), "incomplete") {
		t.Fatalf("partial config: %v", err)
	}

	type pushResult struct {
		code int
		err  error
	}
	done := make(chan pushResult, 1)
	go func() {
		code, err := push(map[string]interface{}{
			"device_key": key,
			"title":      "title",
			"body":       fmt.Sprintf("body-%s", database.DeviceTypeMacOS),
		})
		done <- pushResult{code, err}
	}()
	var result pushResult
	select {
	case result = <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("push blocked; macos delivery may have called APNs")
	}
	if result.err == nil || result.code != 500 || !strings.Contains(result.err.Error(), "incomplete") {
		t.Fatalf("push code=%d err=%v", result.code, result.err)
	}
	record, err := db.DeviceTokenByKey(key)
	if err != nil {
		t.Fatal(err)
	}
	if record.Token != "mac-token-eeee" || record.Type != database.DeviceTypeMacOS {
		t.Fatalf("partial config push mutated the device: %+v", record)
	}
}
