package database

import "testing"

func TestParseDeviceRecordKeepsMacOSAndLegacyIOS(t *testing.T) {
	mac := parseDeviceRecord(`{"token":"mac-token","type":"macos","updated_at":9}`)
	if mac.Token != "mac-token" || mac.Type != DeviceTypeMacOS || mac.UpdatedAt != 9 {
		t.Fatalf("macos record = %+v", mac)
	}

	watch := parseDeviceRecord(`{"token":"watch-token","type":"watchos","updated_at":3}`)
	if watch.Token != "watch-token" || watch.Type != DeviceTypeWatchOS || watch.UpdatedAt != 3 {
		t.Fatalf("watchos record = %+v", watch)
	}

	emptyType := parseDeviceRecord(`{"token":"ios-token","type":""}`)
	if emptyType.Token != "ios-token" || emptyType.Type != DeviceTypeIOS {
		t.Fatalf("empty type = %+v", emptyType)
	}

	legacy := parseDeviceRecord("legacy-token")
	if legacy.Token != "legacy-token" || legacy.Type != DeviceTypeIOS {
		t.Fatalf("legacy token = %+v", legacy)
	}
}
