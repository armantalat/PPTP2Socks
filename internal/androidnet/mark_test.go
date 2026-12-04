package androidnet

import "testing"

func TestParseIPRule(t *testing.T) {
	sample := `0:	from all lookup local
10000:	from all fwmark 0xc0000/0xd0000 lookup legacy_system
16000:	from all fwmark 0x10063/0x1ffff iif lo lookup local_network
16000:	from all fwmark 0xd0001/0xdffff iif lo lookup rmnet_data0
16000:	from all fwmark 0x10064/0x1ffff iif lo lookup wlan0
32000:	from all unreachable`

	mark, iface, err := ParseIPRule(sample, "wlan0")
	if err != nil {
		t.Fatalf("ParseIPRule explicit failed: %v", err)
	}
	want := uint32(0x64 | 0x10000 | 0x20000 | 0xC0000)
	if mark != want || iface != "wlan0" {
		t.Fatalf("got mark=0x%x iface=%s, want 0x%x wlan0", mark, iface, want)
	}

	// Auto should prefer wlan0 over rmnet_data0
	markAuto, ifaceAuto, err := ParseIPRule(sample, "auto")
	if err != nil {
		t.Fatalf("ParseIPRule auto failed: %v", err)
	}
	if markAuto != want || ifaceAuto != "wlan0" {
		t.Fatalf("auto got mark=0x%x iface=%s, want 0x%x wlan0", markAuto, ifaceAuto, want)
	}

	// Auto without wlan0 should pick rmnet_data0
	mobileOnly := `16000:	from all fwmark 0xd0001/0xdffff iif lo lookup rmnet_data0`
	markMob, ifaceMob, err := ParseIPRule(mobileOnly, "auto")
	if err != nil {
		t.Fatalf("ParseIPRule mobile auto failed: %v", err)
	}
	if markMob != uint32(0x01|0x10000|0x20000|0xC0000) || ifaceMob != "rmnet_data0" {
		t.Fatalf("mobile auto got mark=0x%x iface=%s", markMob, ifaceMob)
	}
}
