package monitor

import (
	"testing"
	"time"
)

func TestScoreAndAlertProblemDevices(t *testing.T) {
	svc := New("192.168.1.0/24")
	now := time.Now().UTC()

	// Seed a known device with risky exposed port (Telnet 23) + new port + high latency.
	id := &internalDev{
		dev: MonitoredDevice{
			IP:            "192.168.1.42",
			MAC:           "AA:BB:CC:11:22:33",
			Vendor:        "Unknown Vendor",
			Online:        true,
			IsKnown:       false,
			LastRTTMs:     300,
			AvgRTTMs:      280,
			ChecksTotal:   5,
			LossPct:       25,
			FlapCount:     3,
			OpenPorts:     []int{23, 80, 5900},
			BaselinePorts: []int{80},
			RiskyOpen:     []int{23, 5900},
			NewPorts:      []int{23, 5900},
		},
	}
	svc.devices[id.dev.IP] = id
	svc.raiseAlertLocked("critical", "mac_change", id.dev.IP, id.dev.MAC, 0,
		"Possible IP Conflict / MAC Spoofing", "MAC changed unexpectedly", now)
	svc.scoreDeviceLocked(id)

	if id.dev.Status != "critical" {
		t.Fatalf("expected critical status, got %q", id.dev.Status)
	}
	if id.dev.ProblemScore != 100 {
		t.Fatalf("expected capped problem score 100, got %d", id.dev.ProblemScore)
	}

	snap := svc.Snapshot()
	if snap.CriticalAlerts != 1 {
		t.Fatalf("expected 1 critical alert, got %d", snap.CriticalAlerts)
	}
	if snap.ProblemDevices != 1 {
		t.Fatalf("expected 1 problem device, got %d", snap.ProblemDevices)
	}

	// Acking the alert clears critical count cleanly.
	afterAck := svc.AckAlert(snap.Alerts[0].ID)
	if afterAck.CriticalAlerts != 0 {
		t.Fatalf("expected 0 critical alerts after ack, got %d", afterAck.CriticalAlerts)
	}

	// Accepting baseline resets new/unknown flags.
	afterBase := svc.AcceptBaseline()
	if len(afterBase.Devices) != 1 || !afterBase.Devices[0].IsKnown {
		t.Fatalf("expected device marked known after AcceptBaseline")
	}
}
