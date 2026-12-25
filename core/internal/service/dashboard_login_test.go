package service

import (
	"strings"
	"testing"
)

// The dashboard never opens to other devices without a login: settings
// that would do it are refused.
func TestDashboardNeedsLoginToOpen(t *testing.T) {
	d := newTestDaemon(t)
	cfg := d.config()
	cfg.Dashboard.Listen = "0.0.0.0:10820"
	if _, err := d.updateSettings(cfg, nil, nil); err == nil || !strings.Contains(err.Error(), "username and password") {
		t.Fatalf("opening the dashboard without a login must be refused, got %v", err)
	}
	cfg.Dashboard.Username = "admin"
	password := "a long password"
	if _, err := d.updateSettings(cfg, &password, nil); err != nil {
		t.Fatalf("with a login it may open: %v", err)
	}
}
