package config

import (
	"strings"
	"testing"
)

func TestSNISpoofDefaults(t *testing.T) {
	def := Default()
	if def.Network.SNISpoof != "" {
		t.Fatalf("network.sni_spoof defaults to %q, want empty (auto)", def.Network.SNISpoof)
	}
	if len(def.Network.SNISpoofNames) == 0 || def.Network.SNISpoofNames[0] != "chatgpt.com" {
		t.Fatalf("the default fake names are %v", def.Network.SNISpoofNames)
	}
	if def.Network.SNISpoofMethod != "hellostart" || def.Network.SNISpoofTTL != 0 {
		t.Fatalf("the default method and TTL are %q and %d", def.Network.SNISpoofMethod, def.Network.SNISpoofTTL)
	}
	if err := def.Validate(); err != nil {
		t.Fatalf("the defaults do not validate: %v", err)
	}
}

func TestSNISpoofValidation(t *testing.T) {
	tests := []struct {
		name  string
		spoof string
		names []string
		meth  string
		ttl   int
		want  string
	}{
		{"auto", "auto", nil, "", 0, ""},
		{"on", "on", []string{"chatgpt.com"}, "clienthello", 64, ""},
		{"off", "off", nil, "hostname", 255, ""},
		{"a wrong mode", "yes", nil, "", 0, "network.sni_spoof"},
		{"an address as a name", "on", []string{"192.0.2.1"}, "", 0, "network.sni_spoof_names"},
		{"a name with a space", "on", []string{"chat gpt.com"}, "", 0, "network.sni_spoof_names"},
		{"four names", "on", []string{"a.example", "b.example", "c.example", "d.example"}, "", 0, "network.sni_spoof_names"},
		{"a wrong method", "on", nil, "hex", 0, "network.sni_spoof_method"},
		{"a TTL of 256", "on", nil, "", 256, "network.sni_spoof_ttl"},
		{"a negative TTL", "on", nil, "", -1, "network.sni_spoof_ttl"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := Default()
			cfg.Network.SNISpoof = tt.spoof
			cfg.Network.SNISpoofNames = tt.names
			cfg.Network.SNISpoofMethod = tt.meth
			cfg.Network.SNISpoofTTL = tt.ttl
			err := cfg.Validate()
			switch {
			case tt.want == "" && err != nil:
				t.Fatalf("refused: %v", err)
			case tt.want != "" && (err == nil || !strings.Contains(err.Error(), tt.want)):
				t.Fatalf("error %v, want one naming %q", err, tt.want)
			}
		})
	}
}

// The settings survive a save and a load, and a file without them gets the
// defaults.
func TestSNISpoofRoundTrip(t *testing.T) {
	dir := t.TempDir()
	path := dir + "/config.json"
	cfg := Default()
	cfg.Network.SNISpoof = "on"
	cfg.Network.SNISpoofNames = []string{"www.chess.com"}
	cfg.Network.SNISpoofTTL = 7
	if err := Save(path, cfg); err != nil {
		t.Fatal(err)
	}
	got, _, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if got.Network.SNISpoof != "on" || len(got.Network.SNISpoofNames) != 1 ||
		got.Network.SNISpoofNames[0] != "www.chess.com" || got.Network.SNISpoofTTL != 7 {
		t.Fatalf("the settings did not survive: %+v", got.Network)
	}
}
