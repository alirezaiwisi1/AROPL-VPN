package service

import (
	"bytes"
	"io"
	"strings"
	"sync"
	"testing"

	"github.com/armanlife/arman-vpn-client/core/internal/config"
	"github.com/armanlife/arman-vpn-client/core/internal/hellosplit"
	"github.com/armanlife/arman-vpn-client/core/internal/logx"
	"github.com/armanlife/arman-vpn-client/core/internal/tlsdecoy"
)

// syncLog catches the lines written while a test runs.
type syncLog struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (w *syncLog) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.b.Write(p)
}

func (w *syncLog) String() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.b.String()
}

// A manual ClientHello split hides the decoy: with SNI spoofing on, the
// decoy wins, the split is turned off, and one line says so.
func TestSpoofOnWinsOverHelloSplit(t *testing.T) {
	var logs syncLog
	logx.SetOutput(&logs)
	t.Cleanup(func() {
		logx.SetOutput(io.Discard)
		_ = configureAPIRelay(config.Network{})
	})
	hellosplit.Set(hellosplit.SNI)
	n := config.Network{
		SNISpoof:      string(tlsdecoy.ModeOn),
		SNISpoofNames: []string{"www.example.com"},
		HelloSplit:    hellosplit.SNI,
	}
	if err := configureAPIRelay(n); err != nil {
		t.Fatal(err)
	}
	if got := tlsdecoy.Current().Mode; got != tlsdecoy.ModeOn {
		t.Fatalf("spoof mode = %q, want on", got)
	}
	if got := hellosplit.Mode(); got != hellosplit.Off {
		t.Fatalf("hello split = %q, want off", got)
	}
	if lines := strings.Count(logs.String(), "only the spoof runs"); lines != 1 {
		t.Fatalf("%d warning lines, want 1:\n%s", lines, logs.String())
	}
}

// A split that is already off, or Auto, is not a conflict: no warning, and
// the split keeps its mode.
func TestSpoofOnLeavesAutoSplitAlone(t *testing.T) {
	var logs syncLog
	logx.SetOutput(&logs)
	t.Cleanup(func() {
		logx.SetOutput(io.Discard)
		_ = configureAPIRelay(config.Network{})
	})
	for _, mode := range []string{hellosplit.Auto, hellosplit.Off} {
		hellosplit.Set(mode)
		n := config.Network{SNISpoof: string(tlsdecoy.ModeOn), HelloSplit: mode}
		if err := configureAPIRelay(n); err != nil {
			t.Fatal(err)
		}
		if got := hellosplit.Mode(); got != mode {
			t.Errorf("%q: hello split turned into %q", mode, got)
		}
	}
	if strings.Contains(logs.String(), "only the spoof runs") {
		t.Fatalf("a warning for a split that does not conflict:\n%s", logs.String())
	}
}
