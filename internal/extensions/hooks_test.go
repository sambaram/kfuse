package extensions

import (
	"errors"
	"testing"
)

type fakeHook struct{}

func (fakeHook) TopUps() (float64, float64, error) { return 1, 2, nil }
func (fakeHook) Record(Event)                      {}
func (fakeHook) Close() error                      { return nil }

func TestRegisterAndNew(t *testing.T) {
	if Registered() {
		t.Fatal("unexpected pre-registered factory")
	}
	hook, err := New(Config{})
	if err != nil || hook != nil {
		t.Fatalf("unregistered New = %v, %v", hook, err)
	}

	var gotSpend bool
	Register(func(cfg Config) (Hook, error) {
		gotSpend = cfg.Spend != nil
		return fakeHook{}, nil
	})
	if !Registered() {
		t.Fatal("factory was not registered")
	}
	hook, err = New(Config{Spend: func() float64 { return 0 }})
	if err != nil || hook == nil {
		t.Fatalf("registered New = %v, %v", hook, err)
	}
	if !gotSpend {
		t.Fatal("factory did not receive the spend source")
	}
	if session, daily, err := hook.TopUps(); err != nil || session != 1 || daily != 2 {
		t.Fatalf("fake hook TopUps = %v / %v / %v", session, daily, err)
	}

	wantErr := errors.New("factory failed")
	Register(func(Config) (Hook, error) { return nil, wantErr })
	if _, err := New(Config{}); !errors.Is(err, wantErr) {
		t.Fatalf("factory error = %v", err)
	}
}
