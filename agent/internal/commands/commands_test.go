package commands

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
)

type fakeCommand struct {
	id   string
	data any
	err  error
}

func (f *fakeCommand) ID() string { return f.id }

func (f *fakeCommand) Execute(_ context.Context, _ json.RawMessage) (any, error) {
	return f.data, f.err
}

func TestRegistryRegisterLookup(t *testing.T) {
	reg := NewRegistry()
	cmd := &fakeCommand{id: "system.info", data: map[string]string{"ok": "yes"}}
	if err := reg.Register(cmd); err != nil {
		t.Fatalf("Register: %v", err)
	}
	got, ok := reg.Lookup("system.info")
	if !ok {
		t.Fatal("Lookup(system.info) = miss, want hit")
	}
	if got != Command(cmd) {
		t.Errorf("Lookup returned %v, want the registered command", got)
	}
	if _, ok := reg.Lookup("storage.volumes"); ok {
		t.Error("Lookup(storage.volumes) = hit, want miss")
	}
}

func TestRegistryErrors(t *testing.T) {
	reg := NewRegistry()
	if err := reg.Register(&fakeCommand{id: "system.info"}); err != nil {
		t.Fatalf("Register first: %v", err)
	}
	if err := reg.Register(&fakeCommand{id: "system.info"}); err == nil {
		t.Error("duplicate Register returned nil error, want error")
	}
	if err := reg.Register(nil); err == nil {
		t.Error("Register(nil) returned nil error, want error")
	}
	if err := reg.Register(&fakeCommand{id: ""}); err == nil {
		t.Error("Register(empty ID) returned nil error, want error")
	}
	var nilReg *Registry
	if err := nilReg.Register(&fakeCommand{id: "system.info"}); err == nil {
		t.Error("Register on nil registry returned nil error, want error")
	}
	if _, ok := nilReg.Lookup("system.info"); ok {
		t.Error("Lookup on nil registry returned hit, want miss")
	}
}

func TestFakeCommandExecute(t *testing.T) {
	wantErr := errors.New("boom")
	cmd := &fakeCommand{id: "system.info", err: wantErr}
	if _, err := cmd.Execute(context.Background(), json.RawMessage(`{}`)); !errors.Is(err, wantErr) {
		t.Errorf("Execute error = %v, want %v", err, wantErr)
	}
}
