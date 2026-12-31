package networkinterfaces

import (
	"context"
	"encoding/json"
	"testing"
)

// On a real Linux host the command must succeed and stay inside
// its envelope invariants. Content assertions stay structural:
// CI runners are not the installed-system proof.
func TestLinuxLiveEnumeration(t *testing.T) {
	executed, err := New().Execute(context.Background(), json.RawMessage(`{"include_mac_address":true}`))
	if err != nil {
		t.Fatal(err)
	}
	rendered := executed.(Data)
	if rendered.Partial != (len(rendered.Unavailable) > 0) {
		t.Errorf("partial inconsistent: %+v", rendered.Envelope)
	}
	previous := ""
	for _, item := range rendered.Interfaces {
		if len(item.ID) != 32 {
			t.Errorf("interface_id = %q", item.ID)
		}
		if item.ID < previous {
			t.Errorf("interfaces not sorted by interface_id")
		}
		previous = item.ID
		if !validName(item.Name) {
			t.Errorf("invalid name emitted: %q", item.Name)
		}
	}
}
