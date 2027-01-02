package helperipc_test

import (
	"reflect"
	"testing"

	"github.com/sealrun/sealrun-agent/agent/internal/helperipc"
)

// TestSoftwareDeploymentHelperOperationsAbsent proves the
// helper operation enum is exactly the merged eight values
// (issue #73): the six long-operation values bound in
// OperationCommands, restart_service, and the legacy
// apply_update. No deployment operation exists, by exact
// equality rather than substring checks.
func TestSoftwareDeploymentHelperOperationsAbsent(t *testing.T) {
	want := map[string]string{
		"start_service":     "service.start",
		"stop_service":      "service.stop",
		"schedule_reboot":   "system.reboot",
		"cancel_reboot":     "system.reboot_cancel",
		"terminate_process": "process.terminate",
		"install_updates":   "updates.install",
	}
	if !reflect.DeepEqual(helperipc.OperationCommands, want) {
		t.Errorf("OperationCommands = %v, want exactly %v", helperipc.OperationCommands, want)
	}
	if helperipc.OperationRestartService != "restart_service" {
		t.Errorf("OperationRestartService = %q, want restart_service", helperipc.OperationRestartService)
	}
	if helperipc.OperationApplyUpdate != "apply_update" {
		t.Errorf("OperationApplyUpdate = %q, want apply_update", helperipc.OperationApplyUpdate)
	}
	// IsOperationName covers only the six long-operation
	// values; the two legacy values stay outside it, for a
	// total enum of exactly eight.
	if helperipc.IsOperationName(helperipc.OperationRestartService) {
		t.Errorf("IsOperationName(restart_service) = true, want false (legacy value)")
	}
	if helperipc.IsOperationName(helperipc.OperationApplyUpdate) {
		t.Errorf("IsOperationName(apply_update) = true, want false (legacy value)")
	}
	for _, name := range []string{
		"install_software", "uninstall_software", "software_install",
		"software_uninstall", "deploy_package", "install_package",
		"deployment_install", "apply_deployment", "rollback_rescue",
		"software.install", "software.uninstall",
	} {
		if helperipc.IsOperationName(name) {
			t.Errorf("IsOperationName(%q) = true; deployment is design-only (issue #73)", name)
		}
	}
}
