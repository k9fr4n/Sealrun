//go:build windows

package helper

import (
	"fmt"
	"path/filepath"

	"github.com/sealrun/sealrun-agent/agent/internal/helperipc"
	"github.com/sealrun/sealrun-agent/agent/internal/paths"
)

// ProductionConfig resolves the pinned Windows locations and
// identities: anchors/allowlist under
// %ProgramData%\Sealrun\helper, state+audit under its state
// subdirectory, pipe \\.\pipe\sealrun-helper, agent service
// SID resolved from the NT SERVICE\Sealrun account name at
// startup. The production controller is the real SCM backend
// (issue #41): stdlib lazy-DLL bindings, minimal rights, and
// typed fail-closed outcomes until Windows packaging (#43)
// installs the service identity and SCM rights.
func ProductionConfig() (*Config, error) {
	configDir, err := paths.HelperConfigDir()
	if err != nil {
		return nil, err
	}
	stateDir, err := paths.HelperStateDir()
	if err != nil {
		return nil, err
	}
	agentSID, err := lookupAccountSIDString(`NT SERVICE\Sealrun`)
	if err != nil {
		return nil, fmt.Errorf("agent service account NT SERVICE\\Sealrun cannot be resolved")
	}
	publicKeyPath, err := paths.HelperPublicKeyPath()
	if err != nil {
		return nil, err
	}
	agentConfigDir, err := paths.DefaultConfigDir()
	if err != nil {
		return nil, err
	}
	publicDir, err := paths.HelperPublicKeyDir()
	if err != nil {
		return nil, err
	}
	handoffDir, err := paths.HandoffDir()
	if err != nil {
		return nil, err
	}
	installDir, err := paths.InstallDir()
	if err != nil {
		return nil, err
	}
	updatesBackend := newUpdatesBackend(newNativeUpdatesDriver())
	updatesBackend.reboot = windowsShutdownInitiator{}
	opsBackend := newProductionOperationBackendWithUpdates(
		newServiceControlBackend(&windowsServiceDriver{api: windowsSCMAPI{}}),
		windowsShutdownInitiator{},
		newTerminateBackend(newTerminateDriver()),
		updatesBackend,
	)
	return &Config{
		OperationBackend:          opsBackend.Backend,
		OperationBackendAvailable: opsBackend.Available,
		BindOperationBackend:      opsBackend.bind,
		AnchorsPath:               filepath.Join(configDir, paths.HelperAnchorsFileName),
		MirrorPath:                filepath.Join(configDir, paths.HelperMirrorFileName),
		RevocationEmergencyPath:   filepath.Join(configDir, paths.RevocationsEmergencyFileName),
		UpdateTrustPath:           paths.HelperUpdateTrustPath(configDir),
		UpdateMirrorPath:          paths.HelperUpdateMirrorPath(configDir),
		UpdateStatePath:           paths.HelperUpdateStatePath(stateDir),
		UpdateStatusPath:          paths.HelperUpdateStatusPath(publicDir),
		HandoffDir:                handoffDir,
		InstallDir:                installDir,
		ApprovalPath:              paths.UpdateApprovalPath(agentConfigDir),
		AllowlistPath:             filepath.Join(configDir, paths.HelperAllowlistFileName),
		StatePath:                 filepath.Join(stateDir, paths.HelperStateFileName),
		AuditPath:                 filepath.Join(stateDir, paths.HelperAuditFileName),
		AuditPublicKeyPath:        publicKeyPath,
		PipeName:                  helperipc.WindowsPipePath,
		AgentSID:                  agentSID,
		ExpectedImageName:         "sealrun.exe",
		Controller:                newSCMController(),
	}, nil
}
