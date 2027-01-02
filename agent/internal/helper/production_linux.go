//go:build linux

package helper

import (
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"strconv"

	"github.com/sealrun/sealrun-agent/agent/internal/paths"
)

// ProductionConfig resolves the pinned Linux locations and
// identities: anchors/allowlist under /etc/sealrun-helper,
// state+audit under /var/lib/sealrun-helper, socket at
// /run/sealrun-helper/helper.sock, agent uid/gid resolved from
// the pinned sealrun account/group names. The production
// controller is the real systemd backend (issue #41): it
// speaks the system-bus D-Bus protocol with stdlib only and
// fails closed through typed outcomes until the polkit rule
// is installed by Linux packaging (#42). No environment
// variable is read for any security decision.
func ProductionConfig() (*Config, error) {
	configDir, err := paths.HelperConfigDir()
	if err != nil {
		return nil, err
	}
	stateDir, err := paths.HelperStateDir()
	if err != nil {
		return nil, err
	}
	socketPath, err := paths.HelperSocketPath()
	if err != nil {
		return nil, err
	}
	publicKeyPath, err := paths.HelperPublicKeyPath()
	if err != nil {
		return nil, err
	}
	agentUser, err := user.Lookup("sealrun")
	if err != nil {
		return nil, fmt.Errorf("agent account sealrun cannot be resolved")
	}
	agentUID, err := strconv.ParseUint(agentUser.Uid, 10, 32)
	if err != nil {
		return nil, fmt.Errorf("agent uid is malformed")
	}
	agentGroup, err := user.LookupGroup("sealrun")
	if err != nil {
		return nil, fmt.Errorf("agent group sealrun cannot be resolved")
	}
	agentGID, err := strconv.ParseUint(agentGroup.Gid, 10, 32)
	if err != nil {
		return nil, fmt.Errorf("agent gid is malformed")
	}
	// Ownership pin: group sealrun always. The owner half is
	// root when running as root (the merged root path), else
	// this process's uid: the dedicated helper user chgrps
	// its socket to sealrun through its supplementary group
	// membership (Linux packaging fix D) instead of chasing
	// root ownership it cannot obtain.
	socketUID := int64(os.Geteuid())
	if os.Geteuid() == 0 {
		socketUID = 0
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
	updatesBackend := newUpdatesBackend(&linuxUpdatesDriver{newTransport: dialSystemBus})
	updatesBackend.reboot = &linuxRebootInitiator{newTransport: dialSystemBus}
	opsBackend := newProductionOperationBackendWithUpdates(
		newServiceControlBackend(&linuxServiceDriver{newTransport: dialSystemBus}),
		&linuxRebootInitiator{newTransport: dialSystemBus},
		newTerminateBackend(newLinuxTerminateDriver()),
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
		SocketPath:                socketPath,
		AgentUID:                  uint32(agentUID),
		AgentGID:                  uint32(agentGID),
		SelfUID:                   uint32(os.Geteuid()),
		SelfUIDKnown:              true,
		SocketUID:                 socketUID,
		SocketGID:                 int64(agentGID),
		Controller:                newSystemdController(),
	}, nil
}
