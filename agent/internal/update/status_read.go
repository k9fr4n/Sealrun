package update

import (
	"os"

	"github.com/sealrun/sealrun-agent/agent/internal/paths"
)

// ReadStatus reads agent update state and the helper status
// mirror without creating or modifying anything (the
// read-only update status form).
func ReadStatus(stateDir, mirrorPath string, ownBuild uint64, ownValid bool) Status {
	s := Status{
		Enabled:  ownValid && ownBuild > 0,
		OwnBuild: ownBuild,
		Phase:    "idle", LastOutcome: OutcomeNone,
	}
	if data, err := readGuarded(paths.UpdateStatePath(stateDir), 1<<20); err == nil {
		if st, ok := decodeState(data); ok {
			s.HighWaterBuild = max(st.HighWaterBuild, s.HighWaterBuild)
			s.InstalledBuild = st.InstalledBuild
			s.PreviousBuild = st.PreviousBuild
			s.FailedBuild = st.FailedBuild
			s.Phase = st.Phase
			s.LastOutcome = st.LastOutcome
		} else {
			s.Corrupt = true
		}
	} else if !os.IsNotExist(err) {
		s.Corrupt = true
	}
	if m := readMirrorFile(mirrorPath); m != nil {
		s.MirrorPhase = m.Phase
		if m.HighWaterBuild > s.HighWaterBuild {
			s.HighWaterBuild = m.HighWaterBuild
		}
	}
	return s
}

func max(a, b uint64) uint64 {
	if a > b {
		return a
	}
	return b
}
