package logsquery

// The production Linux wiring: the bounded tail reader
// over the enumerated log files only.

func hostBackend() Backend {
	return newLinuxBackend()
}
