package logsquery

// The production Windows wiring: native Event Log
// queries through the standard-library lazy-DLL binding.

func hostBackend() Backend {
	return newWindowsBackend()
}
