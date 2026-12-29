//go:build !linux && !windows

package helper

import "fmt"

// Unsupported platforms fail closed everywhere: the helper
// pins a Linux or Windows endpoint only.
func (s *Server) checkIdentity() error {
	return fmt.Errorf("startup check failed (identity): unsupported operating system")
}

func (s *Server) checkTrustNotAgentWritable(path, what string) error {
	return fmt.Errorf("startup check failed (%s): unsupported operating system", what)
}

func (s *Server) listenEndpoint() (endpointListener, error) {
	return nil, fmt.Errorf("unsupported operating system: no pinned helper endpoint")
}
