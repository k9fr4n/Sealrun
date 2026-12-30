//go:build !windows

package winservice

// logEventPlatform is a no-op off Windows: there is no
// Event Log to report to and foreground stderr remains the
// operator channel, exactly as on Linux today.
func logEventPlatform(source string, id uint32, severity uint16, strings []string) {
}
