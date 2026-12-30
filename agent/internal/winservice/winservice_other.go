//go:build !windows

package winservice

// notServiceAPI is the off-Windows control surface: every
// process is a foreground process, so Main always reports
// handled=false and callers run in the foreground.
type notServiceAPI struct{}

func (notServiceAPI) Dispatch(main func()) error { return ErrNotService }

func (notServiceAPI) RegisterHandler(handler func(control uint32)) (uintptr, error) {
	return 0, ErrNotService
}

func (notServiceAPI) SetStatus(handle uintptr, status Status) error {
	return ErrNotService
}

func platformAPI() API { return notServiceAPI{} }
