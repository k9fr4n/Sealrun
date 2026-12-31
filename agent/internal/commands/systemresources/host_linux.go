package systemresources

import (
	"io"
	"os"
)

func hostSource() source { return linuxSource(readCapped) }

// readCapped reads at most one byte past the cap, so an oversized
// source is seen as such by the parsers.
func readCapped(path string) ([]byte, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	return io.ReadAll(io.LimitReader(file, maxSourceBytes+1))
}
