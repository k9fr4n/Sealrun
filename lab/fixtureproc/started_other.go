//go:build !windows

package main

import (
	"os"
	"strconv"
	"strings"
	"time"
)

// processStartedAt derives this process's start time on Linux
// (S-NEW2, best effort): /proc/self/stat starttime (field 22,
// clock ticks since boot) plus the btime boot epoch from
// /proc/stat, integer-divided at USER_HZ=100 ticks/second and
// truncated to seconds. Where /proc is unavailable or
// unparseable (non-Linux unix), the fallback is time.Now; the
// 20-char RFC3339 shape is kept either way.
func processStartedAt() time.Time {
	if t, ok := linuxProcessStartedAt(); ok {
		return t
	}
	return time.Now()
}

const ticksPerSecond = 100 // USER_HZ on Linux

func linuxProcessStartedAt() (time.Time, bool) {
	statData, err := os.ReadFile("/proc/self/stat")
	if err != nil {
		return time.Time{}, false
	}
	// comm (field 2) may contain spaces/parens; fields after
	// the closing paren start at field 3 (state), so starttime
	// (field 22) is index 19 of the remainder.
	text := string(statData)
	commEnd := strings.LastIndex(text, ")")
	if commEnd < 0 {
		return time.Time{}, false
	}
	fields := strings.Fields(text[commEnd+1:])
	if len(fields) < 20 {
		return time.Time{}, false
	}
	startTicks, err := strconv.ParseInt(fields[19], 10, 64)
	if err != nil || startTicks < 0 {
		return time.Time{}, false
	}
	allData, err := os.ReadFile("/proc/stat")
	if err != nil {
		return time.Time{}, false
	}
	var btime int64 = -1
	for _, line := range strings.Split(string(allData), "\n") {
		if strings.HasPrefix(line, "btime ") {
			v, err := strconv.ParseInt(strings.TrimSpace(strings.TrimPrefix(line, "btime ")), 10, 64)
			if err == nil {
				btime = v
			}
			break
		}
	}
	if btime < 0 {
		return time.Time{}, false
	}
	return time.Unix(btime+startTicks/ticksPerSecond, 0).UTC(), true
}
