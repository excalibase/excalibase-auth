package main

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
	"sync"
)

// lockedLogs collects lines the probe writes from its own goroutine.
type lockedLogs struct {
	mu   sync.Mutex
	kept []string
}

func (l *lockedLogs) logf(format string, args ...any) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.kept = append(l.kept, fmt.Sprintf(format, args...))
}

func (l *lockedLogs) lines() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return slices.Clone(l.kept)
}

func (l *lockedLogs) contain(part string) bool {
	return slices.ContainsFunc(l.lines(), func(line string) bool { return strings.Contains(line, part) })
}

func portOf(port uint16) string { return strconv.Itoa(int(port)) }
