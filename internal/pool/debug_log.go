package pool

import (
	"log"
	"os"
	"strings"
)

// debugf logs only when LOG_LEVEL is debug. The credentials are read again every
// cache TTL for every open project, so what a read says is not routine INFO.
func debugf(format string, args ...any) {
	if strings.EqualFold(os.Getenv("LOG_LEVEL"), "debug") {
		log.Printf("DEBUG: "+format, args...)
	}
}
