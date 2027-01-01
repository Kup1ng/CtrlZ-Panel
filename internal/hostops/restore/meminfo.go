package restore

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
)

// FeedMemory is the tmpfs of the WAL feed (9.6 step 5): 2 GiB of the host's memory.
const FeedMemory = 2 << 30

// MemAvailable is MemAvailable of /proc/meminfo in bytes. A system with no /proc/meminfo answers an error that wraps os.ErrNotExist.
func MemAvailable() (uint64, error) { return meminfo("MemAvailable:") }

// MemTotal is MemTotal of /proc/meminfo in bytes: what the machine has whatever runs on it, which is what the preflight can judge before anything stops.
func MemTotal() (uint64, error) { return meminfo("MemTotal:") }

func meminfo(field string) (uint64, error) {
	f, err := os.Open("/proc/meminfo")
	if err != nil {
		return 0, err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		if rest, ok := strings.CutPrefix(sc.Text(), field); ok {
			fs := strings.Fields(rest)
			if len(fs) == 0 {
				break
			}
			kb, err := strconv.ParseUint(fs[0], 10, 64)
			if err != nil {
				return 0, err
			}
			return kb << 10, nil
		}
	}
	return 0, errors.New("/proc/meminfo has no " + strings.TrimSuffix(field, ":"))
}

// checkFeedMemory is the hard memory check of the restore, made where the tmpfs is mounted: step 5, after step 2 has stopped the stack. The preflight cannot
// make it, because it runs while the api, hub, worker, ClickHouse and PostgreSQL still hold their memory, and a small server would be refused for memory that
// is free by the time the tmpfs needs it (C1R-SEC-r1-5). A system with no /proc (a test host) is not measured.
func (h *RealHost) checkFeedMemory(ctx context.Context) error {
	mem := h.MemAvailable
	if mem == nil {
		mem = MemAvailable
	}
	have, err := mem()
	switch {
	case errors.Is(err, os.ErrNotExist):
		return nil
	case err != nil:
		return fmt.Errorf("the available memory could not be measured: %w", err)
	case have < FeedMemory:
		return fmt.Errorf("memory: %d MiB available where the tmpfs of the WAL feed needs %d MiB, even with the services stopped", have>>20, FeedMemory>>20)
	}
	return ctx.Err()
}
