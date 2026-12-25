package hostops

import (
	"slices"
	"strings"
	"testing"
)

// bootOrder is the order systemd makes of unit files: for each unit, the units that start after it. It holds the files' own After= and
// Before=, what systemd adds by itself (systemd.unit(5), systemd.path(5) and systemd.timer(5): a path or a timer comes before the unit it
// starts, and a unit with default dependencies comes after sysinit.target and before shutdown.target), and the part of Ubuntu 24.04's boot
// that a unit of ours stands in, with or without cloud-init.
func bootOrder(units map[string][]byte, cloudInit bool) map[string][]string {
	after := map[string][]string{}
	add := func(first, then string) {
		if !slices.Contains(after[first], then) {
			after[first] = append(after[first], then)
		}
	}
	chain := func(names ...string) {
		for i := 1; i < len(names); i++ {
			add(names[i-1], names[i])
		}
	}
	chain("local-fs.target", "sysinit.target", "basic.target", "docker.service", "multi-user.target")
	chain("paths.target", "basic.target")
	chain("sysinit.target", "timers.target", "multi-user.target")
	chain("network-pre.target", "systemd-networkd.service", "systemd-networkd-wait-online.service", "network-online.target", "docker.service")
	if cloudInit {
		chain("local-fs.target", "cloud-init-local.service", "network-pre.target")
		chain("systemd-networkd-wait-online.service", "cloud-init.service", "sysinit.target")
		chain("cloud-init.service", "network-online.target")
	}
	for name, text := range units {
		u, base, dropIn := name, true, false
		if d, _, ok := strings.Cut(name, ".d/"); ok {
			u, dropIn = d, true // the unit itself is the distribution's, and stands in the chains above
		}
		starts := ""
		if stem, ok := strings.CutSuffix(u, ".path"); ok {
			starts = stem + ".service"
		} else if stem, ok := strings.CutSuffix(u, ".timer"); ok {
			starts = stem + ".service"
		}
		for _, l := range lines(string(text)) {
			k, v, _ := strings.Cut(l, "=")
			switch k {
			case "After":
				for _, x := range strings.Fields(v) {
					add(x, u)
				}
			case "Before":
				for _, x := range strings.Fields(v) {
					add(u, x)
				}
			case "DefaultDependencies":
				base = v != "no"
			case "Unit":
				starts = v
			}
		}
		if starts != "" {
			add(u, starts)
		}
		if base && !dropIn {
			chain("sysinit.target", u, "shutdown.target")
			if strings.HasSuffix(u, ".path") {
				add(u, "paths.target")
			}
			if strings.HasSuffix(u, ".timer") {
				add(u, "timers.target")
			}
		}
	}
	return after
}

// circle gives one ordering cycle through start, or nothing.
func circle(after map[string][]string, start string) []string {
	seen := map[string]bool{}
	var walk func(at string, way []string) []string
	walk = func(at string, way []string) []string {
		for _, next := range after[at] {
			if next == start {
				return append(way, next)
			}
			if seen[next] {
				continue
			}
			seen[next] = true
			if c := walk(next, append(slices.Clone(way), next)); c != nil {
				return c
			}
		}
		return nil
	}
	return walk(start, []string{start})
}

func circles(units map[string][]byte, cloudInit bool) []string {
	after := bootOrder(units, cloudInit)
	var out []string
	for name := range units {
		if c := circle(after, name); c != nil {
			out = append(out, strings.Join(c, " -> "))
		}
	}
	slices.Sort(out)
	return out
}

// systemd breaks an ordering cycle by dropping a unit of it from the boot, with a line on the console and nothing else. GitHub run 51702224912
// lost cloud-init.service at the first boot and ctrlz-firewall.path and .timer at the second: a new node's 9443 stayed closed and nothing
// repaired the table.
//
// Mutation: DefaultDependencies=no taken from ctrlz-firewall.path or from ctrlz-firewall.timer.
func TestNoHostUnitStandsInAnOrderingCycle(t *testing.T) {
	units, err := readUnits(unitsDir)
	if err != nil {
		t.Fatal(err)
	}
	for _, cloudInit := range []bool{true, false} {
		for _, c := range circles(units, cloudInit) {
			t.Errorf("with cloud-init %v: %s", cloudInit, c)
		}
	}

	// The units as they were: each alone closes the circle where cloud-init is, and only there.
	for _, u := range []string{"ctrlz-firewall.path", "ctrlz-firewall.timer"} {
		old := map[string][]byte{}
		for n, b := range units {
			old[n] = b
		}
		old[u] = []byte(strings.Replace(string(units[u]), "\nDefaultDependencies=no\n", "\n", 1))
		if got := strings.Join(circles(old, true), "\n"); !strings.Contains(got, u+" -> ctrlz-firewall.service -> network-pre.target") {
			t.Errorf("%s with default dependencies closes no circle here, and did on a real host: %q", u, got)
		}
		if got := circles(old, false); len(got) != 0 {
			t.Errorf("%s with default dependencies closes a circle without cloud-init: %v", u, got)
		}
	}

	// What DefaultDependencies=no takes away and these two still need.
	for _, u := range []string{"ctrlz-firewall.path", "ctrlz-firewall.timer"} {
		has(t, u, "After=local-fs.target")
		has(t, u, "Conflicts=shutdown.target")
		has(t, u, "Before=shutdown.target")
	}
}
