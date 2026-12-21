package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/netip"
	"os"
	"runtime/debug"
	"strings"
)

var version string

func resolveVersion() string {
	if version != "" {
		return version
	}
	if info, ok := debug.ReadBuildInfo(); ok && info.Main.Version != "" && info.Main.Version != "(devel)" {
		return info.Main.Version
	}
	return "dev"
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr, stdinIsPiped()))
}

func stdinIsPiped() bool {
	info, err := os.Stdin.Stat()
	if err != nil {
		return false
	}
	return info.Mode()&os.ModeCharDevice == 0
}

type containsResult struct {
	CIDR     string `json:"cidr"`
	IP       string `json:"ip"`
	Contains bool   `json:"contains"`
}

type overlapsResult struct {
	CIDR     string `json:"cidr"`
	Target   string `json:"target"`
	Overlaps bool   `json:"overlaps"`
}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer, piped bool) int {
	fs := flag.NewFlagSet("cidr", flag.ContinueOnError)
	fs.SetOutput(stderr)

	containsFlag := fs.String("contains", "", "check if CIDR contains this IP address")
	overlapsFlag := fs.String("overlaps", "", "check if CIDR overlaps with this CIDR")
	splitFlag := fs.Int("split", -1, "split CIDR into subnets of this prefix length")
	mergeFlag := fs.Bool("merge", false, "merge overlapping or adjacent CIDRs")
	asJSON := fs.Bool("json", false, "print output as JSON array")
	showVersion := fs.Bool("version", false, "print version")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}

	if *showVersion {
		fmt.Fprintln(stdout, resolveVersion())
		return 0
	}

	splitSet := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "split" {
			splitSet = true
		}
	})

	var modes []string
	if *containsFlag != "" {
		modes = append(modes, "-contains")
	}
	if *overlapsFlag != "" {
		modes = append(modes, "-overlaps")
	}
	if splitSet {
		modes = append(modes, "-split")
	}
	if *mergeFlag {
		modes = append(modes, "-merge")
	}
	if len(modes) > 1 {
		if len(modes) == 2 {
			fmt.Fprintf(stderr, "cidr: %s and %s cannot be used together\n", modes[0], modes[1])
		} else {
			fmt.Fprintf(stderr, "cidr: %s, and %s cannot be used together\n", strings.Join(modes[:len(modes)-1], ", "), modes[len(modes)-1])
		}
		return 2
	}

	var inputs []string
	if fs.NArg() > 0 {
		inputs = fs.Args()
	} else if piped {
		scanner := bufio.NewScanner(stdin)
		for scanner.Scan() {
			line := strings.TrimSpace(scanner.Text())
			if line != "" {
				inputs = append(inputs, line)
			}
		}
		if err := scanner.Err(); err != nil {
			fmt.Fprintf(stderr, "cidr: %v\n", err)
			return 2
		}
	}

	if len(inputs) == 0 {
		fmt.Fprintln(stderr, "usage: cidr [-contains ip | -overlaps cidr | -split prefixlen | -merge] [-json] [-version] <cidr>...")
		return 2
	}

	if *containsFlag != "" {
		return runContains(inputs, *containsFlag, stdout, stderr, *asJSON)
	}

	if *overlapsFlag != "" {
		return runOverlaps(inputs, *overlapsFlag, stdout, stderr, *asJSON)
	}

	if splitSet {
		return runSplit(inputs, *splitFlag, stdout, stderr, *asJSON)
	}

	if *mergeFlag {
		return runMerge(inputs, stdout, stderr, *asJSON)
	}

	infos := make([]cidrInfo, 0, len(inputs))
	exitCode := 0
	for _, in := range inputs {
		info, err := inspect(in)
		if err != nil {
			fmt.Fprintf(stderr, "cidr: %v\n", err)
			exitCode = 2
			continue
		}
		infos = append(infos, info)
	}

	if len(infos) > 0 {
		if err := printInfos(infos, stdout, *asJSON); err != nil {
			fmt.Fprintf(stderr, "cidr: %v\n", err)
			return 2
		}
	}
	return exitCode
}

func runContains(inputs []string, rawIP string, stdout, stderr io.Writer, asJSON bool) int {
	ip, err := netip.ParseAddr(strings.TrimSpace(rawIP))
	if err != nil {
		fmt.Fprintf(stderr, "cidr: invalid IP %q: %v\n", strings.TrimSpace(rawIP), err)
		return 2
	}

	return runMatch(inputs, stdout, stderr, asJSON, func(p netip.Prefix) (bool, any) {
		match := p.Contains(ip)
		return match, containsResult{
			CIDR:     p.String(),
			IP:       ip.String(),
			Contains: match,
		}
	})
}

func runOverlaps(inputs []string, rawTarget string, stdout, stderr io.Writer, asJSON bool) int {
	target, err := parseCIDR(rawTarget)
	if err != nil {
		fmt.Fprintf(stderr, "cidr: %v\n", err)
		return 2
	}

	return runMatch(inputs, stdout, stderr, asJSON, func(p netip.Prefix) (bool, any) {
		match := p.Overlaps(target)
		return match, overlapsResult{
			CIDR:     p.String(),
			Target:   target.String(),
			Overlaps: match,
		}
	})
}

func runMatch(inputs []string, stdout, stderr io.Writer, asJSON bool, fn func(netip.Prefix) (bool, any)) int {
	var rows []any
	if asJSON {
		rows = make([]any, 0, len(inputs))
	}
	anyErr := false
	anyMatch := false

	for _, in := range inputs {
		p, err := parseCIDR(in)
		if err != nil {
			fmt.Fprintf(stderr, "cidr: %v\n", err)
			anyErr = true
			continue
		}
		match, row := fn(p)
		if match {
			anyMatch = true
		}
		if asJSON {
			rows = append(rows, row)
		} else {
			fmt.Fprintf(stdout, "%s\t%t\n", p.String(), match)
		}
	}

	if asJSON && len(rows) > 0 {
		if err := json.NewEncoder(stdout).Encode(rows); err != nil {
			fmt.Fprintf(stderr, "cidr: %v\n", err)
			return 2
		}
	}

	if anyErr {
		return 2
	}
	if !anyMatch {
		return 1
	}
	return 0
}

func runSplit(inputs []string, targetBits int, stdout, stderr io.Writer, asJSON bool) int {
	var all []string
	anyErr := false

	for _, in := range inputs {
		p, err := parseCIDR(in)
		if err != nil {
			fmt.Fprintf(stderr, "cidr: %v\n", err)
			anyErr = true
			continue
		}
		subnets, err := splitCIDR(p, targetBits)
		if err != nil {
			fmt.Fprintf(stderr, "cidr: %v\n", err)
			anyErr = true
			continue
		}
		if asJSON {
			for _, s := range subnets {
				all = append(all, s.String())
			}
		} else {
			for _, s := range subnets {
				fmt.Fprintln(stdout, s.String())
			}
		}
	}

	if asJSON && len(all) > 0 {
		if err := json.NewEncoder(stdout).Encode(all); err != nil {
			fmt.Fprintf(stderr, "cidr: %v\n", err)
			return 2
		}
	}

	if anyErr {
		return 2
	}
	return 0
}

func runMerge(inputs []string, stdout, stderr io.Writer, asJSON bool) int {
	prefixes := make([]netip.Prefix, 0, len(inputs))
	anyErr := false

	for _, in := range inputs {
		p, err := parseCIDR(in)
		if err != nil {
			fmt.Fprintf(stderr, "cidr: %v\n", err)
			anyErr = true
			continue
		}
		prefixes = append(prefixes, p)
	}

	merged := mergeCIDRs(prefixes)
	if len(merged) > 0 {
		if asJSON {
			out := make([]string, len(merged))
			for i, p := range merged {
				out[i] = p.String()
			}
			if err := json.NewEncoder(stdout).Encode(out); err != nil {
				fmt.Fprintf(stderr, "cidr: %v\n", err)
				return 2
			}
		} else {
			for _, p := range merged {
				fmt.Fprintln(stdout, p.String())
			}
		}
	}

	if anyErr {
		return 2
	}
	return 0
}

func printInfos(infos []cidrInfo, w io.Writer, asJSON bool) error {
	if asJSON {
		return json.NewEncoder(w).Encode(infos)
	}

	for i, info := range infos {
		if i > 0 {
			fmt.Fprintln(w)
		}
		fmt.Fprintf(w, "cidr:       %s\n", info.CIDR)
		fmt.Fprintf(w, "network:    %s\n", info.Network)
		if info.Broadcast != "" {
			fmt.Fprintf(w, "broadcast:  %s\n", info.Broadcast)
		}
		if info.Netmask != "" {
			fmt.Fprintf(w, "netmask:    %s\n", info.Netmask)
		}
		fmt.Fprintf(w, "range:      %s - %s\n", info.First, info.Last)
		fmt.Fprintf(w, "total:      %s\n", info.Total)
		if info.Broadcast != "" {
			fmt.Fprintf(w, "usable:     %s\n", info.Usable)
		}
	}
	return nil
}
