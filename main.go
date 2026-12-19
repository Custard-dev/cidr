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

func run(args []string, stdin io.Reader, stdout, stderr io.Writer, piped bool) int {
	fs := flag.NewFlagSet("cidr", flag.ContinueOnError)
	fs.SetOutput(stderr)

	containsFlag := fs.String("contains", "", "check if CIDR contains this IP address")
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
		fmt.Fprintln(stderr, "usage: cidr [-contains ip] [-json] [-version] <cidr>...")
		return 2
	}

	if *containsFlag != "" {
		return runContains(inputs, *containsFlag, stdout, stderr, *asJSON)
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

	results := make([]containsResult, 0, len(inputs))
	anyErr := false
	anyMatch := false

	for _, in := range inputs {
		p, err := parseCIDR(in)
		if err != nil {
			fmt.Fprintf(stderr, "cidr: %v\n", err)
			anyErr = true
			continue
		}
		match := p.Contains(ip)
		if match {
			anyMatch = true
		}
		results = append(results, containsResult{
			CIDR:     p.String(),
			IP:       ip.String(),
			Contains: match,
		})
	}

	if len(results) > 0 {
		if asJSON {
			if err := json.NewEncoder(stdout).Encode(results); err != nil {
				fmt.Fprintf(stderr, "cidr: %v\n", err)
				return 2
			}
		} else {
			for _, r := range results {
				fmt.Fprintf(stdout, "%s\t%t\n", r.CIDR, r.Contains)
			}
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
