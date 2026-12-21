package main

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

func TestRunInspect(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := run([]string{"192.168.1.0/24"}, nil, &stdout, &stderr, false)
	if code != 0 {
		t.Fatalf("exit code = %d, stderr = %s", code, stderr.String())
	}
	out := stdout.String()
	for _, want := range []string{
		"cidr:       192.168.1.0/24",
		"network:    192.168.1.0",
		"broadcast:  192.168.1.255",
		"netmask:    255.255.255.0",
		"range:      192.168.1.1 - 192.168.1.254",
		"total:      256",
		"usable:     254",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("stdout missing %q:\n%s", want, out)
		}
	}
}

func TestRunInspectIPv6OmitsUsable(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := run([]string{"2001:db8::/32"}, nil, &stdout, &stderr, false)
	if code != 0 {
		t.Fatalf("exit code = %d, stderr = %s", code, stderr.String())
	}
	out := stdout.String()
	if strings.Contains(out, "usable:") {
		t.Errorf("ipv6 text output should omit usable:\n%s", out)
	}
	if !strings.Contains(out, "total:") {
		t.Errorf("ipv6 text output missing total:\n%s", out)
	}
}

func TestRunInspectMixedValidAndInvalid(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := run([]string{"10.0.0.0/8", "bad-cidr"}, nil, &stdout, &stderr, false)
	if code != 2 {
		t.Fatalf("code = %d, want 2", code)
	}
	if !strings.Contains(stdout.String(), "10.0.0.0/8") {
		t.Errorf("expected valid CIDR in stdout, got %q", stdout.String())
	}
	if !strings.Contains(stderr.String(), "bad-cidr") {
		t.Errorf("expected invalid CIDR in stderr, got %q", stderr.String())
	}
}

func TestRunJSONAndPipe(t *testing.T) {
	stdin := strings.NewReader("10.0.0.0/8\n\n2001:db8::/32\n")
	var stdout, stderr bytes.Buffer
	code := run([]string{"-json"}, stdin, &stdout, &stderr, true)
	if code != 0 {
		t.Fatalf("exit code = %d, stderr = %s", code, stderr.String())
	}
	var got []cidrInfo
	if err := json.Unmarshal(stdout.Bytes(), &got); err != nil {
		t.Fatalf("invalid json: %v\n%s", err, stdout.String())
	}
	if len(got) != 2 {
		t.Fatalf("len = %d, want 2", len(got))
	}
	if got[0].CIDR != "10.0.0.0/8" || got[1].CIDR != "2001:db8::/32" {
		t.Fatalf("unexpected cidrs: %+v", got)
	}
	if got[1].Broadcast != "" || got[1].Netmask != "" || got[1].Usable != "" {
		t.Fatalf("ipv6 should omit broadcast/netmask/usable: %+v", got[1])
	}
}

func TestRunContains(t *testing.T) {
	t.Run("single match", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := run([]string{"-contains", "192.168.1.42", "192.168.1.0/24"}, nil, &stdout, &stderr, false)
		if code != 0 {
			t.Fatalf("code = %d, stderr = %s", code, stderr.String())
		}
		want := "192.168.1.0/24\ttrue\n"
		if stdout.String() != want {
			t.Fatalf("stdout = %q, want %q", stdout.String(), want)
		}
	})

	t.Run("single miss", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := run([]string{"-contains", "10.0.0.1", "192.168.1.0/24"}, nil, &stdout, &stderr, false)
		if code != 1 {
			t.Fatalf("code = %d, want 1", code)
		}
		want := "192.168.1.0/24\tfalse\n"
		if stdout.String() != want {
			t.Fatalf("stdout = %q, want %q", stdout.String(), want)
		}
	})

	t.Run("multiple cidrs", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := run([]string{"-contains", "10.0.0.5", "192.168.1.0/24", "10.0.0.0/8"}, nil, &stdout, &stderr, false)
		if code != 0 {
			t.Fatalf("code = %d, stderr = %s", code, stderr.String())
		}
		want := "192.168.1.0/24\tfalse\n10.0.0.0/8\ttrue\n"
		if stdout.String() != want {
			t.Fatalf("stdout = %q, want %q", stdout.String(), want)
		}
	})

	t.Run("family mismatch", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := run([]string{"-contains", "2001:db8::1", "192.168.1.0/24"}, nil, &stdout, &stderr, false)
		if code != 1 {
			t.Fatalf("code = %d, want 1", code)
		}
		want := "192.168.1.0/24\tfalse\n"
		if stdout.String() != want {
			t.Fatalf("stdout = %q, want %q", stdout.String(), want)
		}
	})

	t.Run("json output", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := run([]string{"-contains", "192.168.1.42", "-json", "192.168.1.0/24"}, nil, &stdout, &stderr, false)
		if code != 0 {
			t.Fatalf("code = %d, stderr = %s", code, stderr.String())
		}
		var got []containsResult
		if err := json.Unmarshal(stdout.Bytes(), &got); err != nil {
			t.Fatalf("invalid json: %v\n%s", err, stdout.String())
		}
		if len(got) != 1 || !got[0].Contains || got[0].CIDR != "192.168.1.0/24" || got[0].IP != "192.168.1.42" {
			t.Fatalf("unexpected json: %+v", got)
		}
	})

	t.Run("mixed valid and invalid cidr returns 2", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := run([]string{"-contains", "192.168.1.42", "192.168.1.0/24", "bad"}, nil, &stdout, &stderr, false)
		if code != 2 {
			t.Fatalf("code = %d, want 2", code)
		}
		if stdout.String() != "192.168.1.0/24\ttrue\n" {
			t.Fatalf("stdout = %q", stdout.String())
		}
		if !strings.Contains(stderr.String(), "bad") {
			t.Fatalf("stderr = %q", stderr.String())
		}
	})

	t.Run("invalid ip", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := run([]string{"-contains", "bad", "192.168.1.0/24"}, nil, &stdout, &stderr, false)
		if code != 2 {
			t.Fatalf("code = %d, want 2", code)
		}
	})
}

func TestRunOverlaps(t *testing.T) {
	t.Run("single overlap", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := run([]string{"-overlaps", "192.168.1.128/25", "192.168.1.0/24"}, nil, &stdout, &stderr, false)
		if code != 0 {
			t.Fatalf("code = %d, stderr = %s", code, stderr.String())
		}
		want := "192.168.1.0/24\ttrue\n"
		if stdout.String() != want {
			t.Fatalf("stdout = %q, want %q", stdout.String(), want)
		}
	})

	t.Run("disjoint", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := run([]string{"-overlaps", "192.168.2.0/24", "192.168.1.0/24"}, nil, &stdout, &stderr, false)
		if code != 1 {
			t.Fatalf("code = %d, want 1", code)
		}
		want := "192.168.1.0/24\tfalse\n"
		if stdout.String() != want {
			t.Fatalf("stdout = %q, want %q", stdout.String(), want)
		}
	})

	t.Run("multiple cidrs", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := run([]string{"-overlaps", "10.0.1.5/24", "192.168.1.0/24", "10.0.0.0/8"}, nil, &stdout, &stderr, false)
		if code != 0 {
			t.Fatalf("code = %d, stderr = %s", code, stderr.String())
		}
		want := "192.168.1.0/24\tfalse\n10.0.0.0/8\ttrue\n"
		if stdout.String() != want {
			t.Fatalf("stdout = %q, want %q", stdout.String(), want)
		}
	})

	t.Run("family mismatch", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := run([]string{"-overlaps", "2001:db8::/32", "192.168.1.0/24"}, nil, &stdout, &stderr, false)
		if code != 1 {
			t.Fatalf("code = %d, want 1", code)
		}
		want := "192.168.1.0/24\tfalse\n"
		if stdout.String() != want {
			t.Fatalf("stdout = %q, want %q", stdout.String(), want)
		}
	})

	t.Run("json output masks target", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := run([]string{"-overlaps", "192.168.1.42/25", "-json", "192.168.1.0/24"}, nil, &stdout, &stderr, false)
		if code != 0 {
			t.Fatalf("code = %d, stderr = %s", code, stderr.String())
		}
		var got []overlapsResult
		if err := json.Unmarshal(stdout.Bytes(), &got); err != nil {
			t.Fatalf("invalid json: %v\n%s", err, stdout.String())
		}
		if len(got) != 1 || !got[0].Overlaps || got[0].CIDR != "192.168.1.0/24" || got[0].Target != "192.168.1.0/25" {
			t.Fatalf("unexpected json: %+v", got)
		}
	})

	t.Run("mixed valid and invalid cidr returns 2", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := run([]string{"-overlaps", "192.168.1.0/25", "192.168.1.0/24", "bad"}, nil, &stdout, &stderr, false)
		if code != 2 {
			t.Fatalf("code = %d, want 2", code)
		}
		if stdout.String() != "192.168.1.0/24\ttrue\n" {
			t.Fatalf("stdout = %q", stdout.String())
		}
		if !strings.Contains(stderr.String(), "bad") {
			t.Fatalf("stderr = %q", stderr.String())
		}
	})

	t.Run("invalid target cidr", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := run([]string{"-overlaps", "bad", "192.168.1.0/24"}, nil, &stdout, &stderr, false)
		if code != 2 {
			t.Fatalf("code = %d, want 2", code)
		}
	})

	t.Run("adjacent subnets do not overlap", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := run([]string{"-overlaps", "192.168.1.128/25", "192.168.1.0/25"}, nil, &stdout, &stderr, false)
		if code != 1 {
			t.Fatalf("code = %d, want 1", code)
		}
		want := "192.168.1.0/25\tfalse\n"
		if stdout.String() != want {
			t.Fatalf("stdout = %q, want %q", stdout.String(), want)
		}
	})

	t.Run("mutually exclusive with contains", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := run([]string{"-contains", "192.168.1.1", "-overlaps", "192.168.1.0/25"}, nil, &stdout, &stderr, false)
		if code != 2 {
			t.Fatalf("code = %d, want 2", code)
		}
		want := "cidr: -contains and -overlaps cannot be used together\n"
		if stderr.String() != want {
			t.Fatalf("stderr = %q, want %q", stderr.String(), want)
		}
	})
}

func TestRunSplit(t *testing.T) {
	t.Run("ipv4 split /24 into /26", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := run([]string{"-split", "26", "192.168.1.0/24"}, nil, &stdout, &stderr, false)
		if code != 0 {
			t.Fatalf("code = %d, stderr = %s", code, stderr.String())
		}
		want := "192.168.1.0/26\n192.168.1.64/26\n192.168.1.128/26\n192.168.1.192/26\n"
		if stdout.String() != want {
			t.Fatalf("stdout = %q, want %q", stdout.String(), want)
		}
	})

	t.Run("same prefix length returns masked input", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := run([]string{"-split", "24", "192.168.1.42/24"}, nil, &stdout, &stderr, false)
		if code != 0 {
			t.Fatalf("code = %d, stderr = %s", code, stderr.String())
		}
		if stdout.String() != "192.168.1.0/24\n" {
			t.Fatalf("stdout = %q", stdout.String())
		}
	})

	t.Run("ipv4 /31 into /32 near max address", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := run([]string{"-split", "32", "255.255.255.254/31"}, nil, &stdout, &stderr, false)
		if code != 0 {
			t.Fatalf("code = %d, stderr = %s", code, stderr.String())
		}
		want := "255.255.255.254/32\n255.255.255.255/32\n"
		if stdout.String() != want {
			t.Fatalf("stdout = %q, want %q", stdout.String(), want)
		}
	})

	t.Run("ipv6 split /32 into /34", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := run([]string{"-split", "34", "2001:db8::/32"}, nil, &stdout, &stderr, false)
		if code != 0 {
			t.Fatalf("code = %d, stderr = %s", code, stderr.String())
		}
		want := "2001:db8::/34\n2001:db8:4000::/34\n2001:db8:8000::/34\n2001:db8:c000::/34\n"
		if stdout.String() != want {
			t.Fatalf("stdout = %q, want %q", stdout.String(), want)
		}
	})

	t.Run("json output", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := run([]string{"-split", "25", "-json", "192.168.1.0/24"}, nil, &stdout, &stderr, false)
		if code != 0 {
			t.Fatalf("code = %d, stderr = %s", code, stderr.String())
		}
		var got []string
		if err := json.Unmarshal(stdout.Bytes(), &got); err != nil {
			t.Fatalf("invalid json: %v\n%s", err, stdout.String())
		}
		if len(got) != 2 || got[0] != "192.168.1.0/25" || got[1] != "192.168.1.128/25" {
			t.Fatalf("unexpected json: %+v", got)
		}
	})

	t.Run("invalid target prefix length", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		if code := run([]string{"-split", "16", "192.168.1.0/24"}, nil, &stdout, &stderr, false); code != 2 {
			t.Fatalf("smaller prefix code = %d, want 2", code)
		}
		stderr.Reset()
		if code := run([]string{"-split", "33", "192.168.1.0/24"}, nil, &stdout, &stderr, false); code != 2 {
			t.Fatalf("overflow prefix code = %d, want 2", code)
		}
	})

	t.Run("too many subnets", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := run([]string{"-split", "25", "10.0.0.0/8"}, nil, &stdout, &stderr, false)
		if code != 2 {
			t.Fatalf("code = %d, want 2", code)
		}
		if !strings.Contains(stderr.String(), "too many subnets") {
			t.Fatalf("stderr = %q", stderr.String())
		}
	})

	t.Run("mutually exclusive with contains", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := run([]string{"-split", "26", "-contains", "192.168.1.1"}, nil, &stdout, &stderr, false)
		if code != 2 {
			t.Fatalf("code = %d, want 2", code)
		}
		want := "cidr: -contains and -split cannot be used together\n"
		if stderr.String() != want {
			t.Fatalf("stderr = %q, want %q", stderr.String(), want)
		}
	})
}

func TestRunMerge(t *testing.T) {
	t.Run("adjacent ipv4", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := run([]string{"-merge", "192.168.1.0/24", "192.168.0.0/24"}, nil, &stdout, &stderr, false)
		if code != 0 {
			t.Fatalf("code = %d, stderr = %s", code, stderr.String())
		}
		want := "192.168.0.0/23\n"
		if stdout.String() != want {
			t.Fatalf("stdout = %q, want %q", stdout.String(), want)
		}
	})

	t.Run("stdin and json", func(t *testing.T) {
		stdin := strings.NewReader("10.0.1.0/24\n10.0.0.0/24\n2001:db8:1::/48\n2001:db8::/48\n")
		var stdout, stderr bytes.Buffer
		code := run([]string{"-merge", "-json"}, stdin, &stdout, &stderr, true)
		if code != 0 {
			t.Fatalf("code = %d, stderr = %s", code, stderr.String())
		}
		var got []string
		if err := json.Unmarshal(stdout.Bytes(), &got); err != nil {
			t.Fatalf("invalid json: %v\n%s", err, stdout.String())
		}
		if len(got) != 2 || got[0] != "10.0.0.0/23" || got[1] != "2001:db8::/47" {
			t.Fatalf("unexpected json: %+v", got)
		}
	})

	t.Run("mixed valid and invalid returns 2", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := run([]string{"-merge", "192.168.0.0/25", "bad", "192.168.0.128/25"}, nil, &stdout, &stderr, false)
		if code != 2 {
			t.Fatalf("code = %d, want 2", code)
		}
		if stdout.String() != "192.168.0.0/24\n" {
			t.Fatalf("stdout = %q", stdout.String())
		}
		if !strings.Contains(stderr.String(), "bad") {
			t.Fatalf("stderr = %q", stderr.String())
		}
	})

	t.Run("mutually exclusive with split", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := run([]string{"-merge", "-split", "26", "192.168.1.0/24"}, nil, &stdout, &stderr, false)
		if code != 2 {
			t.Fatalf("code = %d, want 2", code)
		}
		want := "cidr: -split and -merge cannot be used together\n"
		if stderr.String() != want {
			t.Fatalf("stderr = %q, want %q", stderr.String(), want)
		}
	})
}

func TestRunNoArgs(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if code := run(nil, nil, &stdout, &stderr, false); code != 2 {
		t.Fatalf("no args code = %d, want 2", code)
	}
}

func TestRunVersion(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if code := run([]string{"-version"}, nil, &stdout, &stderr, false); code != 0 {
		t.Fatalf("-version code = %d, stderr = %s", code, stderr.String())
	}
	if strings.TrimSpace(stdout.String()) == "" {
		t.Fatalf("-version printed empty string")
	}
}

func TestRunHelp(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if code := run([]string{"-h"}, nil, &stdout, &stderr, false); code != 0 {
		t.Fatalf("-h code = %d, want 0", code)
	}
}
