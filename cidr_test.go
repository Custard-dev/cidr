package main

import "testing"

func TestInspect(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want cidrInfo
	}{
		{
			name: "ipv4 /24",
			in:   "192.168.1.0/24",
			want: cidrInfo{
				CIDR:      "192.168.1.0/24",
				Network:   "192.168.1.0",
				Broadcast: "192.168.1.255",
				Netmask:   "255.255.255.0",
				First:     "192.168.1.1",
				Last:      "192.168.1.254",
				Total:     "256",
				Usable:    "254",
			},
		},
		{
			name: "ipv4 masks host bits",
			in:   " 10.0.0.42/8 ",
			want: cidrInfo{
				CIDR:      "10.0.0.0/8",
				Network:   "10.0.0.0",
				Broadcast: "10.255.255.255",
				Netmask:   "255.0.0.0",
				First:     "10.0.0.1",
				Last:      "10.255.255.254",
				Total:     "16777216",
				Usable:    "16777214",
			},
		},
		{
			name: "ipv4 /31",
			in:   "10.0.0.0/31",
			want: cidrInfo{
				CIDR:      "10.0.0.0/31",
				Network:   "10.0.0.0",
				Broadcast: "10.0.0.1",
				Netmask:   "255.255.255.254",
				First:     "10.0.0.0",
				Last:      "10.0.0.1",
				Total:     "2",
				Usable:    "2",
			},
		},
		{
			name: "ipv4 /32",
			in:   "10.0.0.5/32",
			want: cidrInfo{
				CIDR:      "10.0.0.5/32",
				Network:   "10.0.0.5",
				Broadcast: "10.0.0.5",
				Netmask:   "255.255.255.255",
				First:     "10.0.0.5",
				Last:      "10.0.0.5",
				Total:     "1",
				Usable:    "1",
			},
		},
		{
			name: "ipv4 /0",
			in:   "0.0.0.0/0",
			want: cidrInfo{
				CIDR:      "0.0.0.0/0",
				Network:   "0.0.0.0",
				Broadcast: "255.255.255.255",
				Netmask:   "0.0.0.0",
				First:     "0.0.0.1",
				Last:      "255.255.255.254",
				Total:     "4294967296",
				Usable:    "4294967294",
			},
		},
		{
			name: "ipv6 /32 uppercase",
			in:   "2001:DB8::1/32",
			want: cidrInfo{
				CIDR:    "2001:db8::/32",
				Network: "2001:db8::",
				First:   "2001:db8::",
				Last:    "2001:db8:ffff:ffff:ffff:ffff:ffff:ffff",
				Total:   "79228162514264337593543950336",
			},
		},
		{
			name: "ipv4-mapped ipv6 /120",
			in:   "::ffff:192.0.2.1/120",
			want: cidrInfo{
				CIDR:    "::ffff:192.0.2.0/120",
				Network: "::ffff:192.0.2.0",
				First:   "::ffff:192.0.2.0",
				Last:    "::ffff:192.0.2.255",
				Total:   "256",
			},
		},
		{
			name: "ipv6 /128",
			in:   "::1/128",
			want: cidrInfo{
				CIDR:    "::1/128",
				Network: "::1",
				First:   "::1",
				Last:    "::1",
				Total:   "1",
			},
		},
		{
			name: "ipv6 /0",
			in:   "::/0",
			want: cidrInfo{
				CIDR:    "::/0",
				Network: "::",
				First:   "::",
				Last:    "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
				Total:   "340282366920938463463374607431768211456",
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := inspect(tc.in)
			if err != nil {
				t.Fatalf("inspect(%q) error: %v", tc.in, err)
			}
			if got != tc.want {
				t.Fatalf("inspect(%q)\ngot:  %+v\nwant: %+v", tc.in, got, tc.want)
			}
		})
	}
}

func TestInspectErrors(t *testing.T) {
	bad := []string{
		"",
		"   ",
		"192.168.1.1",
		"192.168.1.0/33",
		"192.168.01.0/24",
		"not-a-cidr",
	}
	for _, in := range bad {
		if _, err := inspect(in); err == nil {
			t.Errorf("inspect(%q) expected error, got nil", in)
		}
	}
}
