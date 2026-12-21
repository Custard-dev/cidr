# cidr

[![CI](https://github.com/Custard-dev/cidr/actions/workflows/ci.yml/badge.svg)](https://github.com/Custard-dev/cidr/actions/workflows/ci.yml)

Inspect, test membership/overlap, split, and merge IPv4/IPv6 CIDR blocks.

## Install

```powershell
go install github.com/Custard-dev/cidr@latest
```

Prebuilt binaries are on [Releases](https://github.com/Custard-dev/cidr/releases).

Or build from source:

```powershell
git clone https://github.com/Custard-dev/cidr.git
cd cidr
go build .
```

## Usage

```powershell
cidr 192.168.1.0/24
cidr 10.0.0.42/8
cidr 2001:db8::/32

# Membership check (prints "<cidr>\t<true|false>")
cidr -contains 192.168.1.42 192.168.1.0/24
cidr -contains 10.0.0.5 192.168.1.0/24 10.0.0.0/8

# Overlap check (prints "<cidr>\t<true|false>")
cidr -overlaps 192.168.1.128/25 192.168.1.0/24
cidr -overlaps 10.0.1.0/24 192.168.1.0/24 10.0.0.0/8

# Split into smaller subnets
cidr -split 26 192.168.1.0/24

# Merge overlapping or adjacent CIDRs
cidr -merge 192.168.0.0/24 192.168.1.0/24

# Stdin
"192.168.1.0/24" | cidr

# JSON / version
cidr -json 192.168.1.0/24
cidr -version
```

Flags:

- `-contains <ip>`: check whether each CIDR contains `<ip>` (exit `0` if matched, `1` if none match, `2` on error)
- `-overlaps <cidr>`: check whether each CIDR overlaps with `<cidr>` (exit `0` if matched, `1` if none match, `2` on error)
- `-split <prefixlen>`: split each CIDR into subnets of `/<prefixlen>` (max `65536` subnets per CIDR)
- `-merge`: merge overlapping or adjacent CIDRs
- `-json`: print output as a JSON array
- `-version`: print version

## Test

```powershell
go test ./...
```

## License

[MIT](LICENSE)
