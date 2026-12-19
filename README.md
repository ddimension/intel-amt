# amtctl

`amtctl` is an ipmitool-style command line client for Intel AMT (Active Management
Technology), written in Go and shipped as a single static Linux binary.

It works in two modes:

- **Local** – talks to the Management Engine directly through `/dev/mei0`
  (AMTHI/PTHI and WS-MAN over LME/APF). No LMS daemon is required.
- **Network** (`-H <host>`) – WS-MAN over TCP 16992, or TLS on 16993 (`-T`,
  chosen automatically if 16992 is closed), with HTTP digest authentication.

## Features

- AMT overview, firmware versions, ME status registers, MEI interface repair
- Network settings of the AMT port (IPv4 DHCP/static, IPv6), host name / FQDN
- Power control and one-time boot overrides (PXE, disk, CD, BIOS, IDE-R,
  UEFI HTTPS boot)
- Serial-over-LAN console with automatic reconnect across host reboots
- IDE-R / USB-R: serve a local ISO (CD) and floppy/disk image to the host,
  optionally writable
- KVM: VNC proxy that translates AMT's RFB dialect for standard viewers
  (TigerVNC, gtk-vnc, Remmina), optional XVP power control, combined with
  IDE-R and SOL in one call
- Event log, hardware inventory, alarm clock, AMT clock sync, user accounts,
  raw WS-MAN get/enumerate

Tested with AMT 7.1, 12.0 and 16.1.

## Install

Debian packages (amd64, arm64, i386) are in the signed APT repository
[ddimension.github.io/debian_repository](https://ddimension.github.io/debian_repository/)
(set-up instructions there), then `sudo apt install amtctl`. The package
installs `/usr/sbin/amtctl` and the clock sync timer (not enabled:
`systemctl enable --now amt-time-sync.timer`).

Or download a binary or `.deb` from the [releases](../../releases) page, or build it:

```sh
CGO_ENABLED=0 go build -trimpath -o amtctl ./cmd/amtctl
```

The `Makefile` builds into `/vol/release/intel-amt` by default (`make OUT=…`) and can
copy the binary to hosts (`make install HOST=root@host`).

## Usage

```sh
amtctl info                                  # local, via /dev/mei0 (root)
amtctl -L lan print                          # local, ME OS account, read-only
AMT_PASSWORD=… amtctl -H 10.0.0.5 power status
amtctl -H 10.0.0.5 sol activate              # serial console, end with ~.
amtctl -H 10.0.0.5 kvm view cd=grml.iso sol  # KVM viewer + virtual CD + SOL
```

Run `amtctl` without arguments for the full command reference. The admin
password is read from `AMT_PASSWORD` or prompted for; it is never accepted on
the command line.

`contrib/systemd` contains a timer that keeps the AMT clock in sync with the host.

## Credits

Protocol details follow Intel's [rpc-go](https://github.com/device-management-toolkit/rpc-go)
and [MeshCommander](https://github.com/Ylianst/MeshCommander).

## License

GPL-3.0, see [LICENSE](LICENSE).
