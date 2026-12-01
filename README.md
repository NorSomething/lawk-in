# lawk-in

A small Linux domain blocker written in C. It resolves the domains in a blocklist, then adds their IPv4 and IPv6 addresses to nftables sets that drop matching inbound and outbound traffic.

## Dependencies

- Linux with nftables support
- `pkg-config`
- libnftables development files
- Root privileges to install the nftables rules

### Debian

```sh
sudo apt install build-essential pkg-config libnftables-dev nftables
```

### Arch Linux

```sh
sudo pacman -S base-devel pkgconf nftables
```

### Void Linux

```sh
sudo xbps-install -S base-devel pkg-config libnftables-devel nftables
```

## How to use

1. Add one domain per line to `config/blocklist.conf`. Blank lines and lines beginning with `#` are ignored.

2. Build the program:

```sh
make
```

3. Run it from the project root with root privileges:

```sh
sudo ./lawk-in
```

The program forks into the background after startup, resolves every configured domain, and creates an `inet lawk-in` nftables table with address sets for IPv4 and IPv6. Traffic to and from the resolved addresses is dropped. It refreshes DNS and replaces the set contents every five minutes; blocklist edits are also picked up on the next refresh.

Stop the daemon with `pkill -TERM lawk-in`. The current implementation expects the `lawk-in` nftables table not to already exist when it starts.

Remove the table, its chains, and its address sets with:

```sh
sudo ./lawk-in revert
```

## TODO

- [ ] Hook into Waybar.
- [ ] Add a CLI prompt that accepts domain names directly.
