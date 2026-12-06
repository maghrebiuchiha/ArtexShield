# Port scans: an optional firewall snippet

artex-shield works on HTTP requests. A port scan never reaches your web app, so the shield never sees one. This page gives an optional firewall snippet for the server itself. It logs and drops the SYNs that raw-packet port scanners build, on the TCP ports your site does not use. Nothing in artex-shield loads it, reads its log or depends on it. It is two files of firewall rules and this page:

- [`examples/firewall/artex-scan.nft`](../examples/firewall/artex-scan.nft), for nftables (IPv4 and IPv6);
- [`examples/firewall/artex-scan.iptables`](../examples/firewall/artex-scan.iptables) and [`artex-scan.ip6tables`](../examples/firewall/artex-scan.ip6tables), for iptables.

It acts only on packets that reach your own server. It sends nothing back and connects to no one.

## What it does

A port scanner that sends raw packets (nmap's default SYN scan when run as root, masscan, zmap) does not ask the operating system to connect. It builds each SYN itself, and the SYN it builds differs from a real TCP stack's:

- it carries no TCP timestamp option, which Linux, macOS, iOS and Android put in every SYN by default;
- or it offers a small window: nmap and masscan send 1024, where real stacks offer tens of thousands.

On a port your site does not use, the snippet drops a SYN with no timestamp option or a window of 4096 or less, and logs it to the kernel log with the prefix `artex-scan: `. It logs at most 10 a second (bursts of 20), so a scan cannot flood the log; the drop counters count every one. Without the snippet, the server answers such a SYN with a reset and the scanner marks the port closed. With it, nothing comes back, and the port reads as filtered.

It leaves everything else alone:
- the ports you list as your site's, whatever comes to them;
- a SYN that carries a timestamp and an ordinary window, as an ordinary `connect()` from Linux or macOS does: it gets the usual reset on an unused port;
- every packet that is not a new connection's first SYN, everything on the loopback interface, UDP and ICMP;
- the addresses you list as trusted (your own scanner, your monitoring).

It only drops. Every packet it does not drop goes on to your own firewall rules as before, and it never blocks an address.

## What it does not do

- **ARTEX's own nmap usually gets through.** At the commit the README's ARTEX table was checked against ([`fdc6e5a61431`](https://github.com/BaaRai/ARTEX/tree/fdc6e5a614316193369d54a776c3c1728afe901c)), ARTEX's image ships nmap and scapy (`Dockerfile`), but runs the commands its agents start as an unprivileged user: uid 10001, under `no-new-privileges` (`SECURITY.md`, `docker-compose.yml`). Without root, nmap cannot send raw packets and falls back to a connect scan. The SYNs then come from the Linux stack, with timestamps, and this snippet lets them through to the usual reset. It catches ARTEX's scans only where its operator has turned that off (`-exec-uid=-1`, with the server running as root), and catches every other raw-packet scanner.
- **Windows sends no timestamps.** Windows leaves the timestamp option out of its SYNs by default. So a Windows machine that tries a port you do not use is logged and dropped too: it waits for a timeout instead of getting a reset. This is why the snippet never touches the ports you use, and why the list of those ports must be complete. A Windows client cannot reach a port missing from it.
- **The log is not evidence against anyone.** Every public address is scanned all day, by research projects, search engines for devices and botnets, mostly with masscan and zmap. Expect lines that have nothing to do with ARTEX. A line says that a SYN without a timestamp, or with a small window, reached a port where nothing of yours listens. The shield's own events are what show an ARTEX-style client, and the shield does not read these lines.
- **Other scans.** A FIN, NULL, Xmas or ACK scan sends no SYN, and a UDP scan no TCP at all. A firewall that drops everything you do not serve already hides those.
- **A firewall in front.** If your provider's firewall (a cloud security group, say) already drops the ports you do not use, the SYNs never reach the server, and there is nothing here to log.

## Before you load it

1. **List every TCP port the server answers on from outside.** `ss -Htln` shows what listens: the ports on `0.0.0.0`, `[::]`, `*` or a public address count, the ones on `127.0.0.1` or `[::1]` do not. Add the ports Docker publishes (`docker ps --format '{{.Ports}}'`); some reach the host's own input, through docker-proxy. SSH counts: if yours is not on 22, change it.
2. **Put that list in the file**: `SITE_PORTS` in the nftables file, the `--dports` list in both iptables files.
3. **List your own scanners and monitors** as trusted, if any of them scans the server.
4. **Load it with a console open** (your provider's web or serial console), as with any firewall change. The snippet never touches the ports you list, and an SSH session already open is not a new SYN.

## nftables

```nft
#!/usr/sbin/nft -f
# artex-shield: log and drop crafted SYN scans on the TCP ports this server does
# not use. Optional: nothing loads it for you. See docs/port-scans.md.
#
#   load:    nft -f artex-scan.nft        (loading it again replaces it)
#   counts:  nft list table inet artex_scan
#   remove:  nft delete table inet artex_scan
#
# It only drops, and only SYNs to ports outside SITE_PORTS. Every other packet
# goes on to your own firewall rules as before.

# Every TCP port this host answers on from outside: SSH, the web server, mail,
# ports Docker publishes. List them all (`ss -Htln` shows what listens): a
# client whose SYNs carry no TCP timestamp, as Windows' do not, cannot reach a
# port missing here.
define SITE_PORTS = { 22, 80, 443 }

table inet artex_scan
delete table inet artex_scan

table inet artex_scan {
	# Never filtered: your own scanner and monitoring, by address or range.
	# List them here: `nft add element` adds them only until the next load.
	set trusted_v4 {
		type ipv4_addr
		flags interval
		# elements = { 192.0.2.10, 198.51.100.0/24 }
	}
	set trusted_v6 {
		type ipv6_addr
		flags interval
		# elements = { 2001:db8::10 }
	}

	chain input {
		type filter hook input priority 0; policy accept;
		iif lo return
		tcp flags & (fin | syn | rst | ack) != syn return
		tcp dport $SITE_PORTS return
		ip saddr @trusted_v4 return
		ip6 saddr @trusted_v6 return
		# A raw-packet scanner (nmap -sS, masscan, zmap) builds its own SYN,
		# with no timestamp option or a small window; a real TCP stack's SYN
		# has a timestamp (Linux, macOS, iOS, Android) and a window over 4096.
		tcp option timestamp missing goto crafted
		tcp window <= 4096 goto crafted
	}

	chain crafted {
		limit rate 10/second burst 20 packets log prefix "artex-scan: " level info flags tcp options
		counter drop
	}
}
```

```sh
sudo nft -f artex-scan.nft                      # load it; loading it again replaces it
sudo nft list table inet artex_scan              # the counters
sudo nft delete table inet artex_scan            # take it out
```

It is a table of its own, `inet artex_scan`, beside any others: ufw's, firewalld's, Docker's or yours. Its chain hooks the input of the server itself, so packets forwarded to containers never pass through it. To keep it across reboots on Debian or Ubuntu, copy it to `/etc/artex-scan.nft`, add `include "/etc/artex-scan.nft"` at the end of `/etc/nftables.conf`, and `sudo systemctl enable nftables`. A tool that empties the whole ruleset when it reloads (`flush ruleset`) takes this table out too: load it again after.

Trusted addresses go in the file, in the `elements` lines of `trusted_v4` and `trusted_v6`. An address added with `nft add element inet artex_scan trusted_v4 '{ 192.0.2.10 }'` holds only until the file is loaded again.

## iptables

For a server that still uses iptables rules (nftables is the default on current Debian, Ubuntu, Fedora and RHEL, where the nftables file is the simpler one):

```
# artex-shield: log and drop crafted SYN scans on the TCP ports this server does
# not use, for iptables (IPv4; artex-scan.ip6tables is IPv6). Optional: nothing
# loads it for you. See docs/port-scans.md. With nftables, use artex-scan.nft.
#
#   load:    iptables-restore --noflush < artex-scan.iptables
#   counts:  iptables -L ARTEX_SCAN_DROP -v -n
#   remove:  iptables -D INPUT -p tcp --syn -j ARTEX_SCAN
#            iptables -F ARTEX_SCAN && iptables -X ARTEX_SCAN
#            iptables -F ARTEX_SCAN_DROP && iptables -X ARTEX_SCAN_DROP
#
# Remove it before loading it again, or INPUT jumps to it twice. It only drops,
# and only SYNs to ports outside the multiport list. Every other packet goes on
# to your own rules as before.
*filter
:ARTEX_SCAN - [0:0]
:ARTEX_SCAN_DROP - [0:0]
-I INPUT 1 -p tcp --syn -j ARTEX_SCAN
-A ARTEX_SCAN -i lo -j RETURN
# Every TCP port this host answers on from outside (at most 15): SSH, the web
# server, mail, ports Docker publishes. List them all (`ss -Htln` shows what
# listens): a client whose SYNs carry no TCP timestamp, as Windows' do not,
# cannot reach a port missing here.
-A ARTEX_SCAN -p tcp -m multiport --dports 22,80,443 -j RETURN
# Never filtered: your own scanner and monitoring, by address or range.
# -A ARTEX_SCAN -s 192.0.2.10 -j RETURN
# A raw-packet scanner (nmap -sS, masscan, zmap) builds its own SYN, with no
# timestamp option (kind 8) or a small window; a real TCP stack's SYN has a
# timestamp (Linux, macOS, iOS, Android) and a window over 4096.
-A ARTEX_SCAN -p tcp -m tcp ! --tcp-option 8 -j ARTEX_SCAN_DROP
-A ARTEX_SCAN -p tcp -m u32 --u32 "0>>22&0x3C@12&0xFFFF=0:4096" -j ARTEX_SCAN_DROP
-A ARTEX_SCAN_DROP -m limit --limit 10/second --limit-burst 20 -j LOG --log-prefix "artex-scan: " --log-level info --log-tcp-options
-A ARTEX_SCAN_DROP -j DROP
COMMIT
```

[`artex-scan.ip6tables`](../examples/firewall/artex-scan.ip6tables) is the same for IPv6, with the timestamp test only: the window test reads the TCP header at a fixed offset, which IPv6 extension headers would move.

```sh
sudo iptables-restore --noflush < artex-scan.iptables
sudo ip6tables-restore --noflush < artex-scan.ip6tables
sudo iptables -L ARTEX_SCAN_DROP -v -n           # the counters
```

The lines that take it out are at the top of each file. Take it out before loading it again, or INPUT jumps to it twice. `netfilter-persistent save` (Debian's and Ubuntu's iptables-persistent) keeps the rules that are loaded across reboots.

## Reading the log

```sh
sudo journalctl -k --grep 'artex-scan: '         # or: sudo dmesg | grep 'artex-scan: '
```

A line from nmap's SYN scan looks like this (`OPT (020405B4)` is the one option nmap sends, a maximum segment size of 1460; no timestamp):

```
artex-scan: IN=eth0 OUT= MAC=... SRC=203.0.113.35 DST=192.0.2.1 LEN=44 TOS=0x00 PREC=0x00 TTL=64 ID=33197 DF PROTO=TCP SPT=58083 DPT=8080 WINDOW=1024 RES=0x00 SYN URGP=0 OPT (020405B4)
```

`SRC` is who sent it, `DPT` the port it tried, `WINDOW` the window it offered. These lines are the kernel's, not artex-shield's: `artex-shield timeline` does not show them and `verify-log` does not cover them. Loaded inside a container's network namespace instead of on the host, the rules still drop, but the kernel logs nothing from there unless `net.netfilter.nf_log_all_netns` is 1 on the host.

## How it was tested

Each file was loaded into a container's network namespace (nftables 1.0.9; iptables 1.8.10 with its nf_tables backend, and legacy iptables for IPv4; Linux 6.18). Another container sent hand-built SYNs shaped like nmap's SYN scan, masscan, zmap, a Linux `connect()` and a Windows `connect()`, plus a SYN with a timestamp and a window of 1024, and ordinary `connect()` calls.
- On a port outside the list, every crafted SYN and the Windows-shaped one were dropped, and the Linux-shaped SYN and `connect()` got a reset.
- On a listed port that listens, every one of them was answered.
- On a port that listens but was left out of the list, the crafted and Windows-shaped SYNs were dropped.
- Of 107 dropped SYNs, 27 were logged.
- Trusted addresses were never dropped.

The IPv6 rules were checked to load, but the test machine had no IPv6, so they were not sent any packets.

## Where it comes from

From ArtexPot's [`listener/scanfilter.sh`](https://github.com/NebuSec/ArtexPot/blob/ee772737b04ec28ce1162e938e31959d247837df/listener/scanfilter.sh), checked at ee772737b04e. Its comment describes optional rules for ArtexPot's listener: the SYNs that raw-packet scanners craft carry no TCP timestamp option (kind 8) or a tiny window, so two rules that drop those SYNs make the port read as filtered, while an ordinary `connect()` still gets through. Only that file was read. The rules ArtexPot installs are in its listener code, which was not opened, and the rules here were written from that description. ArtexPot uses them to hide a port it serves. Here they apply to the ports your site does not use, because on a port you serve they would also turn away Windows clients.
