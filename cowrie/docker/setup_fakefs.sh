#!/bin/sh
# Fallback command output (txtcmds) for the Cowrie shell.
# Identity: Debian GNU/Linux 12 (bookworm), hostname scada-gw01.
# Keep these values in sync with cowrie/etc/cowrie.cfg and cowrie/honeyfs/*.
set -eu

# Cowrie >= 2.6 moved static files from share/cowrie to src/cowrie/data
# (CHANGELOG 2.6.0). This script runs before `pip install`, so the files are
# copied into the installed package as well.
ROOT=/cowrie/cowrie-git/src/cowrie/data/txtcmds
mkdir -p "$ROOT/bin" "$ROOT/sbin" "$ROOT/usr/bin" "$ROOT/etc" "$ROOT/proc"

cat > "$ROOT/bin/uname" << 'EOF'
Linux scada-gw01 6.1.0-18-amd64 #1 SMP PREEMPT_DYNAMIC Debian 6.1.76-1 (2024-02-01) x86_64 GNU/Linux
EOF

cat > "$ROOT/etc/passwd" << 'EOF'
root:x:0:0:root:/root:/bin/bash
daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin
bin:x:2:2:bin:/bin:/usr/sbin/nologin
sys:x:3:3:sys:/dev:/usr/sbin/nologin
sync:x:4:65534:sync:/bin:/bin/sync
games:x:5:60:games:/usr/games:/usr/sbin/nologin
man:x:6:12:man:/var/cache/man:/usr/sbin/nologin
lp:x:7:7:lp:/var/spool/lpd:/usr/sbin/nologin
mail:x:8:8:mail:/var/mail:/usr/sbin/nologin
news:x:9:9:news:/var/spool/news:/usr/sbin/nologin
uucp:x:10:10:uucp:/var/spool/uucp:/usr/sbin/nologin
proxy:x:13:13:proxy:/bin:/usr/sbin/nologin
www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin
backup:x:34:34:backup:/var/backups:/usr/sbin/nologin
list:x:38:38:Mailing List Manager:/var/list:/usr/sbin/nologin
irc:x:39:39:ircd:/run/ircd:/usr/sbin/nologin
gnats:x:41:41:Gnats Bug-Reporting System (admin):/var/lib/gnats:/usr/sbin/nologin
nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin
_apt:x:42:65534::/nonexistent:/usr/sbin/nologin
systemd-network:x:998:998:systemd Network Management:/:/usr/sbin/nologin
sshd:x:101:65534::/run/sshd:/usr/sbin/nologin
scada_admin:x:1000:1000:SCADA Administrator:/home/scada_admin:/bin/bash
backup_user:x:1001:1001:Backup Operator:/home/backup_user:/bin/bash
EOF

echo "scada-gw01" > "$ROOT/etc/hostname"

cat > "$ROOT/etc/network/interfaces" << 'EOF'
# /etc/network/interfaces -- configuration file for ifup(8), ifdown(8)
auto lo
iface lo inet loopback

auto eth0
iface eth0 inet static
    address 192.168.1.45
    netmask 255.255.255.0
    gateway 192.168.1.254
    dns-nameservers 8.8.8.8 8.8.4.4
EOF

cat > "$ROOT/etc/fstab" << 'EOF'
# /etc/fstab: static file system information.
UUID=0f6a1c2e-4a7b-4c1d-9e2f-1a2b3c4d5e6f /               ext4    errors=remount-ro 0       1
UUID=7c8d9e0f-1a2b-4c3d-8e4f-5a6b7c8d9e0f /boot           ext4    defaults        0       2
UUID=1b2c3d4e-5f6a-4b7c-8d9e-0f1a2b3c4d5e none            swap    sw              0       0
tmpfs                                     /tmp            tmpfs   defaults,nosuid,nodev 0 0
EOF

cat > "$ROOT/etc/os-release" << 'EOF'
PRETTY_NAME="Debian GNU/Linux 12 (bookworm)"
NAME="Debian GNU/Linux"
VERSION_ID="12"
VERSION="12 (bookworm)"
VERSION_CODENAME=bookworm
ID=debian
HOME_URL="https://www.debian.org/"
SUPPORT_URL="https://www.debian.org/support"
BUG_REPORT_URL="https://bugs.debian.org/"
EOF

echo "12.5" > "$ROOT/etc/debian_version"

cat > "$ROOT/proc/version" << 'EOF'
Linux version 6.1.0-18-amd64 (debian-kernel@lists.debian.org) (gcc (Debian 12.2.0-14) 12.2.0, GNU ld (GNU Binutils for Debian) 2.40) #1 SMP PREEMPT_DYNAMIC Debian 6.1.76-1 (2024-02-01)
EOF

cat > "$ROOT/proc/cpuinfo" << 'EOF'
processor	: 0
vendor_id	: GenuineIntel
cpu family	: 6
model		: 85
model name	: Intel(R) Xeon(R) CPU E5-2670 v3 @ 2.30GHz
cpu MHz		: 2300.000
cache size	: 30720 KB
EOF

cat > "$ROOT/proc/meminfo" << 'EOF'
MemTotal:        8175956 kB
MemFree:         6421344 kB
MemAvailable:    7102332 kB
SwapTotal:       2097148 kB
SwapFree:        2097148 kB
EOF

cat > "$ROOT/bin/ifconfig" << 'EOF'
eth0: flags=4163<UP,BROADCAST,RUNNING,MULTICAST>  mtu 1500
        inet 192.168.1.45  netmask 255.255.255.0  broadcast 192.168.1.255
        inet6 fe80::21a:2bff:fe3c:4d5e  prefixlen 64  scopeid 0x20<link>
        ether 00:1a:2b:3c:4d:5e  txqueuelen 1000  (Ethernet)
lo: flags=73<UP,LOOPBACK,RUNNING>  mtu 65536
        inet 127.0.0.1  netmask 255.0.0.0
EOF

cat > "$ROOT/bin/netstat" << 'EOF'
Active Internet connections (only servers)
Proto Recv-Q Send-Q Local Address           Foreign Address         State
tcp        0      0 0.0.0.0:22              0.0.0.0:*               LISTEN
tcp        0      0 0.0.0.0:80              0.0.0.0:*               LISTEN
tcp        0      0 0.0.0.0:502             0.0.0.0:*               LISTEN
tcp        0      0 0.0.0.0:1883            0.0.0.0:*               LISTEN
EOF

cat > "$ROOT/bin/ps" << 'EOF'
USER       PID %CPU %MEM    VSZ   RSS TTY      STAT START   TIME COMMAND
root         1  0.0  0.1  22544  1984 ?        Ss   Oct19   0:01 /sbin/init
root       234  0.0  0.0  15432  1876 ?        S    Oct19   0:00 /usr/sbin/sshd
scada_ad   456  0.0  0.1  23456  2345 ?        S    Oct19   0:05 /usr/bin/python3 /opt/scada/gateway.py
root       789  0.0  0.0   5432   543 ?        Ss   Oct19   0:00 /usr/sbin/cron
EOF
