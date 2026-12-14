#!/bin/sh
set -eu

ROOTFS="/tmp/proxy-rootfs"
OUT_DIR="/tmp/seoul-proxy-boot"
PROXY_BIN="/usr/local/bin/llm-mitm-proxy"

rm -rf "$ROOTFS" "$OUT_DIR"
mkdir -p "$ROOTFS" "$OUT_DIR"

# 1. Install minimal Alpine runtime packages (zero compilers or package cache left in image)
apk --root "$ROOTFS" --initdb --no-cache \
    --repository http://alpinelinux.org \
    --repository http://alpinelinux.org \
    add alpine-baselayout musl busybox linux-virt \
        unbound unbound-anchor nftables s6 s6-rc execline bind-tools iproute2

# 2. Extract kernel for Seoul VMM multiboot and strip /boot from initramfs
cp "$ROOTFS/boot/vmlinuz-virt" "$OUT_DIR/bzImage-virt"
rm -rf "$ROOTFS/boot"

# 3. Create unprivileged proxyuser (uid 100 / gid 101)
echo "proxyuser:x:100:101:Proxy User:/var/empty:/sbin/nologin" >> "$ROOTFS/etc/passwd"
echo "proxyuser:x:101:" >> "$ROOTFS/etc/group"
mkdir -p "$ROOTFS/var/empty" "$ROOTFS/var/lib/unbound"
chown unbound:unbound "$ROOTFS/var/lib/unbound"

# 4. Install static Rust proxy, IP refresh script, and base configs
install -m 755 "$PROXY_BIN" "$ROOTFS/usr/local/bin/llm-mitm-proxy"
install -m 755 scripts/refresh-nft-ips.sh "$ROOTFS/usr/local/bin/refresh-nft-ips.sh"
install -m 644 config/unbound.conf "$ROOTFS/etc/unbound/unbound.conf"
install -m 644 config/nftables.nft "$ROOTFS/etc/nftables.nft"
echo "nameserver 127.0.0.1" > "$ROOTFS/etc/resolv.conf"

# 5. Mount points for Sculpt OS read-only virtio_fs (leaf certs + providers.toml)
mkdir -p "$ROOTFS/mnt/proxy_cfg" "$ROOTFS/etc/ssl/proxy" "$ROOTFS/etc/ssl/unbound" "$ROOTFS/etc/proxy"

# 6. PID 1 /init script: tune kernel sysctls for 49,151 conns, mount virtio_fs, launch s6
cat <<'EOF' > "$ROOTFS/init"
#!/bin/sh
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin

mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t devtmpfs devtmpfs /dev
mkdir -p /dev/pts /run /var/log
mount -t devpts devpts /dev/pts

# Kernel sysctls to support max_concurrent_conns = 49151 & listen_backlog = 4096
sysctl -w fs.file-max=262144
sysctl -w fs.nr_open=262144
sysctl -w net.core.somaxconn=4096
sysctl -w net.ipv4.ip_local_port_range="10000 65000"

# Bring up loopback and VirtIO NIC
ip link set lo up
ip link set eth0 up
udhcpc -i eth0 -n -q -s /usr/share/udhcpc/default.script || true

# Mount read-only secrets & signed leaf certs exposed by Sculpt OS virtio_fs
mount -t virtiofs -o ro proxy_cfg /mnt/proxy_cfg
mount --bind /mnt/proxy_cfg/ssl /etc/ssl/proxy
mount --bind /mnt/proxy_cfg/unbound /etc/ssl/unbound
mount --bind /mnt/proxy_cfg/proxy /etc/proxy

# Start s6 supervision tree
mkdir -p /run/service
s6-rc-init -c /etc/s6-rc/compiled /run/service
s6-rc -u change default &
exec s6-svscan /run/service
EOF
chmod 755 "$ROOTFS/init"

# 7. Define s6-rc service dependency graph:
#    unbound-anchor -> unbound -> llm-mitm-proxy -> nftables -> nft-ip-refresh
SRC="$ROOTFS/etc/s6-rc/source"
mkdir -p "$SRC/unbound-anchor" \
         "$SRC/unbound/dependencies.d" \
         "$SRC/llm-mitm-proxy/dependencies.d" \
         "$SRC/nftables/dependencies.d" \
         "$SRC/nft-ip-refresh/dependencies.d" \
         "$SRC/default/contents.d"

# Service 1: unbound-anchor (oneshot)
echo "oneshot" > "$SRC/unbound-anchor/type"
cat <<'EOF' > "$SRC/unbound-anchor/up"
#!/command/execlineb -P
s6-setuidgid unbound
foreground { /usr/sbin/unbound-anchor -a /var/lib/unbound/root.key }
exit 0
EOF

# Service 2: unbound (longrun, completely unprivileged on ports 1053 & 1853)
echo "longrun" > "$SRC/unbound/type"
touch "$SRC/unbound/dependencies.d/unbound-anchor"
cat <<'EOF' > "$SRC/unbound/run"
#!/command/execlineb -P
fdmove -c 2 1
s6-setuidgid unbound
/usr/sbin/unbound -d -p -c /etc/unbound/unbound.conf
EOF
chmod 755 "$SRC/unbound/run"

# Service 3: llm-mitm-proxy (longrun, unprivileged on 8443, 131072 FD softlimit)
echo "longrun" > "$SRC/llm-mitm-proxy/type"
touch "$SRC/llm-mitm-proxy/dependencies.d/unbound"
cat <<'EOF' > "$SRC/llm-mitm-proxy/run"
#!/command/execlineb -P
fdmove -c 2 1
s6-softlimit -o 131072
s6-setuidgid proxyuser
/usr/local/bin/llm-mitm-proxy
EOF
chmod 755 "$SRC/llm-mitm-proxy/run"

# Service 4: nftables (oneshot, loads firewall & initial @llm_ips set)
echo "oneshot" > "$SRC/nftables/type"
touch "$SRC/nftables/dependencies.d/llm-mitm-proxy"
cat <<'EOF' > "$SRC/nftables/up"
#!/command/execlineb -P
foreground { /usr/sbin/nft -f /etc/nftables.nft }
/usr/local/bin/refresh-nft-ips.sh
EOF
cat <<'EOF' > "$SRC/nftables/down"
#!/command/execlineb -P
/usr/sbin/nft flush ruleset
EOF

# Service 5: nft-ip-refresh (longrun, refreshes CDN IPs every 300s without crond)
echo "longrun" > "$SRC/nft-ip-refresh/type"
touch "$SRC/nft-ip-refresh/dependencies.d/nftables"
cat <<'EOF' > "$SRC/nft-ip-refresh/run"
#!/command/execlineb -P
fdmove -c 2 1
foreground { /bin/s6-sleep 300 }
/usr/local/bin/refresh-nft-ips.sh
EOF
chmod 755 "$SRC/nft-ip-refresh/run"

# Default bundle
echo "bundle" > "$SRC/default/type"
touch "$SRC/default/contents.d/nft-ip-refresh"

# 8. Compile s6-rc database and pack compressed cpio initramfs
s6-rc-compile "$ROOTFS/etc/s6-rc/compiled" "$SRC"
(cd "$ROOTFS" && find . -print0 | cpio --null -ov --format=newc | gzip -9 > "$OUT_DIR/initramfs-proxy.cpio.gz")

ls -lh "$OUT_DIR"
