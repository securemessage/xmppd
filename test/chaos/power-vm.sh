#!/bin/sh
# Power-cut test: run the packaged xmppd in a throwaway bhyve VM, switch the VM
# off under load, boot it again and check the messages.
#
# FreeBSD with bhyve only. Uses root through $SUDO (default doas) to build the
# image, run the VM and configure one tap interface. The VM has a host-only
# network: no bridge, no forwarding.
#
# Usage:
#   sh test/chaos/power-vm.sh build ROOT_TREE   make the disk image
#   sh test/chaos/power-vm.sh run [CUTS]        boot, control run, then CUTS power cuts (default 3)
#   sh test/chaos/power-vm.sh clean             stop the VM, remove tap and image
#
# ROOT_TREE is a FreeBSD root directory, for example a jail's, with the xmppd
# package and its libraries installed and a kernel in boot/kernel. Kernel and
# userland must match. The tree is copied, never changed.
#
# Environment:
#   CHAOS_VM_DIR  working directory, about 6 GB (required)
#   CHAOS_NET     first three octets of an unused /30 (default 10.199.77)
#   SLIXPYTHON    python with slixmpp (default: python3)
#   SUDO          default doas
#
# Pass: xmppd starts by itself after each cut, no offline message is lost, and
# missing archive rows are one block at the end. Its length is printed.
set -eu

here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
work=${CHAOS_VM_DIR:?set CHAOS_VM_DIR to a scratch directory}
net=${CHAOS_NET:-10.199.77}
sudo=${SUDO:-doas}
python=${SLIXPYTHON:-python3}
vm=xmppd-chaos-power
pool=xmppdchaos
port=5222
guest=$net.2
accounts=40

case $work in
/*/*) ;;
*) echo "error: CHAOS_VM_DIR must be an absolute path below another directory" >&2; exit 2 ;;
esac

write_guest_config() {
    tree=$1
    $sudo tee "$tree/etc/rc.conf" > /dev/null <<CONF
hostname="chaos-vm"
ifconfig_vtnet0="inet $guest/30"
zfs_enable="YES"
xmppd_enable="YES"
sendmail_enable="NONE"
syslogd_flags="-ss"
cron_enable="NO"
sshd_enable="NO"
growfs_enable="NO"
CONF
    $sudo tee "$tree/boot/loader.conf" > /dev/null <<CONF
console="comconsole"
autoboot_delay="1"
zfs_load="YES"
virtio_load="YES"
vfs.root.mountfrom="zfs:$pool/ROOT"
CONF
    $sudo tee "$tree/etc/fstab" < /dev/null > /dev/null
    openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj /CN=localhost \
        -keyout "$work/key.pem" -out "$work/cert.pem" 2>/dev/null
    $sudo install -o "$uid" -g "$gid" -m 0600 "$work/key.pem" "$tree/usr/local/etc/xmppd/chaos-key.pem"
    $sudo install -m 0644 "$work/cert.pem" "$tree/usr/local/etc/xmppd/chaos-cert.pem"
    $sudo tee "$tree/usr/local/etc/xmppd/xmppd.conf" > /dev/null <<CONF
[server]
hostname = localhost
bind_address = 0.0.0.0
c2s_port = $port
user = jabber
db_path = /var/db/xmppd
[core]
workers = 4
[muc]
host = conference.localhost
[tls]
cert = /usr/local/etc/xmppd/chaos-cert.pem
key = /usr/local/etc/xmppd/chaos-key.pem
[auth]
rate_limit = false
scram_nonce_skew_seconds = 1
[master]
core_path = /usr/local/libexec/xmppd/xmppd-core
auth_path = /usr/local/libexec/xmppd/xmppd-auth
s2s_path = /usr/local/libexec/xmppd/xmppd-s2s
CONF
}

add_accounts() {
    jot $accounts 0 | xargs -P 4 -I % $sudo chroot -u "$uid" -g "$gid" "$1" \
        /usr/local/bin/xmppctl --db /var/db/xmppd --password chaospass adduser "chaos-%@localhost" \
        > "$work/accounts.log" 2>&1
}

build() {
    source=${1:?build needs ROOT_TREE}
    for path in boot/kernel/kernel usr/local/libexec/xmppd/xmppd-core; do
        if [ ! -f "$source/$path" ]; then echo "error: $source/$path not found" >&2; exit 2; fi
    done
    if [ -e "$work/disk.img" ] || [ -e "$work/tree" ]; then
        echo "error: $work is in use; run clean first" >&2
        exit 2
    fi
    mkdir -p "$work"
    tree=$work/tree
    # xmppctl needs the library hints below when it runs in the tree.
    $sudo rsync -aHx --include /var/run/ld-elf.so.hints --exclude '/var/run/*' --exclude '/dev/*' \
        --exclude '/proc/*' --exclude '/var/db/xmppd/*' --exclude '/root/*' --exclude '/tmp/*' \
        "$source/" "$tree/"
    # The host may have no jabber user, so take the numeric id from the tree.
    uid=$(awk -F: '$1 == "jabber" { print $3 }' "$tree/etc/passwd")
    gid=$(awk -F: '$1 == "jabber" { print $3 }' "$tree/etc/group")
    $sudo install -d -o "$uid" -g "$gid" -m 0750 "$tree/var/db/xmppd"
    write_guest_config "$tree"
    add_accounts "$tree"
    $sudo makefs -t zfs -s 5g -o poolname=$pool -o rootpath=/ -o bootfs=$pool/ROOT \
        -o "fs=$pool;mountpoint=none" -o "fs=$pool/ROOT;mountpoint=/;canmount=noauto" \
        "$work/part.zfs" "$tree"
    $sudo mkimg -s gpt -b /boot/pmbr -p freebsd-boot:=/boot/gptzfsboot \
        -p freebsd-zfs:="$work/part.zfs" -o "$work/disk.img"
    $sudo rm -rf "$work/part.zfs" "$tree"
    echo "image ready: $work/disk.img"
}

make_tap() {
    if [ -f "$work/tap" ]; then return; fi
    if ifconfig | grep -qF "inet $net."; then
        echo "error: $net.0/30 is in use; set CHAOS_NET" >&2
        exit 2
    fi
    $sudo ifconfig tap create > "$work/tap"
}

power_off() {
    if [ -e "/dev/vmm/$vm" ]; then
        $sudo bhyvectl --vm=$vm --force-poweroff 2>/dev/null || true
        $sudo bhyvectl --vm=$vm --destroy
    fi
}

boot() {
    tap=$(cat "$work/tap")
    $sudo bhyveload -m 2G -c /dev/null -d "$work/disk.img" $vm
    $sudo daemon -f -o "$work/console.log" bhyve -A -H -P -c 2 -m 2G -s 0,hostbridge -s 31,lpc \
        -s 3,virtio-blk,"$work/disk.img" -s 4,virtio-net,"$tap" -l com1,stdio $vm
    sleep 1
    # The address goes away with the previous VM. Without it, connections to
    # the guest would leave through the default route.
    $sudo ifconfig "$tap" inet "$net.1/30" up
    if ! route -n get "$guest" | grep -q "interface: $tap"; then
        echo "error: no private route to the VM" >&2
        exit 1
    fi
    waited=0
    while ! nc -z -w 1 "$guest" $port 2>/dev/null; do
        waited=$((waited + 1))
        if [ $waited -ge 180 ]; then echo "xmppd did not start; see $work/console.log" >&2; return 1; fi
        sleep 1
    done
    # The port opens before xmppd can log anyone in.
    echo "port open after about $waited s"
    timeout 60 "$python" "$here/ledger.py" wait --host "$guest" --port $port \
        --base $((accounts - 1)) --seconds 50 || return 1
}

ledger() {
    mode=$1 name=$2 base=$3
    shift 3
    timeout 60 "$python" "$here/ledger.py" "$mode" --host "$guest" --port $port \
        --ledger "$work/$name.json" --base "$base" "$@"
}

# power_cut NUMBER: off after 8 to 12 seconds of load.
power_cut() {
    base=$(($1 * 3))
    echo "--- power cut $1 ---"
    ledger send "cut$1" "$base" --seconds 14 --offline-every 25 > "$work/cut$1.send" 2>&1 &
    sender=$!
    sleep $((8 + $1 % 5))
    power_off
    # The sender ends offline on purpose, so its exit status says nothing here.
    wait $sender || true
    cat "$work/cut$1.send"
    boot || return 1
    ledger verify "cut$1" "$base" --allow-archive-loss > "$work/cut$1.verify" 2>&1 || {
        cat "$work/cut$1.verify"
        return 1
    }
    cat "$work/cut$1.verify"
    ! grep -q 'at the end=False' "$work/cut$1.verify"
}

run() {
    cuts=${1:-3}
    if [ "$cuts" -gt $((accounts / 3 - 1)) ]; then echo "error: too many cuts" >&2; exit 2; fi
    if [ ! -f "$work/disk.img" ]; then echo "error: run build first" >&2; exit 2; fi
    make_tap
    power_off
    boot
    echo "--- control ---"
    ledger send control 0 --seconds 6 --offline-every 25
    ledger verify control 0
    failed=0
    cut=1
    while [ $cut -le "$cuts" ]; do
        if power_cut $cut; then echo "PASS cut $cut"; else echo "FAIL cut $cut"; failed=$((failed + 1)); fi
        cut=$((cut + 1))
    done
    power_off
    echo "power summary: cuts=$cuts failed=$failed"
    [ $failed -eq 0 ]
}

clean() {
    power_off
    if [ -f "$work/tap" ]; then
        $sudo ifconfig "$(cat "$work/tap")" destroy
        rm "$work/tap"
    fi
    $sudo rm -rf "$work/disk.img" "$work/part.zfs" "$work/tree"
}

case ${1:-} in
build) build "${2:-}" ;;
run) run "${2:-}" ;;
clean) clean ;;
*) awk 'NR == 1 { next } /^#/ { sub(/^# ?/, ""); print; next } { exit }' "$0"; exit 2 ;;
esac
