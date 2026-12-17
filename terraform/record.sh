#!/usr/bin/env bash
# Creates a VM, records its boot into crates/measure/testdata, and destroys it:
#
#   terraform/record.sh <image> <platform> <terraform folder> [terraform arguments]
#   terraform/record.sh ubuntu gcp-tdx terraform -var project=... -var allowed_cidr=...
set -euo pipefail
image=$1 platform=$2 dir=$3
shift 3
# By name: where the trap runs from a function, "$@" is what the function was given.
arguments=("$@")

trap 'terraform -chdir="$dir" destroy -auto-approve "${arguments[@]}" > /dev/null' EXIT
terraform -chdir="$dir" apply -auto-approve "$@" > /dev/null
host=$(terraform -chdir="$dir" output -raw host)

ssh="ssh -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=8"
# Up, and booted from a unified kernel image: GRUB leaves BOOT_IMAGE on the command line.
up="systemctl is-system-running | grep -qE 'running|degraded' && ! grep -q BOOT_IMAGE /proc/cmdline"
# For 15 minutes at most: one that does not boot is destroyed, not waited for.
wait_up() {
  local end=$((SECONDS + 900))
  until $ssh "$host" "$up" 2> /dev/null; do
    if ((SECONDS > end)); then echo "$host does not come up" >&2; exit 1; fi
    sleep 10
  done
}

wait_up
# Recorded on a boot after the first: some images grow their disk on the first one.
$ssh "$host" 'sudo reboot || reboot' 2> /dev/null || true
sleep 30
wait_up
cargo run -q -p teeware-measure --example record -- "$image" "$platform" "$host"
