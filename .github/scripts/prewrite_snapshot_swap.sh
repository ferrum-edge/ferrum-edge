#!/usr/bin/env bash
# Write every active swap file out in full when it lives on a dm-snapshot.
#
# Some hosted `ubuntu-26.04` runners (the ones on AWS) mount `/` from
# `/dev/mapper/cow-root`, a device-mapper snapshot. The first write to each
# 4 KiB block of such a device makes the kernel allocate memory for a new
# snapshot exception. A swap file made with `fallocate` has no written blocks,
# so every first swap-out needs memory at the moment none is left. The kernel
# then stalls, the runner agent stalls with it, and GitHub reports "The hosted
# runner lost communication with the server" about an hour later.
#
# Once a block has been written the snapshot only redirects later writes, so
# filling the file before the compile removes that allocation. Measurements:
# docs/ci_cd.md, "Lost runners on snapshot-root hosts".
#
# Hosts whose root is an ordinary partition are left alone.
set -euo pipefail

# Read the list up front: `swapoff` below changes /proc/swaps. Only the tests in
# test_unit_ci.py name another list.
mapfile -t swaps < "${SWAPS_FILE:-/proc/swaps}"

for entry in "${swaps[@]}"; do
  read -r swap_path swap_type _ <<< "$entry"
  if [ "$swap_type" != file ]; then
    continue
  fi
  source_device="$(findmnt -n -o SOURCE -T "$swap_path")"
  case "$source_device" in
    /dev/mapper/*) ;;
    *) continue ;;
  esac
  # Status line: `<start> <length> <target type> ...`.
  target="$(sudo dmsetup status "${source_device#/dev/mapper/}" | awk '{print $3}')"
  if [ "$target" != snapshot ]; then
    continue
  fi

  size_bytes="$(stat -c %s "$swap_path")"
  started="$SECONDS"
  sudo swapoff "$swap_path"
  # `notrunc` keeps the blocks that `fallocate` reserved. Direct I/O keeps the
  # zeros out of the page cache.
  sudo dd if=/dev/zero of="$swap_path" bs=16M count="$size_bytes" \
    iflag=count_bytes oflag=direct conv=notrunc status=none
  sudo mkswap "$swap_path" > /dev/null
  sudo swapon "$swap_path"
  echo "Wrote out swap file ${swap_path} (${size_bytes} bytes) on snapshot device ${source_device} in $((SECONDS - started))s"
done
