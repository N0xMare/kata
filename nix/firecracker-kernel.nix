# Minimal deterministic uncompressed x86_64 Linux `vmlinux` kernel for
# `kata-provider-firecracker` (ADR 0006).
#
# Built from kata's locked nixpkgs LTS kernel (`pkgs.linuxPackages.kernel`)
# starting from `x86_64_defconfig` with desktop/hardware drivers stripped and
# Firecracker's required paravirt + virtio + EROFS subsystems compiled built-in:
#   - PVH direct boot (`CONFIG_PVH=y`) + KVM guest paravirtualization
#   - virtio-mmio, virtio-blk, virtio-vsock (`CONFIG_VIRTIO_VSOCKETS=y`)
#   - EROFS (read-only Nix closure rootfs), tmpfs (`/work`), ext4, overlayfs
#   - 8250 serial console, seccomp, namespaces, cgroups
#   - Zero modules, zero USB/DRM/sound/wireless/Bluetooth/ATA/SCSI/HID/NIC drivers
#
# Realize from the kata checkout:
#     nix build -o .kata/firecracker-kernel-root -f nix/firecracker-kernel.nix
{
  pkgs ? import (import ./nixpkgs-pin.nix) { system = builtins.currentSystem; },
}:

let
  baseKernel = pkgs.linuxPackages.kernel;
  kernelConfig = pkgs.writeText "kata-firecracker.config" ''
    # Strip loadable modules and desktop/physical hardware drivers.
    CONFIG_MODULES=n
    CONFIG_DRM=n
    CONFIG_SOUND=n
    CONFIG_USB_SUPPORT=n
    CONFIG_WIRELESS=n
    CONFIG_WLAN=n
    CONFIG_BT=n
    CONFIG_RFKILL=n
    CONFIG_ATA=n
    CONFIG_SCSI=n
    CONFIG_MD=n
    CONFIG_HID_SUPPORT=n
    CONFIG_INPUT=n
    CONFIG_NFS_FS=n
    CONFIG_NFSD=n
    CONFIG_CIFS=n
    CONFIG_NET_VENDOR_INTEL=n
    CONFIG_NET_VENDOR_REALTEK=n
    CONFIG_NET_VENDOR_BROADCOM=n
    CONFIG_NET_VENDOR_AMD=n
    CONFIG_NET_VENDOR_MARVELL=n
    CONFIG_NET_VENDOR_MELLANOX=n
    CONFIG_VIRTIO_NET=n
    CONFIG_BLK_DEV_INITRD=n

    # Firecracker x86_64 KVM guest + PVH boot.
    CONFIG_HYPERVISOR_GUEST=y
    CONFIG_PARAVIRT=y
    CONFIG_KVM_GUEST=y
    CONFIG_PVH=y
    CONFIG_ACPI=y
    CONFIG_PCI=y
    CONFIG_VIRTIO_MENU=y
    CONFIG_VIRTIO=y
    CONFIG_VIRTIO_MMIO=y
    CONFIG_VIRTIO_MMIO_CMDLINE_DEVICES=y
    CONFIG_VIRTIO_BLK=y
    CONFIG_HW_RANDOM=y
    CONFIG_HW_RANDOM_VIRTIO=y

    # Virtio-vsock (multiplexed by Firecracker onto host AF_UNIX socket).
    CONFIG_NET=y
    CONFIG_UNIX=y
    CONFIG_INET=y
    CONFIG_VSOCKETS=y
    CONFIG_VSOCKETS_LOOPBACK=y
    CONFIG_VIRTIO_VSOCKETS=y
    CONFIG_VIRTIO_VSOCKETS_COMMON=y

    # Serial console & filesystems for hermetic EROFS rootfs + tmpfs /work.
    CONFIG_TTY=y
    CONFIG_UNIX98_PTYS=y
    CONFIG_SERIAL_8250=y
    CONFIG_SERIAL_8250_CONSOLE=y
    CONFIG_DEVTMPFS=y
    CONFIG_DEVTMPFS_MOUNT=y
    CONFIG_PROC_FS=y
    CONFIG_SYSFS=y
    CONFIG_TMPFS=y
    CONFIG_TMPFS_POSIX_ACL=y
    CONFIG_MISC_FILESYSTEMS=y
    CONFIG_EROFS_FS=y
    CONFIG_EROFS_FS_ZIP=y
    CONFIG_EXT4_FS=y
    CONFIG_OVERLAY_FS=y

    # Containment & runtime primitives inside the guest.
    CONFIG_SECCOMP=y
    CONFIG_SECCOMP_FILTER=y
    CONFIG_NAMESPACES=y
    CONFIG_CGROUPS=y
    CONFIG_CGROUP_PIDS=y
    CONFIG_MEMCG=y
    CONFIG_IO_URING=y
    CONFIG_PANIC_ON_OOPS=y
    CONFIG_PANIC_TIMEOUT=1
  '';
in
pkgs.stdenv.mkDerivation {
  pname = "kata-firecracker-vmlinux";
  version = baseKernel.version;
  src = baseKernel.src;

  nativeBuildInputs = with pkgs; [
    bc
    bison
    flex
    perl
    pkg-config
    elfutils
    openssl
    python3
  ];

  # Deterministic kernel build timestamps & host identifiers.
  KBUILD_BUILD_TIMESTAMP = "1970-01-01 00:00:00 UTC";
  KBUILD_BUILD_USER = "kata";
  KBUILD_BUILD_HOST = "kata";
  KBUILD_BUILD_VERSION = "1";

  configurePhase = ''
    runHook preConfigure
    make ARCH=x86_64 x86_64_defconfig
    scripts/kconfig/merge_config.sh -m .config ${kernelConfig}
    make ARCH=x86_64 olddefconfig
    # Verify load-bearing Firecracker guest options survived olddefconfig.
    for opt in \
      CONFIG_PVH=y \
      CONFIG_VIRTIO_MMIO=y \
      CONFIG_VIRTIO_BLK=y \
      CONFIG_VIRTIO_VSOCKETS=y \
      CONFIG_EROFS_FS=y \
      CONFIG_TMPFS=y \
      CONFIG_SERIAL_8250_CONSOLE=y; do
      grep -qx "$opt" .config || { echo "missing required kernel config: $opt" >&2; exit 1; }
    done
    # Confirm no virtio-net driver is built in (hardware zero-NIC invariant).
    if grep -qx 'CONFIG_VIRTIO_NET=y' .config; then
      echo "unexpected CONFIG_VIRTIO_NET=y in offline Firecracker kernel" >&2
      exit 1
    fi
    runHook postConfigure
  '';

  buildPhase = ''
    runHook preBuild
    make -j"$NIX_BUILD_CORES" ARCH=x86_64 vmlinux
    runHook postBuild
  '';

  installPhase = ''
    runHook preInstall
    mkdir -p "$out"
    install -Dm0644 vmlinux "$out/vmlinux"
    install -Dm0644 .config "$out/kernel.config"
    runHook postInstall
  '';
}
