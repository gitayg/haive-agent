#!/bin/bash
# Runs INSIDE the aarch64 rootfs (via qemu chroot). Installs the appliance
# dependencies, builds ustreamer, creates the gateway venv, and enables services.
set -euxo pipefail
export DEBIAN_FRONTEND=noninteractive

PKGS="$(grep -vE '^\s*#|^\s*$' /opt/kvm/image/packages.txt | tr '\n' ' ')"
APT_OPTS="-o Acquire::Retries=5 -o Acquire::http::Timeout=30"
apt-get $APT_OPTS update
apt-get $APT_OPTS install -y --no-install-recommends $PKGS
apt-get clean

# --- ustreamer (HDMI-RX / UVC -> MJPEG) built from source, pinned ---
if ! command -v ustreamer >/dev/null; then
  git clone --depth 1 -b v6.11 https://github.com/pikvm/ustreamer /tmp/ustreamer
  make -C /tmp/ustreamer WITH_GPIO=0 WITH_SYSTEMD=0 WITH_JANUS=0 -j"$(nproc)"
  install -m0755 /tmp/ustreamer/ustreamer /usr/bin/ustreamer
  rm -rf /tmp/ustreamer
fi

# --- gateway python venv ---
python3 -m venv /opt/kvm/gateway/venv
/opt/kvm/gateway/venv/bin/pip install --no-cache-dir -U pip
/opt/kvm/gateway/venv/bin/pip install --no-cache-dir -r /opt/kvm/gateway/requirements.txt

# --- USB gadget prerequisites ---
# configfs + the composite + dwc3 OTG modules must load at boot.
cat > /etc/modules-load.d/kvm.conf <<'EOF'
libcomposite
dwc3
usb_f_hid
usb_f_mass_storage
usb_f_ncm
EOF
# configfs mount (most images already mount it; ensure it)
grep -q configfs /etc/fstab || echo "none /sys/kernel/config configfs defaults 0 0" >> /etc/fstab

# NOTE (hardware bring-up TODO): the Type-C/USB3 port must be in peripheral/OTG
# (dr_mode). On Orange Pi 5 Plus this is a device-tree setting (usbdrd3 dr_mode
# = "otg" or "peripheral"). Ubuntu-Rockchip exposes overlays under
# /boot/firmware/; enable the OTG/peripheral overlay there, or ship a .dtbo.
# Left as a documented step because it is board/kernel-revision specific.

# --- services ---
systemctl enable kvm-gadget.service kvm-gateway.service kvm-firstboot.service kvm-enroll.service
# The agent (build.sh put it there, signature checked) starts once the board is enrolled.
/usr/local/bin/it-ai --version
ln -sf /opt/kvm/system/kvm-enroll.sh /usr/local/bin/kvm-enroll
chmod 600 /etc/kvm/gateway.env

# Each board makes its own at first boot. The hub tells devices apart by the machine id, so two
# boards flashed from one image must not share it (nor their SSH host keys).
truncate -s 0 /etc/machine-id
rm -f /var/lib/dbus/machine-id /etc/ssh/ssh_host_*

# --- hostname / identity ---
echo "haive-kvm" > /etc/hostname
sed -i 's/127.0.1.1.*/127.0.1.1\thaive-kvm/' /etc/hosts || true

echo "customize-rootfs: done"
