#!/bin/bash
# Runs INSIDE the aarch64 rootfs (chroot). Installs the appliance dependencies, builds ustreamer,
# creates the gateway venv, sets the board's boot options and enables the services.
set -euxo pipefail
export DEBIAN_FRONTEND=noninteractive
. /etc/kvm/board.env

APT_OPTS="-o Acquire::Retries=5 -o Acquire::http::Timeout=30"
if [ "$FAMILY" = radxa ]; then
  # Radxa has this board's image with a KDE desktop only. Keep the system, drop the desktop.
  apt-mark manual $(dpkg-query -W -f '${db:Status-Status} ${Package}\n' | sed -n 's/^installed //p' | grep -E '^(linux-|u-boot|rsetup|radxa-|firmware-|network-manager$|wpasupplicant$|openssh-|sudo$|systemd|dbus|udev|initramfs|device-tree|librockchip|rockchip|libpam|ca-certificates$|curl$|xz-utils$|kmod$|iproute2$|e2fsprogs$|dosfstools$|cloud-|parted$|gdisk$|avahi-daemon$)') > /dev/null
  apt-get purge -y 'firefox-esr*' 'chromium*' 'plasma-*' 'kde-*' 'kwin-*' 'sddm*' 'maliit-*' 'mariadb-*' 'xserver-xorg*' 'breeze*' 'libreoffice*' 'vlc*' samba samba-common
  apt-get autoremove -y --purge
  systemctl set-default multi-user.target
fi

PKGS="$(grep -vE '^\s*#|^\s*$' /opt/kvm/image/packages.txt | tr '\n' ' ')"
apt-get $APT_OPTS update
apt-get $APT_OPTS install -y --no-install-recommends $PKGS

# --- ustreamer (HDMI input / USB capture -> MJPEG) built from source, pinned to a commit ---
# Pin to an immutable commit, not the movable tag `v6.11`, so a moved tag or a compromised
# upstream can't slip attacker-controlled C into this root-run capture service. The SHA is the
# commit that tag `v6.11` pointed to (git tag -> peeled commit).
USTREAMER_SHA="dfeefe5a1cd7bdfbe217bea0e268b549745e2698"
if ! command -v ustreamer >/dev/null; then
  git clone --filter=blob:none https://github.com/pikvm/ustreamer /tmp/ustreamer
  git -C /tmp/ustreamer checkout -q "$USTREAMER_SHA"
  got="$(git -C /tmp/ustreamer rev-parse HEAD)"
  [ "$got" = "$USTREAMER_SHA" ] || { echo "ustreamer commit mismatch: got $got want $USTREAMER_SHA" >&2; exit 1; }
  make -C /tmp/ustreamer WITH_GPIO=0 WITH_SYSTEMD=0 WITH_JANUS=0 -j"$(nproc)"
  install -m0755 /tmp/ustreamer/ustreamer /usr/bin/ustreamer
  rm -rf /tmp/ustreamer
fi
ustreamer --version

# --- gateway python venv ---
python3 -m venv /opt/kvm/gateway/venv
/opt/kvm/gateway/venv/bin/pip install --no-cache-dir -r /opt/kvm/gateway/requirements.txt

# --- USB gadget modules, loaded at boot ---
cat > /etc/modules-load.d/kvm.conf <<'EOF'
libcomposite
usb_f_hid
usb_f_mass_storage
usb_f_ncm
EOF

# --- boot options: the HDMI input on, the USB-C port as a device (it is the target's keyboard) ---
if [ "$FAMILY" = radxa ]; then
  for o in $OVERLAYS; do mv "/boot/dtbo/$o.disabled" "/boot/dtbo/$o"; done
else
  l=""; for o in $OVERLAYS; do l="$l device-tree/rockchip/overlay/$o"; done
  echo "U_BOOT_FDT_OVERLAYS=\"${l# }\"" >> /etc/default/u-boot
fi
u-boot-update
cat /boot/extlinux/extlinux.conf

# --- accounts: one, `moorai`, kept password-locked; admin is via the hub-enrolled agent or an
# operator-provisioned SSH key, never a network password. The web console access code is a
# SEPARATE secret (the gateway token) and is never the OS login password. ---
useradd -m -s /bin/bash -G sudo,video moorai
passwd -l moorai
if [ "$FAMILY" = radxa ]; then
  # The first start makes radxa/radxa and rock/rock, and turns SSH off.
  sed -i -E '/^\s*(add_user|user_append_group)\b/d; /^\s*disable_service ssh/d; /^\s*if headless enable_service ssh/d' /mnt/setup/before.txt
else
  # cloud-init: no default users; SSH password auth off (keys only).
  cat > /mnt/setup/user-data <<'EOF'
#cloud-config
# The board's account is "moorai" (password-locked). SSH password login is disabled; use keys.
users: []
ssh_pwauth: false
EOF
fi
systemctl enable ssh.service || systemctl enable ssh.socket
# Harden sshd: no password logins (keys only) and no direct root login. The web console access
# code is not an OS credential, so it can never be used to SSH in even if it leaks.
install -d -m0755 /etc/ssh/sshd_config.d
cat > /etc/ssh/sshd_config.d/10-kvm-hardening.conf <<'EOF'
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitRootLogin prohibit-password
EOF

# --- services ---
systemctl enable kvm-gadget.service kvm-gateway.service kvm-firstboot.service kvm-enroll.service
/usr/local/bin/it-ai --version
ln -sf /opt/kvm/system/kvm-enroll.sh /usr/local/bin/kvm-enroll
chmod 600 /etc/kvm/gateway.env
cp /opt/kvm/image/setup-readme.txt /mnt/setup/MOORAI.TXT

# Each board makes its own at first boot. The hub tells devices apart by the machine id, so two
# boards flashed from one image must not share it (nor their SSH host keys).
truncate -s 0 /etc/machine-id
rm -f /var/lib/dbus/machine-id /etc/ssh/ssh_host_*
cat > /etc/systemd/system/kvm-hostkeys.service <<'EOF'
[Unit]
Description=SSH host keys of this board
Before=ssh.service ssh.socket
ConditionPathExists=!/etc/ssh/ssh_host_ed25519_key

[Service]
Type=oneshot
ExecStart=/usr/bin/ssh-keygen -A

[Install]
WantedBy=multi-user.target
EOF
systemctl enable kvm-hostkeys.service

# --- hostname ---
echo "moorai-kvm" > /etc/hostname
sed -i '/^127\.0\.1\.1/d' /etc/hosts; printf '127.0.1.1\tmoorai-kvm\n' >> /etc/hosts
[ "$FAMILY" != radxa ] || sed -i '/^\s*update_generic_hostname/d' /mnt/setup/before.txt

apt-get clean
rm -rf /var/lib/apt/lists/* /tmp/* /root/.cache
echo "customize-rootfs: done"
