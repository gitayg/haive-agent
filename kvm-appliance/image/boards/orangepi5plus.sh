# Orange Pi 5 Plus (RK3588): HDMI input on the board.
BASE_URL="${BASE_URL:-https://github.com/Joshua-Riek/ubuntu-rockchip/releases/download/v2.4.0/ubuntu-24.04-preinstalled-server-arm64-orangepi-5-plus.img.xz}"
FAMILY=ubuntu
DTB=rockchip/rk3588-orangepi-5-plus.dtb
# The base image has the HDMI input off and the USB-C port deciding its own role.
OVERLAYS="rk3588-hdmirx.dtbo rk3588-dwc3-peripheral.dtbo"
