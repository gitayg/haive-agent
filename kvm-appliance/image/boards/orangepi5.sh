# Orange Pi 5 (RK3588S): no HDMI input, so it takes a USB HDMI capture stick.
BASE_URL="${BASE_URL:-https://github.com/Joshua-Riek/ubuntu-rockchip/releases/download/v2.4.0/ubuntu-24.04-preinstalled-server-arm64-orangepi-5.img.xz}"
FAMILY=ubuntu
DTB=rockchip/rk3588s-orangepi-5.dtb
OVERLAYS="rk3588-dwc3-peripheral.dtbo"
