# Radxa ROCK 5T (RK3588): HDMI input on the board, on in Radxa's own image.
BASE_URL="${BASE_URL:-https://github.com/radxa-build/rock-5t/releases/download/rsdk-r7/rock-5t_bookworm_kde_r7.output_512.img.xz}"
FAMILY=radxa
DTB=rockchip/rk3588-rock-5t.dtb
OVERLAYS="rk3588-dwc3-peripheral.dtbo"
