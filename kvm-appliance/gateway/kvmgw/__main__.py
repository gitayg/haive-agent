import logging
import os
import ssl
from aiohttp import web
from . import config
from .server import build_app

def main():
    logging.basicConfig(level=logging.INFO, format="%(asctime)s kvmgw %(message)s")
    config.read_capture_env()

    ssl_ctx = None
    if os.path.exists(config.TLS_CERT) and os.path.exists(config.TLS_KEY):
        ssl_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ssl_ctx.load_cert_chain(config.TLS_CERT, config.TLS_KEY)
    elif config.HTTP_HOST not in ("127.0.0.1", "::1", "localhost"):
        logging.warning("no TLS cert/key at %s: serving PLAINTEXT HTTP on %s — the access token "
                        "and all HID/video/virtual-media control cross the network in clear. "
                        "Generate a cert, or bind KVM_HTTP_HOST to 127.0.0.1/usb0.",
                        config.TLS_CERT, config.HTTP_HOST)
    if config.AUTH_OPEN and not config.AUTH_TOKEN:
        logging.warning("KVM_AUTH_OPEN is set with no token: the console is OPEN to anyone who can "
                        "reach %s:%s — keyboard/mouse injection, screen and virtual-media attach, "
                        "all UNAUTHENTICATED.", config.HTTP_HOST, config.HTTP_PORT)

    logging.info("starting gateway on %s://%s:%s (capture=%r, mode=%s)",
                 "https" if ssl_ctx else "http", config.HTTP_HOST, config.HTTP_PORT,
                 config.CAPTURE_DEV, config.VIDEO_MODE)
    web.run_app(build_app(), host=config.HTTP_HOST, port=config.HTTP_PORT,
                ssl_context=ssl_ctx, print=None)

if __name__ == "__main__":
    main()
