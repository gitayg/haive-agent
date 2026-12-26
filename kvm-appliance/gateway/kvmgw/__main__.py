import logging
from aiohttp import web
from . import config
from .server import build_app

def main():
    logging.basicConfig(level=logging.INFO, format="%(asctime)s kvmgw %(message)s")
    config.read_capture_env()
    logging.info("starting gateway on %s:%s (capture=%r, mode=%s)",
                 config.HTTP_HOST, config.HTTP_PORT, config.CAPTURE_DEV, config.VIDEO_MODE)
    web.run_app(build_app(), host=config.HTTP_HOST, port=config.HTTP_PORT, print=None)

if __name__ == "__main__":
    main()
