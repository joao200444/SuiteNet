import argparse
import sys
import time

from suitenet import NAME, VERSION
from suitenet.app.api import Api
from suitenet.app.container import Core
from suitenet.paths import UI


def run_headless(core, seconds):
    print(f"{NAME} {VERSION} - proxy em {core.proxy.address()[0]}:{core.proxy.address()[1]}")
    try:
        deadline = time.time() + seconds if seconds else None
        while deadline is None or time.time() < deadline:
            time.sleep(0.5)
    except KeyboardInterrupt:
        pass


def run_window(core, debug):
    import webview

    api = Api(core)
    webview.create_window(
        f"{NAME} {VERSION}",
        url=str(UI / "index.html"),
        js_api=api,
        width=1440,
        height=800,
        min_size=(1100, 680),
        background_color="#0a0a0d",
    )
    webview.start(debug=debug)


def main():
    parser = argparse.ArgumentParser(prog=NAME)
    parser.add_argument("--headless", action="store_true")
    parser.add_argument("--seconds", type=int, default=0)
    parser.add_argument("--port", type=int)
    parser.add_argument("--debug", action="store_true")
    options = parser.parse_args()

    core = Core()
    if options.port:
        core.settings.update({"listen_port": options.port})
    try:
        core.start_proxy()
    except OSError as exc:
        print(f"Nao foi possivel abrir o proxy: {exc}", file=sys.stderr)
    try:
        if options.headless:
            run_headless(core, options.seconds)
        else:
            run_window(core, options.debug)
    finally:
        core.shutdown()


if __name__ == "__main__":
    main()
