"""Start FreshCart and the SOC console together.

    python run.py

FreshCart    http://127.0.0.1:5000   (the target)
SOC console  http://127.0.0.1:5001   (the defenders)

Press Ctrl+C to stop both.
"""
import sys
import threading
import time

from werkzeug.serving import make_server

import freshcart
import soc
from loyalock import config


def main():
    if not (config.data_dir() / config.SHOP_DB_NAME).exists():
        print("The lab isn't set up yet. Run:  python lab.py --reset")
        return 1
    servers = [
        ("FreshCart  ", make_server(config.HOST, config.FRESHCART_PORT, freshcart.create_app(),
                                    threaded=True)),
        ("SOC console", make_server(config.HOST, config.SOC_PORT, soc.create_app(),
                                    threaded=True)),
    ]
    for _, server in servers:
        threading.Thread(target=server.serve_forever, daemon=True).start()

    from loyalock.security_store import SecurityStore
    print(f"Lab mode: {SecurityStore(config.data_dir()).get_mode()}")
    for name, server in servers:
        print(f"{name}  http://127.0.0.1:{server.server_port}")
    print("Press Ctrl+C to stop.")
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        print("\nStopping...")
        for _, server in servers:
            server.shutdown()
    return 0


if __name__ == "__main__":
    sys.exit(main())
