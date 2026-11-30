#!/usr/bin/env python3
"""
AegisGate: Distributed API Gateway, Token-Bucket Rate Limiter & Threat Shield
Startup Entrypoint.
"""

import sys
from src.server import run_gateway
from src.config import config

if __name__ == "__main__":
    port = config.GATEWAY_PORT
    if len(sys.argv) > 1:
        try:
            port_arg = sys.argv[-1]
            if port_arg.startswith("--port="):
                port = int(port_arg.split("=")[1])
            else:
                port = int(port_arg)
        except ValueError:
            pass

    run_gateway(port=port, host=config.GATEWAY_HOST)
