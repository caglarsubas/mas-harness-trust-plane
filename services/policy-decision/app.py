"""policy-decision: started as a program it listens and answers; planeon_trust.common.settings names its settings."""

from planeon_trust.common.asgi import PolicyAsgiApp

__all__ = ["PolicyAsgiApp"]

if __name__ == "__main__":
    from planeon_trust.common.start import main

    raise SystemExit(main())
