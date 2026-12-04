"""Tabula: governed memory for AI agents.

A memory layer that never stores personal data in the clear and can prove it
forgot a person, including everything inferred from them. Every write passes
through Gupt (``gupt-mcp``) first; identifiers become deterministic tokens, the
originals go to an encrypted vault with one key per person, and ``forget``
destroys that key, cascades to every derived memory and returns a signed receipt::

    from tabula import Tabula

    t = Tabula()
    t.remember("Call me on 98765 43210", user_id="asha")
    t.recall("call")["results"][0]["content"]   # 'Call me on <<PHONE_NUMBER#…>>'
"""

from __future__ import annotations

__version__ = "0.1.0"

from tabula.config import Config, load_config
from tabula.errors import TabulaError
from tabula.memory import Tabula

__all__ = ["Config", "Tabula", "TabulaError", "__version__", "load_config"]
