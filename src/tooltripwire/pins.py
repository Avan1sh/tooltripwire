"""What gets pinned, and how two definitions are compared."""

import hashlib
import json
from typing import Any

# Pinned items are called `tool:<name>`, plus this one for the instructions a
# server sends when it connects. Those go to the model just like descriptions.
INSTRUCTIONS = "server instructions"


def digest(definition: Any) -> str:
    """Hash everything the server said, not only the name, description and schema.

    Titles, annotations and output schemas also reach the model or the user.
    """
    text = json.dumps(definition, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(text.encode()).hexdigest()
