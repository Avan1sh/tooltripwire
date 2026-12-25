"""An MCP server that follows a script. Usage: fake_server.py <script> <received>

The script maps request ids to the exact text to answer with. Everything that
gets through to the server is written to <received>.
"""

import json
import sys

with open(sys.argv[1], encoding="utf-8") as file:
    script = json.load(file)

with open(sys.argv[2], "w", encoding="utf-8") as received:
    for line in sys.stdin:
        received.write(line)
        received.flush()
        request = json.loads(line)
        if "id" in request:
            default = json.dumps({"jsonrpc": "2.0", "id": request["id"], "result": {}}) + "\n"
            answer = script.get(str(request["id"]), default)
            sys.stdout.buffer.write(answer.encode("utf-8", "surrogatepass"))
            sys.stdout.buffer.flush()
