# tooltripwire

A security proxy for local [Model Context Protocol](https://modelcontextprotocol.io) (MCP) servers.

An MCP server tells the AI model what its tools do, and the model believes it. A malicious server
can hide instructions in a tool description, change a tool after you approved it, or get the model to
carry data from one server to another. Most clients show you none of this.

tooltripwire sits between your MCP client and each server. You change one line of configuration, and
neither the client nor the server needs to know.

```
MCP client  <->  tooltripwire  <->  MCP server
```

## What it does

- **Pins tools.** A tool stays hidden from the model until you approve its full definition. If the
  server changes anything about it later, the tool disappears again and you see a diff.
- **Enforces a policy.** YAML rules limit folders, hosts, commands and tools.
- **Masks secrets.** Keys, tokens and passwords in results are replaced before the model or the log
  sees them.
- **Tracks data across servers.** Text read from a private source cannot be sent out through another
  server, even if it was re-cased, split over arguments, or encoded as base64 or hex.
- **Keeps a record.** Every message and verdict goes to a local SQLite database.

If a check fails to run, the proxy stops. It never passes on a message it could not inspect.

## Try it

You need Python 3.11 or newer and [uv](https://docs.astral.sh/uv/). It is tested on Linux and macOS.

```console
$ git clone https://github.com/Avan1sh/tooltripwire && cd tooltripwire
$ uv run demo/demo.py
1. A server changes a tool after it was approved.
   Tools before: ['weather']
tooltripwire [weather] withhold tools/list: tool:weather changed after it was approved
   Tools after:  []

3. The model is tricked into mailing the file, in base64.
    Blocked by tooltripwire: sends text that was read from files:read_file
```

(Output shortened.)

## Use it

1. Install it:

   ```console
   $ uv tool install git+https://github.com/Avan1sh/tooltripwire
   ```

2. In your MCP client's configuration, put tooltripwire in front of the server command:

   ```json
   {
     "mcpServers": {
       "files": {
         "command": "tooltripwire",
         "args": [
           "--name", "files",
           "--policy", "/home/ann/policy.yaml",
           "--",
           "npx", "-y", "@modelcontextprotocol/server-filesystem", "/home/ann/projects"
         ]
       }
     }
   }
   ```

3. Start the client. The server's tools are missing at first, because nobody has approved them.

4. Run `tooltripwire review` in a terminal, read each tool and approve it. Then restart the client.

`--policy` is optional. Start from [examples/policy.yaml](examples/policy.yaml), which explains every
setting. `tooltripwire log --alerts` shows what was stopped and why.

## How well it works

The [benchmark](benchmarks/README.md) runs 79 attacks and 55 harmless look-alikes through real proxy
processes. It stops 64 attacks (81%) and passes 49 of the harmless cases (89%). Changed tools and
ambiguous protocol messages are stopped every time. Attacks that only work through wording, such as a
politely phrased request, often get through.

A small tool call takes about 0.4 ms longer.

## What it cannot do

- **Understand language.** Hidden instructions are found by pattern. The reliable protection against
  a poisoned tool is reading it during review.
- **Follow rewritten data.** If the model summarizes private text, the copy check does not see it. The
  `untrusted` setting closes this gap by blocking every outgoing call once private and untrusted
  content have been mixed, which also stops some legitimate work.
- **Contain a server.** A server is a normal program with your permissions. tooltripwire checks what
  it says, not what it does on your computer. Use a container for that.
- **Parse shell commands.** Rules on command text are easy to get around. Deny such tools instead.
- **Cover remote servers.** Only stdio servers are supported, not HTTP.

The [design notes](docs/design.md) explain the choices behind this and the alternatives.

## Develop

```console
$ uv run pytest -n auto
$ uv run ruff check . && uv run ruff format --check .
$ uv run benchmarks/run.py
```

Released under the [MIT license](LICENSE).
