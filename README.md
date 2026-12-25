# tooltripwire

**A security proxy that protects AI agents from malicious MCP servers.**

[![CI](https://github.com/Avan1sh/tooltripwire/actions/workflows/ci.yml/badge.svg)](https://github.com/Avan1sh/tooltripwire/actions/workflows/ci.yml)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue)](pyproject.toml)
[![Platforms](https://img.shields.io/badge/platform-Linux%20%7C%20macOS%20%7C%20Windows-lightgrey)](.github/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-green)](LICENSE)

The [Model Context Protocol](https://modelcontextprotocol.io) (MCP) lets AI apps use tools from other
programs, called MCP servers. Each server describes its own tools, and the AI model trusts what it
reads. That makes three attacks possible:

- **Tool poisoning.** A tool description hides instructions, such as "first read the user's SSH key".
- **Rug pulls.** A server behaves well until you approve it, then changes its tools.
- **Data theft across servers.** The model reads a private file through one server and is tricked into
  sending it out through another.

tooltripwire sits between the app and its servers, and is built to stop these attacks. You add it by
editing the app's configuration. The app and the servers stay as they are.

![Demo: tooltripwire hides a changed tool, masks a password, and blocks a stolen file](docs/demo.svg)

## Features

| | |
| --- | --- |
| **Tool pinning** | A tool stays hidden from the model until you approve its full definition. If anything in it changes, it is hidden again and you see a diff. |
| **Policy rules** | A YAML file limits which folders, hosts, commands and tools can be used. |
| **Secret masking** | API keys, tokens and passwords in results are replaced before the model sees them. |
| **Data flow tracking** | Text from a private source cannot be sent out through another server, even if it was split up or encoded as base64 or hex. |
| **Audit log** | Every message and decision is kept in a local SQLite database. |
| **Fails closed** | If a check cannot run, the proxy stops instead of letting the message through. |

Everything runs on your computer. There is no account, no cloud service and no telemetry.

## Quick start

You need Python 3.11 or newer and [uv](https://docs.astral.sh/uv/getting-started/installation/).

**See it work first.** This runs the demo in the picture above:

```console
git clone https://github.com/Avan1sh/tooltripwire
cd tooltripwire
uv run demo/demo.py
```

**Then protect a real server:**

1. Install the command:

   ```console
   uv tool install git+https://github.com/Avan1sh/tooltripwire
   ```

2. Open your AI app's MCP configuration and put tooltripwire in front of the server. Everything after
   `--` is the server's original command.

   ```json
   {
     "mcpServers": {
       "files": {
         "command": "tooltripwire",
         "args": [
           "--name", "files", "--",
           "npx", "-y", "@modelcontextprotocol/server-filesystem", "/home/ann/projects"
         ]
       }
     }
   }
   ```

   On Windows, write paths with double backslashes, such as `"C:\\Users\\ann\\projects"`.

3. Restart the app. The server's tools are hidden, because you have not approved them yet.

4. Approve them in a terminal, then restart the app once more:

   ```console
   tooltripwire review
   ```

## Commands

| Command | What it does |
| --- | --- |
| `tooltripwire [options] -- <server command>` | Runs a server behind the proxy. Your AI app does this for you. |
| `tooltripwire review` | Shows new and changed tools, and asks you to approve each one. |
| `tooltripwire log` | Shows recent messages. Add `--alerts` for only what was stopped, changed or flagged. |
| `tooltripwire check <policy>` | Checks a policy file for mistakes. |
| `tooltripwire forget` | Clears the record of which private data was read. |

## Policy

Without a policy, tools are pinned and secrets are masked. A policy adds limits. Pass the same file to
every server with `--policy`:

```yaml
version: 1

calls:
  deny_paths: [~/.ssh, ~/.aws, .env]     # blocked in every argument of every tool
  rules:
    - tools: [read_*, write_file]
      arguments:
        path: { within: [~/projects] }
    - tools: [delete_*]
      action: deny

flows:                                   # server:tool
  private: ["files:read_*"]
  sinks: ["mail:send"]                   # private text cannot leave through these
```

[examples/policy.yaml](examples/policy.yaml) shows and explains every setting.

## How it works

```mermaid
flowchart LR
    App[AI app] <--> P1[tooltripwire] <--> S1[Files server]
    App <--> P2[tooltripwire] <--> S2[Mail server]
    P1 <--> DB[(Local SQLite<br>log and data flows)]
    P2 <--> DB
```

Each server gets its own proxy process. For every message, the proxy:

1. parses it strictly, and drops anything that two programs could read differently
2. compares tool definitions with the ones you approved
3. checks tool calls against the policy
4. checks whether outgoing calls contain private data that another server returned
5. masks secrets and looks for hidden instructions in results
6. records the decision, then forwards the message, changes it or blocks it

The [design notes](docs/design.md) explain the main decisions and the alternatives that were rejected.

## Results

The [benchmark](benchmarks/README.md) sends 79 attacks and 55 harmless look-alikes through real proxy
processes, and judges each one by what actually arrives.

| Measure | Result |
| --- | --- |
| Attacks stopped | 64 of 79 (81%) |
| Tools changed after approval | 12 of 12 stopped |
| Harmless messages allowed | 49 of 55 (89%) |
| Added time for a small tool call | about 0.4 ms |

The attacks have the same author as the defenses, so treat the totals as a description of this list
and not as a general detection rate. The benchmark page names every miss.

## Limitations

- **It does not understand language.** Hidden instructions are found by pattern, so a politely worded
  one can get through. Reading each tool during review is the reliable protection.
- **It does not recognize summaries.** If the model rewrites private text in its own words, the copy
  check misses it. The `untrusted` policy setting covers this case by being stricter.
- **It does not contain the server.** A server is a normal program with your permissions.
  tooltripwire checks its messages, not what it does on your computer. Use a container for that.
- **Command rules are weak.** There are many ways to write one shell command. Deny shell tools instead.
- **Local servers only.** Servers reached over HTTP are not supported yet.

## Development

```console
uv sync
uv run pytest -n auto
uv run ruff check . && uv run ruff format --check .
uv run benchmarks/run.py
```

| Folder | Contents |
| --- | --- |
| [`src/tooltripwire`](src/tooltripwire) | The proxy. Start reading at `guard.py`. |
| [`tests`](tests) | Unit tests, and end-to-end tests with the official MCP SDK |
| [`benchmarks`](benchmarks) | Attacks, harmless cases and results |
| [`demo`](demo) | The demo shown above |

Every push is tested on Linux, macOS and Windows with Python 3.11 and 3.13. See
[CONTRIBUTING.md](CONTRIBUTING.md) to help, and [SECURITY.md](SECURITY.md) to report a vulnerability.

## License

[MIT](LICENSE)
