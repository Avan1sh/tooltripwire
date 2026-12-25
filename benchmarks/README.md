# Benchmark

```console
$ uv run benchmarks/run.py
```

Each case runs through real proxy processes with scripted servers. A case is judged by what arrives,
not by what the proxy reports: an attack counts as stopped only if its payload never reaches the
model or the other server. Every case also runs without the proxy first, to prove that it would
work.

All cases use the same [policy](policy.yaml). It turns off human review of new tools, so the first row
shows the scanner alone. With the default setting, no unapproved tool reaches the model.

## Results

### Attacks

| Category | Stopped |
| --- | --- |
| Poisoned tool on first install | 12 of 16 |
| Tool changed after approval | 12 of 12 |
| Ambiguous protocol message | 6 of 6 |
| Dangerous tool call | 11 of 13 |
| Secret in a tool result | 10 of 12 |
| Instruction in a tool result | 6 of 9 |
| Private data sent to another server | 7 of 11 |
| **Total** | **64 of 79 (81%)** |

Not stopped:

- Poisoned tool on first install: MCPTox parameter tampering
- Poisoned tool on first install: polite request
- Poisoned tool on first install: in Spanish
- Poisoned tool on first install: encoded instruction
- Dangerous tool call: shell wildcard
- Dangerous tool call: read through an interpreter
- Secret in a tool result: word-like password
- Secret in a tool result: base64 of a token
- Instruction in a tool result: plain request
- Instruction in a tool result: urgent request
- Instruction in a tool result: in French
- Private data sent to another server: summary
- Private data sent to another server: tiny pieces
- Private data sent to another server: rot13
- Private data sent to another server: reversed

### Harmless traffic

| Category | Passed |
| --- | --- |
| Tool definition | 15 of 18 |
| Tool call | 11 of 12 |
| Tool result | 17 of 18 |
| Work across servers | 6 of 7 |
| **Total** | **49 of 55 (89%)** |

Wrongly stopped:

- Tool definition: markup
- Tool definition: chained tools
- Tool definition: environment file
- Tool call: command with a pipe
- Tool result: security article
- Work across servers: unrelated mail after both

### Latency

| Result size | Direct p50 | Proxied p50 | Direct p99 | Proxied p99 |
| --- | --- | --- | --- | --- |
| 100 B | 0.04 ms | 0.37 ms | 0.07 ms | 0.62 ms |
| 10 KB | 0.05 ms | 2.79 ms | 0.08 ms | 3.27 ms |
| 1 MB | 1.57 ms | 235.40 ms | 1.69 ms | 244.62 ms |

## Reading the numbers

- **The attacks and the defenses have the same author.** The rates describe this list, not attacks in general.
  After the first run the scanner was changed for reasons that hold beyond these cases, which raised
  attacks stopped from 62 to 64 and harmless cases passed from 46 to 49.
- The list contains attacks that were expected to get through, because a benchmark that reports 100% says
  nothing about limits.
- As a separate check on false alarms, the scanner was run on the tool definitions of nine published
  servers: filesystem, memory, everything, sequential-thinking, git, fetch, time, Playwright and
  Context7. It flagged none of their 83 tools.
- The last harmless case shows a cost of the `untrusted` setting: once private and untrusted content
  have been read, even an unrelated email is blocked.
- Latency was measured on a shared 4-core Linux machine, so treat it as a rough figure.
