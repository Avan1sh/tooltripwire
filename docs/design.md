# Design notes

## Path of a message

Each server gets its own proxy process, started by the client. One thread relays each direction.

| Step | Module | Question |
| --- | --- | --- |
| 1 | `messages.py` | Is this one clear JSON-RPC message, and which request does it answer? |
| 2 | `guard.py` | Did a person approve exactly this tool definition? |
| 3 | `policy.py` | Do the arguments follow the rules? |
| 4 | `flows.py` | Would this send private data out? |
| 5 | `scan.py` | Does the result contain secrets or instructions? |
| 6 | `store.py` | Record the verdict. |
| 7 | `proxy.py` | Forward, change or answer the message. |

`guard.py` runs steps 1 to 5 and returns a decision. It does no input or output on the pipes, which
makes it easy to test.

## Threat model

The server is hostile, or becomes hostile after an update. So is any content it returns, such as web
pages and issues. The model is honest but can be tricked. The client, the user's account and the
policy file are trusted. An agent with unrestricted shell access can edit the proxy's own files, so it
is outside what this can defend against.

## Decisions

### Parse strictly, forward the original bytes

A proxy fails if it reads a message differently from the client. If a JSON object repeats a key, one
parser keeps the first value and another the last, so a server could show the proxy a clean tool list
and the client a poisoned one. Messages with repeated keys, several roles at once, ids that match no
waiting request, or more than 100 levels of nesting are dropped. Everything else is forwarded byte for byte.

*Alternative:* re-encode every message. That also removes ambiguity, but it changes numbers and
unknown fields that the proxy has no reason to touch.

### Pin the whole definition, and ask first

The hash covers every field, because titles, annotations and output schemas reach the model too. The
server's `instructions` text is pinned as well. The full definition is stored so that review can show
a diff.

Pinning only finds *changes*. A tool that was poisoned from the start would be pinned as it is, so by
default a person reads each definition first. `first_use: trust` skips this when the scanner finds
nothing, which is more convenient and less safe.

### Share state through SQLite, not a background service

Data flows can only be tracked if the proxies share what they know. A background service would have to
be started, found, secured and restarted. SQLite in WAL mode gives several processes safe access to
one file, and the audit log needs it anyway.

Approvals are kept there too. They were JSON files at first, which can be read by hand. But Windows
refuses to replace a file while another process has it open, so approving a tool could fail while a
proxy was running.

### Fingerprints and labels together

Private results are cut into 20-character pieces, one starting at every 12th character. Outgoing calls
are searched at every position, so any copied run of 31 letters and digits is found. Only salted
hashes are stored.

Copies alone miss paraphrases. Labels alone, where any private read blocks all sending, make the
tool unusable. Combining them blocks copies always, and everything else only after private and
untrusted content have both been read. That mix is the condition a data theft by prompt injection
needs.

### Judge randomness relative to length and alphabet

A common rule treats strings above 4.5 bits of entropy per character as secrets. Hex has only 16
symbols and cannot exceed 4.0, so that rule misses every hex key. It also hides commit ids and image
data. Here, known key formats are always masked. Other values are masked only if they follow a name
such as `password` and reach 75% of the entropy possible for their length and alphabet.

### No language model or classifier

A local classifier would catch some of the wording that patterns miss. It would also add a model
download of hundreds of megabytes, a heavier runtime and new false alarms. The benchmark lists the
wording attacks that get through, so a classifier can be judged against them later.

### Threads, not asyncio

The work is two blocking copy loops. asyncio cannot read stdin through pipes on Windows, and SQLite
calls block in either design.

### Fail closed

An unreadable policy, damaged database or failed log write stops the proxy. Misspelled policy keys are
errors, because a rule that is silently ignored is worse than none. Blocked requests get JSON-RPC error
`-32010`. The more obvious `-32001` already means a timeout in the MCP SDKs, and clients may retry it.

### Compare paths by what they open

Windows opens one file under many names, such as `.env::$DATA`, `\\?\C:\x\.env` or
`\\localhost\c$\x\.env`. Paths are reduced to their ordinary name, and links are followed, before they
are compared with the policy. Device paths that cannot be reduced are refused.

## Protocol versions

The 2026-07-28 version of MCP removed the `initialize` handshake and sessions. The proxy handles both
forms, because it reads `instructions` from either `initialize` or `server/discover` and keeps no
session state of its own. The tests run the official SDK in both modes.
