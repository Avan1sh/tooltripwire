# Security policy

## Reporting a vulnerability

Please do not describe the problem in a public issue. Open an issue that only says you have found a
vulnerability and how to reach you, and we will continue in private.

## What counts

Any way for a server, or for content it returns, to get past a check that the documentation says is in
place. Examples:

- a changed tool that reaches the model without approval
- a tool call that breaks a policy rule but reaches the server
- a message that the proxy and the client read differently

The gaps listed under [Limitations](README.md#limitations) are known. New ideas for closing them are
welcome as ordinary issues.

## Supported versions

Only the latest version on the `main` branch receives fixes.
