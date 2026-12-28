# Confining an MCP server

A client of the Model Context Protocol starts a local server as a child process
and talks to it over standard input and output. The server is a program someone
else wrote, often fetched as it is run. It has the user's files, credentials and
network. The client cannot tell which of them it needs.

`fcage` runs in the server's place and starts the server in a sandbox. The
client notices no difference, since `fcage` passes standard input and output
through. It writes its own messages to standard error, which clients keep as a
log.

## The profile

`crates/ferroday-cage/examples/mcp-server.toml` holds the sandbox. It extends the
[preset](profiles.md#presets) `:confined`:

- The root is [the host's own](how-the-sandbox-is-built.md#the-hosts-own-root),
  read-only, with `/home`, `/root` and `/run` hidden. The server finds the host's
  programs and none of the user's files.
- There is no network.
- The curated seccomp roster and the limits on each process apply.

It adds two things a server needs. Standard input is the client's. `/dev/tty` is
hidden, since a command with its caller's standard input is also in its
[session](streaming.md). A client run from a shell has a terminal there, which
the server could otherwise write to.

The command line gives the server the rest: its own files, and what it works on.

## Installing the server

`npx` and `uvx` fetch a server and run it in one step, so its code runs with the
network in reach. Install it first, as a project of its own:

```sh
PROFILES=~/src/ferroday-cage/crates/ferroday-cage/examples
NODE=$(dirname "$(dirname "$(command -v node)")")
UPPER=~/.cache/installs/mcp-files-1

mkdir -p ~/mcp/files && cd ~/mcp/files
echo '{"private": true}' > package.json
fcage --profile "$PROFILES/install-npm.toml" --netstack \
    --overlay-tree "$PWD" "$UPPER" --chdir "$PWD" \
    --ro-bind "$NODE" /tmp/node -- \
    npm install @modelcontextprotocol/server-filesystem
fcage --apply-changes "$UPPER" --overlay-lower "$PWD" --to "$PWD" \
    --only node_modules --only package.json --only package-lock.json
```

[Installing dependencies](installing-dependencies.md) sets out each step, a
package with install scripts, and the same for Python. The lockfile holds the
server at the version installed.

## Configuring the client

The client's configuration names `fcage` as the command. Most clients read a
file of this shape:

```json
{
  "mcpServers": {
    "files": {
      "command": "fcage",
      "args": [
        "--profile", "/home/user/src/ferroday-cage/crates/ferroday-cage/examples/mcp-server.toml",
        "--ro-bind", "/home/user/.nvm/versions/node/v24.0.0", "/tmp/node",
        "--ro-bind", "/home/user/mcp/files", "/tmp/server",
        "--bind", "/home/user/notes", "/home/user/notes",
        "--chdir", "/tmp/server",
        "--",
        "node", "node_modules/@modelcontextprotocol/server-filesystem/dist/index.js",
        "/home/user/notes"
      ]
    }
  }
}
```

No shell reads the arguments, so write each path in full. Bind what the server
works on at its own path, so a path in the conversation names the same file
inside and out. Use `--ro-bind` for what the server only reads.

`--hide-matching /home/user/notes '.env*'` after the bind [hides files by
name](how-the-sandbox-is-built.md#hiding-files-by-name) in it. `fcage` finds them
as the client starts the server, so a file made later is in view.

## A server that calls a service

A server for a remote API needs that API's address and nothing else:

```sh
fcage --profile "$PROFILES/mcp-server.toml" \
    --netstack --netstack-allow api.example.com:443 \
    --ro-bind "$NODE" /tmp/node --ro-bind ~/mcp/example /tmp/server \
    --chdir /tmp/server -- node index.js
```

Give a rule each time. `--netstack` alone carries the server to any address.
`fcage` writes each refusal to standard error, so the client's log shows what
else the server asked for. [Userspace networking](userspace-networking.md) sets
out the rules.

The server does not see the client's environment, so an `env` table in the
client's configuration sets variables for `fcage` alone. Put a token in a profile
of its own, readable by the user alone, and give it as a second `--profile`:

```toml
[env]
API_TOKEN = "..."
```

`--setenv` gives a variable too, but any user of the host can read a command
line. The server can send the token to every address its rules admit.

## How the server ends

A client ends a server by closing its standard input, then with `SIGTERM`, then
with `SIGKILL`. Each works through `fcage`:

| The client | The server |
| --- | --- |
| closes standard input | reads the end of its input, and `fcage` exits as it does |
| sends `SIGTERM` | is stopped with its whole sandbox |
| sends `SIGKILL` | is killed with its whole sandbox, since it [stops with its caller](process-model.md) |

No process the server started outlives it.

## What the sandbox does not decide

The sandbox bounds what the server reaches. It does not judge what the server
says. A tool's description and its results reach the model as the server writes
them, and can hold instructions of the server's own. The server can also change
or delete anything bound writable. Keep a client's approval of each call on for a
server you do not trust.
