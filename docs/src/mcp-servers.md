# Confining an MCP server

A client of the Model Context Protocol starts a local server as a child process,
and talks to it over standard input and output. The server is a program that
someone else wrote, and it's often downloaded just before it runs. It has access
to your files, credentials and network, and the client can't tell which of those
it needs.

You can have the client start `fcage` instead, which runs the server in a
sandbox. The client doesn't notice, because `fcage` passes standard input and
output through. It writes its own messages to standard error, which clients keep
as a log.

## The profile

The sandbox is described in `crates/ferroday-cage/examples/mcp-server.toml`. It
extends the [preset](profiles.md#presets) `:confined`, which gives the server:

- [The host's own root](how-the-sandbox-is-built.md#the-hosts-own-root),
  read-only, with `/home`, `/root`, `/run`, `/var/run` and `/var/tmp` hidden.
  The server can use the host's programs, but it can't see your home directory.
  Its own `HOME` is `/tmp`, which starts empty each time.
- No network.
- The curated seccomp filter, and limits on each process.

If your home directory isn't under `/home` or `/root`, add `--hide "$HOME"`
before the other mounts on the command line. Hide any other files of yours that
are elsewhere on the host the same way.

The profile adds three things that a server needs:

- Standard input comes from the client.
- `PATH` starts with `/tmp/node/bin`. If the server needs Node, bind your Node
  installation at `/tmp/node`.
- `/dev/tty` is hidden. A command that uses its caller's standard input is also
  in the caller's [session](streaming.md#stream-dispositions). If you started
  the client from a shell, that session has a terminal, and the server could
  otherwise write to it.

You add the rest on the command line: the server's own files, and the files it
works on.

## Installing the server

`npx` and `uvx` download a server and run it in one step, so its code runs with
network access. Install the server first instead, as a project of its own:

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

[Installing dependencies](installing-dependencies.md) explains each step. It
also covers packages with install scripts, and shows the same steps for Python.
The lockfile keeps the server at the version you installed.

## Configuring the client

In the client's configuration, use `fcage` as the command. Most clients read a
file like this:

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

No shell reads these arguments, so write every path in full. Bind the files that
the server works on at the same path they have on the host. A path in the
conversation then means the same file inside and outside the sandbox. If the
server only needs to read them, use `--ro-bind`.

To [hide files by name](how-the-sandbox-is-built.md#hiding-files-by-name) in
that directory, add `--hide-matching /home/user/notes '.env*'` after the bind.
`fcage` looks for them when the client starts the server, so a file created
later isn't hidden.

## A server that calls a service

If a server uses a remote API, allow only that API's address:

```sh
fcage --profile "$PROFILES/mcp-server.toml" \
    --netstack --netstack-allow api.example.com:443 \
    --ro-bind "$NODE" /tmp/node --ro-bind ~/mcp/example /tmp/server \
    --chdir /tmp/server -- node index.js
```

Always give a rule. On its own, `--netstack` lets the server connect to almost
any address, including your local network. `fcage` reports each connection or
name lookup that it refuses on standard error. The client's log therefore shows
what else the server tried to reach. [Userspace
networking](userspace-networking.md) explains the rules.

### Passing a token

The server doesn't see the client's environment. If you add an `env` table to
the client's configuration, only `fcage` gets those variables. Put a token in a
separate profile that only you can read, and add it with a second `--profile`:

```toml
[env]
API_TOKEN = "..."
```

`--setenv` also works, but any user on the host can read a command line. The
server can send the token to any address that your rules allow.

## How the server ends

A client ends a server by closing its standard input, then with `SIGTERM`, then
with `SIGKILL`. All three work through `fcage`:

| What the client does | What happens to the server |
| --- | --- |
| Closes standard input | It reads the end of its input, and `fcage` exits when the server does |
| Sends `SIGTERM` | It's stopped, along with everything else in the sandbox |
| Sends `SIGKILL` | It's killed, along with everything else in the sandbox, because it's [tied to `fcage`](process-model.md#tying-the-sandbox-to-your-program) |

No process that the server started keeps running afterwards.

## What the sandbox does not decide

The sandbox limits what the server can access. It doesn't check what the server
says. The model receives the server's tool descriptions and results exactly as
the server writes them, and they can contain instructions of the server's own.
The server can also change or delete anything you bind as writable. If you don't
trust a server, keep the client's approval for each call turned on.
