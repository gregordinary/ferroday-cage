# Installing dependencies

When you install a project's dependencies, you run their code. An npm package
can have an install script, a Python source distribution runs a build, and a
Rust crate can have a build script. All of that runs as your user, with your
files, credentials and network. This chapter shows how to run it in a sandbox
without them, in four steps:

1. Download the dependencies in a sandbox that can only connect to the registry,
   without running any of their code.
2. Build them in a sandbox with no network.
3. Review what the build wrote.
4. Copy only the package manager's own output to the project.

There is a profile for each package manager, in the library's
`crates/ferroday-cage/examples/`:

| Profile | Package manager | What the download can connect to, on port 443 |
| --- | --- | --- |
| `install-npm.toml` | npm | `registry.npmjs.org` |
| `install-pnpm.toml` | pnpm | `registry.npmjs.org` |
| `install-yarn.toml` | Yarn | `registry.yarnpkg.com`, which is Yarn's name for npm's registry |
| `install-bun.toml` | Bun | `registry.npmjs.org` |
| `install-python.toml` | uv and pip | `pypi.org`, `files.pythonhosted.org` |
| `install-cargo.toml` | cargo | `index.crates.io`, `static.crates.io` |

Each one extends the [preset](profiles.md#presets) `:confined`, and adds its
registry and its package manager's settings. To see everything in a profile, run
`fcage --print-profile --profile FILE`.

Use the profile that is made for your package manager. Each manager has its own
setting to turn scripts off, and pnpm 12 and Yarn ignore npm's. Under
`install-npm.toml`, they can run a dependency's script while it can still connect
to the registry.

## What the two launches promise

- **During the build**, the dependencies' code has no network, and can't see the
  host's processes. A home directory under `/home`, or root's, is hidden from
  it, and it doesn't get the registry's credentials. It can only write to an
  overlay, to the sandbox's own `/tmp` and `/dev/shm`, and to a cache if you
  bind one. The project on the host doesn't change.
- **During the download**, the only network access is to the registry's names,
  and no dependency's code runs. A dependency from a git repository or another
  site is refused, because its host isn't allowed.

The second promise depends on how you download:

- Start each download with a new overlay.
- With Yarn 2 or later, use `--mode=skip-build`.
- With pnpm 10, use `--ignore-scripts --ignore-pnpmfile`.
- With Bun, use `bun pm fetch`.
- With Python, don't start an environment that has packages in it, and don't
  build a package from source.

The commands in this chapter follow these rules.

The sandbox doesn't change these facts:

- **Installed code is still the dependency's code.** If you run it on the host,
  with `npm test` or `cargo run`, it has everything your user has. [Run it in
  the sandbox too](#running-what-was-installed).
- **A build decides its own output.** Code that runs while a package is built
  can put anything into the result.
- **The lockfile decides which packages you get**, with their versions and
  hashes. The sandbox doesn't judge them.
- **The dependencies' code can read the project's own files.** If one of them
  contains a secret, hide it in both launches. For example, put
  `--hide "$PWD/.env"` after `--overlay-tree`.

## Before the first launch

Both launches need Linux 5.11 or later, for an
[overlay](host-requirements.md#overlay-roots) that an ordinary user can
mount. If you don't have that, use [a disposable
checkout](#a-disposable-checkout), which needs no overlay.

If your home directory isn't under `/home`, add `--hide "$HOME"` as the first
flag after the profile in every launch.

Inside a container, there are two more requirements. The first launch needs [the
tun device](running-in-a-container.md#the-tun-device). Both launches need
`UPPER` on a volume or a bind mount, because a container's own root filesystem
can't hold it.

Run the commands in the project's directory. They use two variables:

```sh
PROFILES=~/src/ferroday-cage/crates/ferroday-cage/examples
UPPER=~/.cache/installs/app-1
```

`UPPER` is a directory outside the project that doesn't exist yet. `fcage`
creates it, and everything that the two launches write to the project goes
there.

Use a new `UPPER` for each download. A build can write configuration files that
the package manager obeys, such as an `.npmrc` or a `.cargo/config.toml`. If you
downloaded again with the same upper, the package manager would read them while
it has the network and your credentials.

In the first launch, `fcage` prints each lookup and connection that the
registry's rules refuse. In the second, it says that the profile's `[netstack]`
table isn't used, because that launch has no network.

## npm

1. Download the packages. If the project has no lockfile, or you want to add a
   package, use `npm install` instead of `npm ci`.

   ```sh
   NODE=$(dirname "$(dirname "$(command -v node)")")
   fcage --profile "$PROFILES/install-npm.toml" --netstack \
       --overlay-tree "$PWD" "$UPPER" --chdir "$PWD" \
       --ro-bind "$NODE" /tmp/node -- npm ci
   ```

2. List the packages with install scripts that the project hasn't decided on
   yet.

   ```sh
   fcage --profile "$PROFILES/install-npm.toml" \
       --overlay-tree "$PWD" "$UPPER" --chdir "$PWD" \
       --ro-bind "$NODE" /tmp/node -- npm install-scripts ls
   ```

3. Allow each script that the project needs, or refuse it with `deny`. npm saves
   the decision in `package.json`.

   ```sh
   fcage --profile "$PROFILES/install-npm.toml" \
       --overlay-tree "$PWD" "$UPPER" --chdir "$PWD" \
       --ro-bind "$NODE" /tmp/node -- npm install-scripts approve better-sqlite3
   ```

4. Run the allowed scripts.

   ```sh
   fcage --profile "$PROFILES/install-npm.toml" \
       --overlay-tree "$PWD" "$UPPER" --chdir "$PWD" \
       --ro-bind "$NODE" /tmp/node -- npm rebuild --ignore-scripts=false
   ```

5. [Review](#reviewing-and-applying) what changed, then apply npm's output.

   ```sh
   fcage --apply-changes "$UPPER" --overlay-lower "$PWD" --to "$PWD" \
       --only node_modules --only package.json --only package-lock.json
   ```

The profile turns install scripts off, and `--ignore-scripts=false` turns them
on for one launch. Without that flag, `npm rebuild` runs no scripts and still
reports success. If nobody has decided on a script, the rebuild fails. Older
versions of npm, such as npm 10, don't check this and run every script.

## pnpm

1. Download the packages. If the project has no lockfile, leave out
   `--frozen-lockfile`. To add a package, use `pnpm add NAME`.

   ```sh
   NODE=$(dirname "$(dirname "$(command -v node)")")
   fcage --profile "$PROFILES/install-pnpm.toml" --netstack \
       --overlay-tree "$PWD" "$UPPER" --chdir "$PWD" \
       --ro-bind "$NODE" /tmp/node -- pnpm install --frozen-lockfile
   ```

2. Run the build scripts that the project allows.

   ```sh
   fcage --profile "$PROFILES/install-pnpm.toml" \
       --overlay-tree "$PWD" "$UPPER" --chdir "$PWD" \
       --ro-bind "$NODE" /tmp/node \
       -- pnpm rebuild --config.ignore-scripts=false --config.trust-lockfile=true
   ```

3. If the project hasn't decided on a script, pnpm 12 fails and names the package.
   pnpm 11 skips the script and reports success. To list what it skipped, run the
   same launch with `pnpm ignored-builds`.

   Allow each script that the project needs. To refuse one, put `!` before its
   name, as in `'!core-js'`. pnpm saves the decision in `pnpm-workspace.yaml`.

   ```sh
   fcage --profile "$PROFILES/install-pnpm.toml" \
       --overlay-tree "$PWD" "$UPPER" --chdir "$PWD" \
       --ro-bind "$NODE" /tmp/node \
       -- pnpm approve-builds better-sqlite3 --config.trust-lockfile=true
   ```

4. Repeat step 2.

5. [Review](#reviewing-and-applying) what changed, then apply pnpm's output.

   ```sh
   fcage --apply-changes "$UPPER" --overlay-lower "$PWD" --to "$PWD" \
       --only node_modules --only package.json --only pnpm-lock.yaml \
       --only pnpm-workspace.yaml
   ```

These commands expect the pnpm that `npm install -g pnpm` puts beside Node. If
Corepack downloaded yours, run `corepack pnpm` instead, and add this bind to
every launch:

```sh
--ro-bind ~/.cache/node/corepack /tmp/.cache/node/corepack
```

Before pnpm 12 uses a lockfile, it checks it against the registry. The download
does that check. The later launches can't, so they need
`--config.trust-lockfile=true`, or pnpm waits for a network that isn't there.
Don't use that setting for the download.

pnpm 10 differs in two ways:

- The project's `pnpm-workspace.yaml` can turn scripts and hooks back on, whatever
  the profile says. Add `--ignore-scripts --ignore-pnpmfile` to the download's
  command, which the project can't override.
- `approve-builds` asks its questions in a terminal. Write the names under
  `onlyBuiltDependencies` in `pnpm-workspace.yaml` yourself, before the download.

### pnpm plugins

A project can name plugins under `configDependencies`. Once pnpm has downloaded a
plugin, it runs the plugin's hooks, even if scripts are turned off. The
profile turns the hooks off, along with the project's own `.pnpmfile.cjs`. If a
hook changes which versions you get, the download can't create the lockfile for
you. Use the one that the project already has.

pnpm also installs the plugins again before every command, so a project that has
some needs pnpm's store in every launch:

```sh
STORE="$UPPER.pnpm"
mkdir -p "$STORE"
```

Add `--bind "$STORE" /tmp/pnpm-store` to each launch, and use a new store for each
`UPPER`. Before you apply the output, remove the links to the plugins, because an
apply refuses a link that leads out of the project:

```sh
rm -r "$UPPER/node_modules/.pnpm-config"
```

## Yarn

These steps are for Yarn 2 and later. For Yarn 1, see [below](#yarn-1).

> **The download needs `--mode=skip-build`.** Without it, Yarn runs the scripts of
> every package that the project has allowed, with the network and your
> credentials. Yarn has no setting that prevents this, so the profile can't.

1. Get the project's version of Yarn on the host, and create Yarn's directory. An
   apply can only write a file into a directory that the project has.

   ```sh
   corepack yarn --version
   mkdir -p .yarn
   ```

2. Download the packages. If the project has no lockfile, leave out
   `--immutable`. To add a package, use `yarn add NAME --mode=skip-build`.

   ```sh
   NODE=$(dirname "$(dirname "$(command -v node)")")
   COREPACK=~/.cache/node/corepack
   fcage --profile "$PROFILES/install-yarn.toml" --netstack \
       --overlay-tree "$PWD" "$UPPER" --chdir "$PWD" \
       --ro-bind "$NODE" /tmp/node --ro-bind "$COREPACK" /tmp/.cache/node/corepack \
       -- corepack yarn install --immutable --mode=skip-build
   ```

3. Run the scripts that the project allows. Yarn names each package whose script
   it skipped, and still reports success.

   ```sh
   fcage --profile "$PROFILES/install-yarn.toml" \
       --overlay-tree "$PWD" "$UPPER" --chdir "$PWD" \
       --ro-bind "$NODE" /tmp/node --ro-bind "$COREPACK" /tmp/.cache/node/corepack \
       -- corepack yarn install --immutable
   ```

4. If the project needs a script that Yarn skipped, allow it. This saves the
   decision in `package.json`. Then repeat step 3 without `--immutable`, since the
   lockfile records the decision too.

   ```sh
   fcage --profile "$PROFILES/install-yarn.toml" \
       --overlay-tree "$PWD" "$UPPER" --chdir "$PWD" \
       --ro-bind "$NODE" /tmp/node \
       -- npm pkg set --json dependenciesMeta.better-sqlite3.built=true
   ```

5. [Review](#reviewing-and-applying) what changed, then apply Yarn's output.

   ```sh
   fcage --apply-changes "$UPPER" --overlay-lower "$PWD" --to "$PWD" \
       --only node_modules --only package.json --only yarn.lock \
       --only .yarn/install-state.gz
   ```

   If the project uses Plug'n'Play, which is Yarn's default, there is no
   `node_modules`. Name these instead:

   ```sh
   --only .pnp.cjs --only .pnp.loader.mjs --only .yarn/cache --only .yarn/unplugged
   ```

Don't apply the whole of `.yarn`. Yarn runs the code in `.yarn/releases` and
`.yarn/plugins` every time you use it on the host.

If the project keeps its Yarn in `.yarn/releases`, you don't need Corepack or its
bind. Run that file with `node`, as in
`node .yarn/releases/yarn-4.19.0.cjs install`.

### Yarn 1

The profile turns scripts off for Yarn 1 too. The download is the same launch,
with `yarn install --frozen-lockfile` as its command and no `--mode`. A lockfile
can contain the URLs of `registry.npmjs.org`. If yours does, add
`--netstack-allow registry.npmjs.org:443`.

Yarn 1 can't run the scripts afterwards, but npm can. Follow steps 2 to 4 for
[npm](#npm), with `install-npm.toml` and the same `UPPER`. Then apply
`node_modules`, `package.json` and `yarn.lock`.

## Bun

> **Download with `bun pm fetch`, not with `bun install` or `bun add`.** A project
> can name a security scanner in its `bunfig.toml`, which is a package like any
> other. `bun install` and `bun add` run it, with the network and your credentials.
> The profile can't turn that off.

1. Download the packages into a new cache directory. Use a new one for each
   `UPPER`. To add a package, first add it to `package.json` on the host.

   ```sh
   NODE=$(dirname "$(dirname "$(command -v node)")")
   CACHE="$UPPER.bun"
   mkdir -p "$CACHE"
   fcage --profile "$PROFILES/install-bun.toml" --netstack \
       --overlay-tree "$PWD" "$UPPER" --chdir "$PWD" \
       --ro-bind "$(command -v bun)" /tmp/bin/bun --ro-bind "$NODE" /tmp/node \
       --bind "$CACHE" /tmp/bun-cache -- bun pm fetch
   ```

2. Install them, and run the scripts that the project allows.

   ```sh
   fcage --profile "$PROFILES/install-bun.toml" \
       --overlay-tree "$PWD" "$UPPER" --chdir "$PWD" \
       --ro-bind "$(command -v bun)" /tmp/bin/bun --ro-bind "$NODE" /tmp/node \
       --bind "$CACHE" /tmp/bun-cache --setenv npm_config_ignore_scripts false \
       -- bun install --offline
   ```

3. Bun skips the other packages' scripts and still reports success. To list what it
   skipped, run the same launch with `bun pm untrusted`. To allow a script and run
   it, use `bun pm trust NAME`, which saves the decision in `package.json`.

4. [Review](#reviewing-and-applying) what changed, then apply Bun's output.

   ```sh
   fcage --apply-changes "$UPPER" --overlay-lower "$PWD" --to "$PWD" \
       --only node_modules --only package.json --only bun.lock
   ```

Bun allows the packages in the project's `trustedDependencies`. If the project has
no such list, Bun uses a list of its own.

Keep the `--setenv` in step 2. If Bun installs the packages with scripts off, a
later `bun install` won't run them either, and doesn't say so.

A native module compiles with the `node-gyp` that comes with npm, which is why the
launches bind Node. Without it, Bun tries to download one.

If the project has a scanner, it runs in step 2 as well, but has no network there.

## Python

Create the environment on the host, before the first launch:

```sh
python3 -m venv .venv
```

This has to happen on the host because an environment's `python3` is a link that
leads out of the project. Applying changes from the sandbox refuses such a link.

### With uv

1. Download the wheels into a new cache directory. Use a new one for each
   `UPPER`.

   ```sh
   CACHE="$UPPER.uv"
   mkdir -p "$CACHE"
   fcage --profile "$PROFILES/install-python.toml" --netstack \
       --overlay-tree "$PWD" "$UPPER" --chdir "$PWD" \
       --ro-bind "$(command -v uv)" /tmp/bin/uv --bind "$CACHE" /tmp/uv-cache \
       -- uv sync --frozen --no-install-project --no-compile-bytecode
   ```

2. Install them into the project's environment.

   ```sh
   fcage --profile "$PROFILES/install-python.toml" \
       --overlay-tree "$PWD" "$UPPER" --chdir "$PWD" \
       --ro-bind "$(command -v uv)" /tmp/bin/uv --bind "$CACHE" /tmp/uv-cache \
       --setenv UV_PROJECT_ENVIRONMENT .venv \
       -- uv sync --frozen --no-install-project --offline
   ```

3. Review what changed, then apply the environment.

   ```sh
   fcage --apply-changes "$UPPER" --overlay-lower "$PWD" --to "$PWD" --only .venv
   ```

The download step installs into a temporary environment in the sandbox's `/tmp`,
and not into `.venv`. Python runs the `.pth` files of an environment's packages
every time it starts there. Starting `.venv` during the download would therefore
run installed code with network access. Compiling what was installed would do
the same. A project can ask for that with its `compile-bytecode` setting, and
`--no-compile-bytecode` turns it off.

A package's code can run in the second launch, which can also write to the
cache. A new cache for each download keeps anything it wrote there out of the
next one. Delete the cache along with the upper.

The profile tells uv to refuse source distributions, but only uv's project
commands read that setting. If you use `uv pip`, add `--no-build` to its command
line.

### With pip

The launches are the same, without the binds for uv and its cache:

1. Download the wheels.

   ```sh
   fcage --profile "$PROFILES/install-python.toml" --netstack \
       --overlay-tree "$PWD" "$UPPER" --chdir "$PWD" \
       -- sh -c 'python3 -m venv /tmp/venv &&
           /tmp/venv/bin/pip download -d wheels -r requirements.txt'
   ```

2. Install them.

   ```sh
   fcage --profile "$PROFILES/install-python.toml" \
       --overlay-tree "$PWD" "$UPPER" --chdir "$PWD" \
       -- "$PWD/.venv/bin/pip" install --no-index --find-links wheels \
           -r requirements.txt
   ```

3. Review and apply as with uv. The `wheels` directory stays in the upper.

### A source distribution

pip runs a source distribution's build code even when it only downloads it. The
profile therefore makes pip accept only wheels from an index. That doesn't cover
a requirement given as a URL or a path, which pip builds during the download:

- **If it's in the project's own list**, take it out and download it as shown
  below.
- **If it's in a package's metadata**, pip refuses it in a wheel from PyPI, but
  another index can provide one, including a proxy of PyPI. For such an index,
  list every package that the project needs in `requirements.txt`, as
  `pip freeze` writes it. Then add `--no-deps` to `pip download`, so that it
  only downloads those.

If a package is only published as a source distribution, download it as a file,
which runs nothing, and build it in the second launch:

1. Download the archive from its URL on the index, and the wheels that its build
   needs.

   ```sh
   SDIST=https://files.pythonhosted.org/packages/a2/55/8f8cab2afd404cf578136ef2cc5dfb50baa1761b68c9da1fb1e4eed343c9/docopt-0.6.2.tar.gz
   fcage --profile "$PROFILES/install-python.toml" --netstack \
       --overlay-tree "$PWD" "$UPPER" --chdir "$PWD" --setenv SDIST "$SDIST" \
       -- sh -c 'python3 -m venv /tmp/venv &&
           /tmp/venv/bin/pip download -d wheels setuptools wheel &&
           curl -fsS --output-dir wheels -O "$SDIST"'
   ```

2. Compare the archive's hash with the one on the index.

   ```sh
   sha256sum "$UPPER/wheels/docopt-0.6.2.tar.gz"
   ```

3. Build and install it. Name the one package that should be built from source.

   ```sh
   fcage --profile "$PROFILES/install-python.toml" \
       --overlay-tree "$PWD" "$UPPER" --chdir "$PWD" \
       -- "$PWD/.venv/bin/pip" install --no-index --find-links wheels \
           --no-binary docopt docopt
   ```

## cargo

1. Download the crates into a directory that you keep for this project.

   ```sh
   REGISTRY=~/.cache/installs/app-crates
   mkdir -p "$REGISTRY"
   fcage --profile "$PROFILES/install-cargo.toml" --netstack \
       --overlay-tree "$PWD" "$UPPER" --chdir "$PWD" \
       --ro-bind ~/.cargo/bin /tmp/cargo-bin --ro-bind ~/.rustup /tmp/rustup \
       --bind "$REGISTRY" /tmp/cargo/registry -- cargo fetch --locked
   ```

2. Build the project, with the crates read-only.

   ```sh
   fcage --profile "$PROFILES/install-cargo.toml" \
       --overlay-tree "$PWD" "$UPPER" --chdir "$PWD" \
       --ro-bind ~/.cargo/bin /tmp/cargo-bin --ro-bind ~/.rustup /tmp/rustup \
       --ro-bind "$REGISTRY" /tmp/cargo/registry -- cargo build --offline --locked
   ```

3. Review what changed, then apply cargo's output.

   ```sh
   fcage --apply-changes "$UPPER" --overlay-lower "$PWD" --to "$PWD" \
       --only target --only Cargo.lock
   ```

Cargo doesn't check a crate again after it has unpacked it. If a build script
changed one, every later build that used it would change too. That's why the
directory is read-only in the second launch, and why each project has its own.
Don't bind `~/.cargo` itself, because it contains your credentials.

## Reviewing and applying

`--changes` lists what the two launches wrote. To see only the unexpected parts,
filter out the package manager's output:

```sh
fcage --changes "$UPPER" --overlay-lower "$PWD" | grep -v '"node_modules/'
```

If an install script wrote anything outside `node_modules`, it shows up here:

```text
A ".git"
A ".git/hooks"
A ".git/hooks/pre-commit"
A "Makefile"
A "node_modules"
A "package-lock.json"
M "package.json" content
```

`--only` applies the paths you name and leaves everything else in the upper. An
apply [protects](provisioning.md#protected-paths) `.git` and other paths that a
tool uses without being asked. But it can't know that you will run a certain
`Makefile`. So name the output you want, and don't rely on what an apply
refuses.

`package.json` and the lockfiles are output, but they're also your project's own
files, and a dependency's code can write to them. If the list shows one as
modified, read the difference before you apply it:

```sh
diff -u package.json "$UPPER/package.json"
```

An apply refuses a file that has changed on the host since the upper was made.
If you edit `package.json` between the launches and the apply, start again with
a new upper.

After you have applied the output, delete the upper, and the cache if you made
one. It is `$UPPER.uv`, `$UPPER.bun` or `$UPPER.pnpm`:

```sh
fcage --remove-overlay-upper "$UPPER" --identity-map single
rm -rf "$UPPER.uv"
```

## Running what was installed

You can run the project in the same sandbox as the second launch. To test an
install before you apply it, use the same upper:

```sh
fcage --profile "$PROFILES/install-npm.toml" \
    --overlay-tree "$PWD" "$UPPER" --chdir "$PWD" \
    --ro-bind "$NODE" /tmp/node -- npm test
```

After you have applied it, bind the project instead. If you bind it read-only,
the dependencies' code can't change it:

```sh
fcage --profile "$PROFILES/install-npm.toml" \
    --ro-bind "$PWD" "$PWD" --chdir "$PWD" \
    --ro-bind "$NODE" /tmp/node -- npm test
```

With pnpm, use `pnpm --config.trust-lockfile=true test`. If you allowed a script and
leave the setting out, pnpm waits for the registry.

Don't bind a cache here. If you run a program from inside the project, give
its absolute path, such as `"$PWD/.venv/bin/python"`. For daily work on a
project with access to the registries, see [Confining an agent's tool
commands](agent-tools.md).

## A script that downloads

Some install scripts download a binary. In the second launch, the lookup fails
and the script's output shows the host. To see that output, add
`--foreground-scripts` to the npm command:

```text
prebuild-install warn install getaddrinfo ENOTFOUND github.com
```

This particular package then compiles from source instead, with the host's
compiler and no network. If a package can do that, prefer it.

A package that can only download needs a launch of its own, after its script is
allowed. Do this before the launch without a network, so that no other package's
script has written to the upper yet:

1. Find out what the script connects to. No allow rules apply in this run, so
   use a version of the package that you have already reviewed. The [deny
   rule](userspace-networking.md#destination-rules) still applies, and keeps the
   script away from the registry.

   ```sh
   LEARNED=~/.cache/installs/better-sqlite3.toml
   fcage --profile "$PROFILES/install-npm.toml" --netstack \
       --netstack-learn "$LEARNED" --netstack-deny registry.npmjs.org \
       --overlay-tree "$PWD" "$UPPER" --chdir "$PWD" \
       --ro-bind "$NODE" /tmp/node \
       -- npm rebuild --ignore-scripts=false better-sqlite3
   ```

2. Read the list that `fcage` wrote to `$LEARNED`, and remove what the script
   doesn't need.

   ```toml
   [netstack]
   allow = [
       "github.com:443",
       "release-assets.githubusercontent.com:443",
   ]
   ```

3. Download again with a new `UPPER`, and allow the script again. Then run it
   with only that list, which is a second profile on top of the first.

   ```sh
   fcage --profile "$PROFILES/install-npm.toml" --profile "$LEARNED" \
       --netstack --netstack-deny registry.npmjs.org \
       --overlay-tree "$PWD" "$UPPER" --chdir "$PWD" \
       --ro-bind "$NODE" /tmp/node \
       -- npm rebuild --ignore-scripts=false better-sqlite3
   ```

4. In the launch without a network, name the remaining packages, with
   `npm rebuild --ignore-scripts=false NAME`.

The script can send your project's files to any host you allow here. [Learning
an allowlist](userspace-networking.md#learning-an-allowlist) explains what the
list includes and what it leaves out.

If someone is there to decide, `--netstack-ask` can replace the first two steps.
Keep `--netstack-deny registry.npmjs.org` on that launch. Each new host then
[waits for an answer](asking-before-a-refusal.md). Once a host is allowed, the
script still decides what to send there.

## A private registry

Allow the registry's name in addition to the profile's own, with
`--netstack-allow NAME:443`. With pip, also [list every
package](#a-source-distribution) and use `--no-deps`. Give your registry
credentials only to the download, where no dependency's code runs:

| Package manager | The flag, in the first launch |
| --- | --- |
| npm, pnpm, Bun and Yarn 1 | `--ro-bind ~/.npmrc /tmp/.npmrc` |
| Yarn 2 and later | `--ro-bind ~/.yarnrc.yml /tmp/.yarnrc.yml` |
| uv and pip | `--ro-bind ~/.netrc /tmp/.netrc` |
| cargo | `--ro-bind ~/.cargo/credentials.toml /tmp/cargo/credentials.toml` |

### A proxy as the only registry

A registry proxy can hold back new releases and known malware, which a sandbox
doesn't judge. To make the proxy the only place a download can connect to, deny
the public registry and allow the proxy. For Yarn, the public registry is
`registry.yarnpkg.com`.

```sh
fcage --profile "$PROFILES/install-npm.toml" --netstack \
    --netstack-deny registry.npmjs.org \
    --netstack-allow packages.example.com:443 --netstack-allow 10.1.2.3:443 \
    --setenv npm_config_registry https://packages.example.com/npm/ \
    --overlay-tree "$PWD" "$UPPER" --chdir "$PWD" \
    --ro-bind "$NODE" /tmp/node -- npm ci
```

The second allow rule is for a proxy with a private address. A rule for a name
allows the lookup there but [not the connection](userspace-networking.md#names),
so the address needs its own rule.

Each package manager has its own setting for the proxy:

| Package manager | The proxy's setting | A private certificate authority |
| --- | --- | --- |
| npm | `--setenv npm_config_registry URL` | `--setenv npm_config_cafile FILE` |
| pnpm 11 and later | `--setenv pnpm_config_registry URL` | `--setenv NODE_EXTRA_CA_CERTS FILE` |
| Yarn 2 and later | `--setenv YARN_NPM_REGISTRY_SERVER URL` | `--setenv YARN_HTTPS_CA_FILE_PATH FILE` |
| Yarn 1 | `--setenv npm_config_registry URL` | `--setenv npm_config_cafile FILE` |
| Bun | `--setenv npm_config_registry URL`, in both launches | `--setenv NODE_EXTRA_CA_CERTS FILE` |
| pip | `--setenv PIP_INDEX_URL URL` | `--setenv PIP_CERT FILE` |
| uv | `--setenv UV_DEFAULT_INDEX URL` | `--setenv SSL_CERT_FILE FILE` |
| cargo | A source replacement in `/tmp/cargo/config.toml` | `--setenv CARGO_HTTP_CAINFO FILE` |

Bind the authority's certificate, and cargo's configuration file, with
`--ro-bind`. Cargo also reads the source replacement while it builds, so bind
that file in both launches. With uv, the URLs in `uv.lock` are the ones it
downloads from, so create the lockfile with the proxy already set.

## A disposable checkout

If you throw the checkout away after the build, as in CI, there is little for a
review to protect. Bind the checkout instead of using an overlay, and skip the
apply:

```sh
fcage --profile "$PROFILES/install-npm.toml" --netstack \
    --bind "$PWD" "$PWD" --chdir "$PWD" --read-only "$PWD/.git" \
    --ro-bind "$NODE" /tmp/node -- npm ci
fcage --profile "$PROFILES/install-npm.toml" \
    --bind "$PWD" "$PWD" --chdir "$PWD" --read-only "$PWD/.git" \
    --ro-bind "$NODE" /tmp/node -- npm rebuild --ignore-scripts=false
```

The dependencies' code can then write to every file in the checkout, except its
repository. Use a fresh checkout for each download. Afterwards, don't run
anything from it outside a sandbox, including the project's own scripts.
