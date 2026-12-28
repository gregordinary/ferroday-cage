# Installing dependencies

Installing a project's dependencies runs their code: an npm package's install
script, a Python source distribution's build, a crate's build script. That code
runs as the user, with the user's files, credentials and network. This chapter
runs it in a sandbox with none of them, in four steps:

1. Fetch the dependencies in a sandbox that reaches the registry, and run none
   of their code.
2. Build them in a sandbox with no network.
3. Review what the build wrote.
4. Apply the package manager's own outputs to the project.

Three profiles hold the sandbox, one for each package manager. They are in the
library's `crates/ferroday-cage/examples/`:

| Profile | Package manager | What the fetch reaches, on port 443 |
| --- | --- | --- |
| `install-npm.toml` | npm | `registry.npmjs.org` |
| `install-python.toml` | uv and pip | `pypi.org`, `files.pythonhosted.org` |
| `install-cargo.toml` | cargo | `index.crates.io`, `static.crates.io` |

Each extends the [preset](profiles.md#presets) `:confined`, the sandbox they
share, and adds its registry and its package manager's settings.
`fcage --print-profile --profile FILE` prints the whole of one.

pnpm, Yarn and Bun have no profile here. Do not fetch with them under
`install-npm.toml`: pnpm 12 and Yarn do not read the setting that turns install
scripts off there, and can run a dependency's script while the registry is in
reach.

## What the two launches promise

- **While the dependencies build**, their code reaches no network and none of
  the host's processes. A home directory under `/home`, or root's, is hidden
  from it, and the registry's credentials are absent. It writes to an overlay, to
  the sandbox's own `/tmp`, and to uv's cache where uv installs, so the project
  on the host stays as it was.
- **While they are fetched**, the network is the registry's names alone, and no
  dependency's code runs. That holds on two conditions. Each fetch starts from a
  new overlay, and a Python fetch starts no environment that holds packages and
  builds none from source. [The Python section](#python) gives the commands that
  keep to it. A dependency from a git repository or another site is refused,
  since its host is not admitted.

Some things the sandbox leaves as they are:

- **What was installed is still the dependency's code.** Run on the host, by
  `npm test` or `cargo run`, it has everything the user has. [Run it in the
  sandbox too](#running-what-was-installed).
- **A build chooses its own output.** Code that runs as a package builds can put
  anything into what it builds.
- **The lockfile chooses the packages.** Their names, versions and hashes are
  what it says. The sandbox does not judge them.
- **The project's own files are in view.** A dependency's code can read them, so
  hide one that holds a secret with `--hide "$PWD/.env"` in both launches.

## Before the first launch

Both launches need Linux 5.11, for an
[overlay](host-requirements.md#overlay-rooted-cages) the calling user can mount.
Inside a container, the first launch also needs [the tun
device](running-in-a-container.md#the-tun-device), and both need `UPPER` on a
volume or a bind mount, since a container's own root cannot hold it. [A
disposable checkout](#a-disposable-checkout) needs no overlay. Where the user's
home is not under `/home`, give `--hide "$HOME"` as each launch's first flag
after the profile. The commands run in the project's directory, and use two
variables:

```sh
PROFILES=~/src/ferroday-cage/crates/ferroday-cage/examples
UPPER=~/.cache/installs/app-1
```

`UPPER` names a directory that does not exist yet, outside the project. `fcage`
creates it, and everything both launches write to the project lands there. Name
a new one for each fetch. A build can write configuration that the package
manager obeys, such as an `.npmrc` or a `.cargo/config.toml`. A fetch over the
same upper would read it with the network and the credentials in reach.

In the first launch, `fcage` prints each lookup and connection the registry's
rules refuse. In the second, it says that the profile's `[netstack]` table is
not used, since that launch has no network.

## npm

1. Fetch the packages. Use `npm install` in place of `npm ci` where the project
   has no lockfile, or to add a package.

   ```sh
   NODE=$(dirname "$(dirname "$(command -v node)")")
   fcage --profile "$PROFILES/install-npm.toml" --netstack \
       --overlay-tree "$PWD" "$UPPER" --chdir "$PWD" \
       --ro-bind "$NODE" /tmp/node -- npm ci
   ```

2. List the packages whose install scripts the project has not decided on.

   ```sh
   fcage --profile "$PROFILES/install-npm.toml" \
       --overlay-tree "$PWD" "$UPPER" --chdir "$PWD" \
       --ro-bind "$NODE" /tmp/node -- npm install-scripts ls
   ```

3. Allow each one the project needs, or deny it with `deny`. npm records the
   decision in `package.json`.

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

5. [Review](#reviewing-and-applying) what changed, then apply npm's outputs.

   ```sh
   fcage --apply-changes "$UPPER" --overlay-lower "$PWD" --to "$PWD" \
       --only node_modules --only package.json --only package-lock.json
   ```

The profile turns install scripts off, and `--ignore-scripts=false` turns them
on for the one launch. Without it, `npm rebuild` runs no script and reports
success. A script nobody has decided on fails the rebuild. An npm without that
check, such as npm 10, runs every script.

## Python

An apply refuses a link that leads out of the project, and an environment's
`python3` is one. So create the environment on the host, before the first
launch:

```sh
python3 -m venv .venv
```

### With uv

1. Fetch the wheels into a new cache directory, one for each `UPPER`.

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

The fetch installs into an environment of its own, in the sandbox's `/tmp`.
Python runs the `.pth` files of an environment's packages whenever it starts
there. A fetch that started `.venv` would therefore run installed code with the
network. So would one that compiled what it installed, which a project's
`compile-bytecode` setting asks for and `--no-compile-bytecode` turns off.

The second launch writes the cache as well, and a package's code can run in it.
A new cache for each fetch keeps what that code wrote out of the next one. Delete
it with the upper. The profile has uv refuse source distributions, for its
project commands. `uv pip` does not read that setting. Give it `--no-build` on
its command line.

### With pip

The launches are the same, with neither uv nor its cache bound:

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

pip runs a source distribution's build code even to download it, so the profile
has it take wheels alone from an index. That setting does not cover a requirement
given by its URL or path, which pip builds in the fetch:

- **In the project's own list**, take such a requirement out and fetch it as
  below.
- **In a package's metadata**, pip refuses one in a wheel from PyPI. Another
  index can serve one, a proxy of PyPI among them. There, list every package the
  project needs in `requirements.txt`, as `pip freeze` writes it, and give `pip
  download` the `--no-deps` flag. It then fetches those and no others.

Where a package is published in no other form, fetch it as a file, which runs
nothing, and build it in the second launch:

1. Fetch the archive from its URL on the index, and the wheels its build needs.

   ```sh
   SDIST=https://files.pythonhosted.org/packages/a2/55/8f8cab2afd404cf578136ef2cc5dfb50baa1761b68c9da1fb1e4eed343c9/docopt-0.6.2.tar.gz
   fcage --profile "$PROFILES/install-python.toml" --netstack \
       --overlay-tree "$PWD" "$UPPER" --chdir "$PWD" --setenv SDIST "$SDIST" \
       -- sh -c 'python3 -m venv /tmp/venv &&
           /tmp/venv/bin/pip download -d wheels setuptools wheel &&
           curl -fsS --output-dir wheels -O "$SDIST"'
   ```

2. Compare the archive's hash with the one the index gives.

   ```sh
   sha256sum "$UPPER/wheels/docopt-0.6.2.tar.gz"
   ```

3. Build and install it, naming the one package to build from source.

   ```sh
   fcage --profile "$PROFILES/install-python.toml" \
       --overlay-tree "$PWD" "$UPPER" --chdir "$PWD" \
       -- "$PWD/.venv/bin/pip" install --no-index --find-links wheels \
           --no-binary docopt docopt
   ```

## cargo

1. Fetch the crates into a directory kept for this project.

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

3. Review what changed, then apply cargo's outputs.

   ```sh
   fcage --apply-changes "$UPPER" --overlay-lower "$PWD" --to "$PWD" \
       --only target --only Cargo.lock
   ```

Cargo does not check an unpacked crate again, so a build script that altered one
would alter every later build that used it. The second launch therefore has the
directory read-only, and each project has its own. Leave `~/.cargo` itself
unbound, since it holds the user's credentials.

## Reviewing and applying

`--changes` lists what the two launches wrote. Leave out what lies beneath the
outputs to see the rest:

```sh
fcage --changes "$UPPER" --overlay-lower "$PWD" | grep -v '"node_modules/'
```

An install script that wrote more than its package shows up there:

```text
A ".git"
A ".git/hooks"
A ".git/hooks/pre-commit"
A "Makefile"
A "node_modules"
A "package-lock.json"
M "package.json" content
```

`--only` applies the paths it names and leaves every other one in the upper. An
apply [protects](provisioning.md#applying-a-change-set) `.git` and other paths a
tool acts on unasked, and cannot know that a `Makefile` is one the user runs. So
name the outputs rather than rely on what an apply refuses.

`package.json` and the lockfiles are the project's own as well as outputs, and a
dependency's code can write them. Where the list has one as modified, read the
difference before applying it:

```sh
diff -u package.json "$UPPER/package.json"
```

An apply refuses a file that changed on the host after the upper was made. After
an edit to `package.json` between the launches and the apply, start again with a
new upper.

Once the outputs are applied, delete the upper, and uv's cache where there is one:

```sh
fcage --remove-overlay-upper "$UPPER" --identity-map single
rm -rf "$UPPER.uv"
```

## Running what was installed

The second launch's sandbox runs the project too. Over the same upper, it tests
an install before the apply:

```sh
fcage --profile "$PROFILES/install-npm.toml" \
    --overlay-tree "$PWD" "$UPPER" --chdir "$PWD" \
    --ro-bind "$NODE" /tmp/node -- npm test
```

After the apply, bind the project instead. Read-only, it takes no writes from
the dependencies' code:

```sh
fcage --profile "$PROFILES/install-npm.toml" \
    --ro-bind "$PWD" "$PWD" --chdir "$PWD" \
    --ro-bind "$NODE" /tmp/node -- npm test
```

Leave uv's cache unbound. Name a program inside the project by its absolute path,
as `"$PWD/.venv/bin/python"`. [Confining an agent's tool commands](agent-tools.md)
gives a sandbox for daily work on a project, with the registries in reach.

## A script that downloads

Some install scripts download a binary. In the second launch the lookup fails,
and the script's output names the host. `--foreground-scripts` has npm print it:

```text
prebuild-install warn install getaddrinfo ENOTFOUND github.com
```

This package then compiles from source, with the host's compiler and no
network. Prefer that where a package offers it. A package that only downloads
takes a launch of its own, once its script is allowed. Run it before the launch
with no network, while no other package's script has written to the upper:

1. Learn what the script reaches. The run is held to no allow rule, so learn
   from a version already reviewed. The [deny
   rule](userspace-networking.md#destination-rules) still holds, and keeps the
   registry out of reach.

   ```sh
   LEARNED=~/.cache/installs/better-sqlite3.toml
   fcage --profile "$PROFILES/install-npm.toml" --netstack \
       --netstack-learn "$LEARNED" --netstack-deny registry.npmjs.org \
       --overlay-tree "$PWD" "$UPPER" --chdir "$PWD" \
       --ro-bind "$NODE" /tmp/node \
       -- npm rebuild --ignore-scripts=false better-sqlite3
   ```

2. Read the list `fcage` wrote to `$LEARNED`, and take out what the script does
   not need.

   ```toml
   [netstack]
   allow = [
       "github.com:443",
       "release-assets.githubusercontent.com:443",
   ]
   ```

3. Fetch and allow the script again with a new `UPPER`, then run it held to that
   list, which is a profile over the first.

   ```sh
   fcage --profile "$PROFILES/install-npm.toml" --profile "$LEARNED" \
       --netstack --netstack-deny registry.npmjs.org \
       --overlay-tree "$PWD" "$UPPER" --chdir "$PWD" \
       --ro-bind "$NODE" /tmp/node \
       -- npm rebuild --ignore-scripts=false better-sqlite3
   ```

4. Name the remaining packages in the launch with no network, as `npm rebuild
   --ignore-scripts=false NAME`.

A host admitted here is one the script can send the project's files to. [Learning
an allowlist](userspace-networking.md#learning-an-allowlist) sets out what the
list holds and leaves out.

Where someone is there to decide, `--netstack-ask` replaces the first two steps.
The script is held to the profile's rules, and each further host [waits for an
answer](asking-before-a-refusal.md). What the script sends to a host once it is
allowed is still the script's to choose.

## A private registry

Admit the registry's name beside the profile's own, with `--netstack-allow
NAME:443`. With pip, [list every package](#a-source-distribution) and pass
`--no-deps`. Give the registry's credentials to the fetch alone, where no
dependency's code runs:

| Package manager | The flag, in the first launch |
| --- | --- |
| npm | `--ro-bind ~/.npmrc /tmp/.npmrc` |
| uv and pip | `--ro-bind ~/.netrc /tmp/.netrc` |
| cargo | `--ro-bind ~/.cargo/credentials.toml /tmp/cargo/credentials.toml` |

### A proxy as the only registry

A registry proxy can hold back new releases and known malware, which a sandbox
does not judge. To make it the one place a fetch reaches, deny the public
registry and admit the proxy:

```sh
fcage --profile "$PROFILES/install-npm.toml" --netstack \
    --netstack-deny registry.npmjs.org \
    --netstack-allow packages.example.com:443 --netstack-allow 10.1.2.3:443 \
    --setenv npm_config_registry https://packages.example.com/npm/ \
    --overlay-tree "$PWD" "$UPPER" --chdir "$PWD" \
    --ro-bind "$NODE" /tmp/node -- npm ci
```

The second rule is for a proxy on a private address. A name rule admits the
lookup there and [no connection](userspace-networking.md#names), so the address
takes a rule of its own.

Each package manager names the proxy its own way:

| Package manager | The proxy's setting | A private certificate authority |
| --- | --- | --- |
| npm | `--setenv npm_config_registry URL` | `--setenv npm_config_cafile FILE` |
| pip | `--setenv PIP_INDEX_URL URL` | `--setenv PIP_CERT FILE` |
| uv | `--setenv UV_DEFAULT_INDEX URL` | `--setenv SSL_CERT_FILE FILE` |
| cargo | A source replacement in `/tmp/cargo/config.toml` | `--setenv CARGO_HTTP_CAINFO FILE` |

Bind the authority's certificate, and cargo's configuration, with `--ro-bind`.
Cargo reads the source replacement as it builds too, so bind that file in both
launches. The URLs in `uv.lock` are the ones uv downloads from, so lock the
project against the proxy.

## A disposable checkout

A checkout that is thrown away after the build, as in CI, has little for a
review to protect. Bind it in place of the overlay, and leave out the apply:

```sh
fcage --profile "$PROFILES/install-npm.toml" --netstack \
    --bind "$PWD" "$PWD" --chdir "$PWD" --read-only "$PWD/.git" \
    --ro-bind "$NODE" /tmp/node -- npm ci
fcage --profile "$PROFILES/install-npm.toml" \
    --bind "$PWD" "$PWD" --chdir "$PWD" --read-only "$PWD/.git" \
    --ro-bind "$NODE" /tmp/node -- npm rebuild --ignore-scripts=false
```

The dependencies' code can then write every file of the checkout but its
repository. Fetch into a fresh checkout each time. Run nothing from it outside a
sandbox afterwards, the project's own scripts included.
