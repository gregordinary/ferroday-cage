# Userland records

The records a Debian root and a Gentoo binhost keep of packages, in the shape
their own tools write them and cut to a few entries. The unit tests run every
fuzz target over them, and the weekly fuzzing run starts the targets that read
such records from them.

- `dpkg-status`: a dpkg status database. Three packages installed, one left half
  configured, and one removed with its configuration files kept.
- `gentoo-Packages`: a binhost's `Packages` index, its preamble and four builds.
