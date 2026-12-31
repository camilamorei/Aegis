# Migrating an older Aegis pipx installation

Aegis is distributed on PyPI as `aegis-network-recon`. The command-line executable is still named `aegis`.

If you installed an older release using the former distribution name `aegis`, pipx may keep the old executable linked to the old virtual environment. Installing or upgrading `aegis-network-recon` does not replace that existing link automatically.

## One-time migration

Remove the old pipx environment:

```bash
pipx uninstall aegis
```

Install the current distribution:

```bash
pipx install aegis-network-recon
```

Verify the command:

```bash
aegis --version
```

It should report the current Aegis version.

## Future updates

After migrating, update Aegis with:

```bash
pipx upgrade aegis-network-recon
```

You should not need to repeat the migration.

## If pipx says the old package is not installed

Check the environments managed by pipx:

```bash
pipx list
```

Then check which executable your shell resolves:

```bash
type -a aegis
```

If an old executable remains, inspect the path shown by `type -a` and remove only the obsolete installation that owns it. Do not remove the new `aegis-network-recon` environment.
