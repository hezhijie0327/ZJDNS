# Generated replacement trees

Materialised by `scripts/prepare-patches.sh` (Windows twin: `prepare-patches.ps1`)
from the go.mod-pinned module cache versions plus the patches in
`third_party/patches/<name>/`. Never edit by hand — the next run wipes the tree;
see `third_party/patches/README.md` for the flow and the re-sync procedure.
Everything here except this README is gitignored.

| Directory | Module |
|-----------|--------|
| `etls/`   | `gitlab.com/go-extension/tls` (eTLS) |
| `gotlcp/` | `gitee.com/Trisia/gotlcp` |
