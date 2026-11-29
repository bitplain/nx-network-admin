# NX-managed Mihomo core

The Linux HA binary is based on [Mihomo v1.19.34](https://github.com/MetaCubeX/mihomo/tree/0455d0d28c4526937380505153e65a843d8612e8), commit `0455d0d28c4526937380505153e65a843d8612e8`, with the changes in `nx-fakeip-broker.patch`. The upstream GPL version 3 license is included as `LICENSE` at the root of the corresponding source archive. The patch and its tests are distributed under GPL version 3. The archive includes the exact upstream revision, patch, applied sources, Go modules and their licensing files under `vendor/`, and the build recipe.

`NX_FAKEIP_SOCKET` selects the managed private Unix domain socket for IPv4 Fake-IP allocation and reverse lookups in `198.18.0.0/16`. The ordinary build's local Fake-IP behavior remains available when the variable is unset. The managed pool uses the registry as its sole authority. An unavailable allocation returns DNS SERVFAIL. A missing IPv4 mapping on that pool stops a transparent TCP connection before native sniff fallback. The upstream version string remains `v1.19.34`. The signed Network Admin archives distinguish the managed core by its binary digest.

## Reproduce the binaries

Use Go 1.27.4. From the extracted corresponding source archive, pass the target architecture and an absolute output path. The build uses the vendored modules and requires no network.

```sh
sh ./build-from-source.sh arm64 /absolute/output/mihomo-linux-arm64
sh ./build-from-source.sh amd64 /absolute/output/mihomo-linux-amd64
```

From the addon source repository, `python3 ./mihomo-core/build.py` fetches the exact upstream commit, applies the patch, verifies and vendors the pinned dependencies, builds both Linux binaries, and creates `dist/mihomo-ha/mihomo-ha-source.tar.gz`. Use `--checkout` to reuse a local checkout of the pinned upstream revision. `--output` selects another local destination. Set `GO` to the absolute path to Go 1.27.4 when needed.
