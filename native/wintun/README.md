# Wintun 0.14.1

`wintun_amd64.dll` and `wintun_arm64.dll` are the files of WireGuard LLC from https://www.wintun.net/builds/wintun-0.14.1.zip, byte for byte, with
their signature. SHA-256:

```
e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce  wintun_amd64.dll
f7ba89005544be9d85231a9e0d5f23b2d15b3311667e2dad0debd344918a3f80  wintun_arm64.dll
```

Their license ("Prebuilt Binaries License") lets them be distributed together with software that uses them only through the functions
of `wintun.h`, which is what `native/tun_windows.go` does. Wintun is a trademark of WireGuard LLC.
