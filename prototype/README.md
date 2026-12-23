# Transport prototype: openwincache engine behind Arsenal Image Mounter DevIoDrv

Experimental, not integrated into the service. It exposes a disk cached by the
openwincache engine through Arsenal Image Mounter's (AIM) DevIoDrv proxy driver
instead of the iSCSI loopback target. Requests are served from user mode via
`IOCTL_DEVIODRV_EXCHANGE_IO` (asynchronous, IO tags, one IOCP leader thread).

- `proto-aim-devio/`: the server (engine backend or dummy sparse-file backend,
  raw whole-disk backing with an identity marker, write-back, warm reload,
  optional Windows service that attaches/detaches via `aim_ll`).
- `DEVIODRV-PROTOCOL.md`: the DevIoDrv protocol as used here, written from the
  AIM AGPLv3 sources.

## Build

```
cd prototype/proto-aim-devio
cargo build --release --target x86_64-pc-windows-gnu
```

It is a standalone package (own empty `[workspace]`) that uses
`crates/engine` and `crates/protocol` by path.

## Run (example)

Needs AIM installed (driver + `aim_ll.exe`). Start the server, then attach the
device with `aim_ll -a -o par -f \\?\DevIoDrv\<name> -s 0 -S <sector>` (the
service mode does this itself). Run `proto-aim-devio` without arguments for all options.

```
proto-aim-devio --name owcdisk --hdd-file D:\owc\hdd.img --size 100G ^
  --cache-file E:\owc\cache.bin --cache 64G --ram 8G --cache-mode wb --qd 32
```

**Raw disk mode** (`--raw-disk-serial ... --raw-disk-init`) takes a real disk
offline and destroys its partition table on first init. Test only on a disk
whose data you do not need.

## License note

AIM is AGPLv3, openwincache is GPLv3. GPLv3 section 13 allows combining with
AGPLv3 code. This prototype talks to the AIM driver over its IOCTL interface and
contains no AIM code.
