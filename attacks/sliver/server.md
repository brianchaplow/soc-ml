# Sliver C2 server (sear)

The Sliver driver (`attacks/sliver/sliver_c2.py`) talks to a running
`sliver-server` over the sliver-py gRPC multiplayer listener. The server runs on
sear and binds the listener to loopback only.

## Endpoint and version pin

- gRPC multiplayer listener: `127.0.0.1:31337` (loopback only; operators connect
  through the local config, never over the network).
- Client: `sliver-py==0.0.19`, installed only in `~/.sliver-venv` (never the
  `soc-ml` conda env). Call `~/.sliver-venv/bin/python` explicitly.
- Server build: the `sliver-server` on sear (`/usr/bin/sliver-server`, reported
  version `devel`). This build was verified compatible with `sliver-py==0.0.19`:
  the generated protobuf stubs import and construct under the venv's
  `protobuf` runtime, and the client API used by `prep`/`confirm`
  (`connect`, `start_http_listener`, `start_mtls_listener`, `generate_implant`,
  `beacons`, `sessions`, `interact_beacon`, `interact_session`) is present.
  If the server is upgraded, re-verify before relying on it: `prep` fails fast
  (non-zero exit, no fallback) when the gRPC endpoint is dead or the schema does
  not match, so a drift shows up as an honest `success=false` row rather than a
  silent mislabel.

## Operator config

- `~/.sliver-client/configs/butcher_localhost.cfg` (mode `0600`). Its contents
  (operator certificate, key, and token) are secret: never print, copy into the
  repo, or write into logs. The driver loads it via the `SLIVER_CFG` environment
  variable, defaulting to this path.
- Regenerate an operator config with `sliver-server operator --name <op>
  --lhost 127.0.0.1 --save ~/.sliver-client/configs/` if it is ever lost.

## Run it as a persistent user service (preferred)

Create `~/.config/systemd/user/sliver-server.service`:

```
[Unit]
Description=Sliver C2 server (multiplayer gRPC on 127.0.0.1:31337)
After=network.target

[Service]
Type=simple
ExecStart=/usr/bin/sliver-server daemon -l 127.0.0.1 -p 31337
Restart=on-failure
RestartSec=5

[Install]
WantedBy=default.target
```

Enable it so it survives logout:

```
loginctl enable-linger "$USER"
systemctl --user daemon-reload
systemctl --user enable --now sliver-server.service
```

Check the listener:

```
ss -ltnp | grep 31337
```

## Supervised background start (alternative)

When a user service is not wanted, start the daemon in the background:

```
nohup sliver-server daemon -l 127.0.0.1 -p 31337 >/tmp/sliver-server.log 2>&1 &
```

Stop it with `pkill -f "sliver-server daemon"`.

## Notes

- The implant that `prep` generates is written to `~/.sliver-implants/<name>`
  mode `0600`, outside any attack results directory.
- Implant generation compiles a Go binary per unique build, so the first build
  on a cold cache can take minutes. Pre-warm by generating one implant before a
  timed campaign run, or raise the attack timeout in `run_attack.sh`.
