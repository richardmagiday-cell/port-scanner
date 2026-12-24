# port-scanner

`portscan` is a concurrent TCP connect port scanner written in C++17 against
the raw socket APIs (Winsock on Windows, BSD sockets elsewhere). It needs no
admin rights and has no dependencies.

> **Only scan machines you own or have explicit permission to test.**
> Unauthorized scanning can break acceptable-use policies and laws. The
> examples here scan `localhost`.

```
$ python -m http.server 8765 --bind 127.0.0.1 &
$ portscan localhost -p 8760-8770 --banners
PORT      STATE     SERVICE       LATENCY   BANNER
8765/tcp  open                    0.7 ms    HTTP/1.0 200 OK

Scanned 11 ports on localhost (127.0.0.1) in 3.11 s: 1 open, 10 closed, 0 filtered

$ portscan 127.0.0.1 -p 8765,1 --json
{
  "host": "127.0.0.1",
  "address": "127.0.0.1",
  "elapsed_ms": 2041.3,
  "ports": [
    {"port": 1, "state": "closed", "service": "", "latency_ms": 0.00, "banner": ""},
    {"port": 8765, "state": "open", "service": "", "latency_ms": 0.17, "banner": ""}
  ]
}
```

Both runs were captured on Windows, where each refused connect takes about
2 seconds (see the Windows note below). On Linux in CI, the first scan takes
0.75 s, most of it spent waiting for the web server's banner.

## How it works

- **Non-blocking connects.** Each port gets a non-blocking `connect()`. Up to
  `--concurrency` attempts (default 200) are in flight at once and are watched
  with a single `select()` call.
- **Port states.** A completed handshake is **open**. A reset
  (`ECONNREFUSED`) is **closed**. No answer before `--timeout` is
  **filtered**, which usually means a firewall dropped the packets.
- **One code path for every OS.** Windows reports refused connects in
  `select()`'s exception set, while POSIX reports them as writable with
  `SO_ERROR` set, so the scanner watches both sets and reads `SO_ERROR`.
  On Windows, `FD_SETSIZE` is raised from 64 to 1024 before `winsock2.h` is
  included.
- **Banner grabbing** (`--banners`). Each open port is reconnected in
  parallel. Services that speak first (SSH, FTP, SMTP) are read directly.
  Quiet ones get an HTTP `HEAD` request, since web servers are the usual quiet
  ones. Output is cleaned to one printable line.

### Windows note
Windows retries the SYN for about 2 seconds before reporting a refused
connection, so on Windows the default timeout is 2.5 s instead of 1 s. The
`TCP_MAXRTMS` socket option shortens the wait but turns refusals into
timeouts, so closed ports would look filtered. The scanner leaves it unset.
Because connects run in parallel, the delay is paid once per batch rather
than once per port. Raise `--concurrency` for big ranges.

## Usage

```
portscan <host> [options]
  -p, --ports SPEC     ports to scan: 22,80,8000-8100, top100 (default) or all
  -t, --timeout MS     connect timeout per port
  -c, --concurrency N  connections in flight, 1-512 (default 200)
  -b, --banners        read the first line each open service sends
  -a, --all            list closed and filtered ports too
      --json           machine-readable output
```

## Build and test

Requires CMake 3.16+ and a C++17 compiler.

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --config Release
ctest --test-dir build -C Release --output-on-failure
```

The tests start real loopback servers on free ports: a silent one, one that
sends an SSH-style banner, and one that only answers HTTP. They check that
the scanner gets the open/closed states and the banners right. CI runs them
on Linux and Windows and also scans a local `python -m http.server`.

## Layout

```
include/portscan/ports.hpp    port specs, top-100 list, service names
include/portscan/scanner.hpp  scan options/results and the scanner API
src/scanner.cpp               sockets, select loop, banner grabbing
src/main.cpp                  CLI
tests/local_server.hpp        loopback test server
```

## License

MIT
