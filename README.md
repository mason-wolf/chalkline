# CHALKLINE

A lightweight network simulation tool for threat hunting.


It supports investigating artifacts associated with common persistence and execution behaviors, including:

- filesystem activity
- registry entries
- security and system events
- services and startup mechanisms
- scheduled tasks
- process and network-related host telemetry

Useful for:

- malware persistence simulations
- Windows forensic walkthroughs
- threat hunting exercises
- command-line behavior training
- SOC-style triage practice


## Build and run

```sh
./build.sh   # needs g++ with C++20 support
./chalkline
```

At the `>` prompt, type `help` for the command list (also works inside a machine or device). See `guide.txt` for details.
Machine data is written to `devices/<name>/` in the current directory. Machines share a base image in `images/` and store only their own changes.

## Tests

```sh
tests/run.sh   # builds and runs the unit tests; exit code 0 = all passed
```

Run them before opening a pull request. See `tests/README.md` for how to add one.

## Build a network from a file

```
> apply samples/afb/topology.yml     # 100-device notional Air Force base network
> webview                            # open http://localhost:7351/ to see it
```

`apply` builds the network described in a `topology.yml`. `import` runs a file of commands as if you typed them, and `apply <file> --export <script>` turns a topology into such a file. See `samples/README.md` and section 6 of `guide.txt`.

## Working on the web view

The page lives in `webview/web/` as normal files: `index.html`, `style.css`, `app.js`, and a local copy of D3 in `vendor/` (so it works without internet). `build.sh` compiles everything in that folder into `chalkline`, so the binary is still self-contained. Any file you add there is served at the same path (`webview/web/foo.js` → `/foo.js`) with no code change. Text files only for now (html, js, css, svg, json).

To edit without rebuilding, point the server at the folder and just refresh the browser:

```
CHALKLINE_WEB=webview/web ./chalkline
```

The data comes from `GET /topology.json`, built fresh from `devices/` on each request in `webview/webview.cpp`.
