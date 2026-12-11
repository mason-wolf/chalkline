# simnet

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
./app
```

At the `>` prompt, type `help` for the command list (also works inside a machine or device). See `guide.txt` for details.
Machine data is written to `devices/<name>/` in the current directory. Machines share a base image in `images/` and store only their own changes.
