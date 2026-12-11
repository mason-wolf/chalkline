# Tests

```sh
tests/run.sh              # build and run every test (exit code 0 = all passed)
tests/run.sh vfs acl      # only tests whose name contains "vfs" or "acl"
tests/run.sh --list       # list test names
```

Needs only g++ (C++20) and make. Object files are cached in `build/`, so after
the first build a run takes a few seconds.

Each test runs in its own process inside an empty temp folder, so tests can
create `devices/` and `images/` freely without touching your real ones or each other.
`samples/` is linked into that folder, so `apply samples/corp/topology.yml` works.

## Files

| File | What it covers |
|------|----------------|
| `test_yaml.cpp` | the topology YAML reader |
| `test_netsim_model.cpp` | IP/mask helpers, interface names, ACL entries and port matching, device models |
| `test_vfs.cpp` | copy-on-write machine files on top of a base image |
| `test_logon.cpp`, `test_domain.cpp` | account parsing, passwords, domain names |
| `test_console.cpp` | whole program: commands typed at the `>` prompt, machine shells, Cisco CLI, `apply`/`import`, the web view's JSON |

## Writing a test

Add a `TEST` to the matching `tests/test_*.cpp` file (or a new `tests/test_<area>.cpp`;
it is picked up automatically):

```cpp
#include "test.h"
#include "../netsim/model.h"

TEST(mask_to_prefix_handles_slash_30)
{
    CHECK_EQ(netsim::mask_to_prefix(0xFFFFFFFCu), 30);
}

TEST(ping_across_the_router)
{
    const std::string out = test::session({"add machine ws01", "ssh Administrator@ws01", "ping 10.0.0.1", "exit"});
    CHECK_HAS(out, "Reply from");
}
```

`CHECK`, `CHECK_EQ`, `CHECK_HAS` / `CHECK_LACKS` (text contains / doesn't contain)
report and keep going; `REQUIRE` stops the test. `test::session(lines)` runs
the console with those lines as input and returns everything it printed.
