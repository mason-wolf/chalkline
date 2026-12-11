// Test runner: runs every TEST (or the ones whose name contains one of the
// arguments) in its own child process, inside a fresh temp folder.
//
//   tests/run.sh               build + run everything
//   tests/run.sh yaml acl      only tests with "yaml" or "acl" in the name
//   tests/run.sh --list        list test names

#include "test.h"
#include "../cli/line_editor.h"
#include "../machine_manager.h"

#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <sys/wait.h>
#include <unistd.h>

namespace fs = std::filesystem;

namespace test {

std::vector<Case> &registry()
{
    static std::vector<Case> cases;
    return cases;
}

static int failures = 0;

void fail(const char *file, int line, const std::string &message)
{
    ++failures;
    std::cerr << "    " << fs::path(file).filename().string() << ":" << line << ": " << message << "\n";
}

std::string session(const std::vector<std::string> &lines)
{
    std::vector<std::string> all = lines;
    all.push_back("exit");
    queue_script_lines(all);

    std::ostringstream out;
    std::streambuf *old = std::cout.rdbuf(out.rdbuf());
    try
    {
        MachineManager manager;
        manager.run();
    }
    catch (...)
    {
        std::cout.rdbuf(old);
        throw;
    }
    std::cout.rdbuf(old);
    return out.str();
}

std::string read_file(const std::string &path)
{
    std::ifstream file(path, std::ios::binary);
    std::ostringstream out;
    out << file.rdbuf();
    return out.str();
}

bool contains(const std::string &haystack, const std::string &needle)
{
    return haystack.find(needle) != std::string::npos;
}

} // namespace test

// Runs one test in a child process. Returns true if it passed.
static bool run_one(const test::Case &c, const fs::path &repo)
{
    std::string tmpl = (fs::temp_directory_path() / "chalkline-test-XXXXXX").string();
    if (!mkdtemp(tmpl.data()))
    {
        std::cerr << "    could not create a temp folder\n";
        return false;
    }
    const fs::path dir = tmpl;

    std::cout.flush();
    const pid_t pid = fork();
    if (pid == 0)
    {
        // Child: run the test in the temp folder, with the repo's samples/ reachable.
        fs::current_path(dir);
        std::error_code ec;
        fs::create_directory_symlink(repo / "samples", dir / "samples", ec);
        try
        {
            c.fn();
        }
        catch (const test::Abort &)
        {
        }
        catch (const std::exception &e)
        {
            test::fail(c.file, 0, std::string("uncaught exception: ") + e.what());
        }
        catch (...)
        {
            test::fail(c.file, 0, "uncaught exception");
        }
        std::cout.flush();
        _exit(test::failures == 0 ? 0 : 1);
    }

    int status = 0;
    waitpid(pid, &status, 0);
    std::error_code ec;
    fs::remove_all(dir, ec);
    if (WIFSIGNALED(status))
        std::cerr << "    crashed (signal " << WTERMSIG(status) << ")\n";
    return WIFEXITED(status) && WEXITSTATUS(status) == 0;
}

int main(int argc, char **argv)
{
    std::vector<std::string> filters;
    bool list = false;
    for (int i = 1; i < argc; ++i)
    {
        const std::string a = argv[i];
        if (a == "--list")
            list = true;
        else
            filters.push_back(a);
    }

    // Tests are started from the repo root (tests/run.sh does that).
    const fs::path repo = fs::current_path();

    int passed = 0, failed = 0;
    std::vector<std::string> failed_names;
    for (const auto &c : test::registry())
    {
        bool wanted = filters.empty();
        for (const auto &f : filters)
            wanted = wanted || std::string(c.name).find(f) != std::string::npos;
        if (!wanted)
            continue;
        if (list)
        {
            std::cout << c.name << "\n";
            continue;
        }

        if (run_one(c, repo))
        {
            ++passed;
        }
        else
        {
            ++failed;
            failed_names.push_back(c.name);
            std::cerr << "FAIL " << c.name << "\n";
        }
    }
    if (list)
        return 0;

    std::cout << "\n" << passed << " passed, " << failed << " failed\n";
    for (const auto &n : failed_names)
        std::cout << "  failed: " << n << "\n";
    if (passed + failed == 0)
    {
        std::cout << "no tests matched\n";
        return 1;
    }
    return failed == 0 ? 0 : 1;
}
