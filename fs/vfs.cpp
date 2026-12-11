#include "vfs.h"

#include <algorithm>
#include <filesystem>
#include <fstream>
#include <map>
#include <set>

namespace fs = std::filesystem;

namespace {

const std::string DEVICES = "devices/";

struct Split {
    std::string machine; // "" if the path is not under devices/<name>
    std::string rest;    // path inside the machine folder, "" for the folder itself
};

Split split(const std::string &path)
{
    std::string p = fs::path(path).lexically_normal().generic_string();
    while (p.size() > 1 && p.back() == '/')
        p.pop_back();
    if (p.rfind(DEVICES, 0) != 0)
        return {};
    p = p.substr(DEVICES.size());
    const size_t slash = p.find('/');
    if (slash == std::string::npos)
        return {p, ""};
    return {p.substr(0, slash), p.substr(slash + 1)};
}

std::string machine_dir(const std::string &machine)
{
    return DEVICES + machine;
}

std::string join(const std::string &a, const std::string &b)
{
    return b.empty() ? a : a + "/" + b;
}

std::string machine_image(const std::string &machine)
{
    std::ifstream file(machine_dir(machine) + "/.image");
    std::string image;
    std::getline(file, image);
    return image;
}

std::set<std::string> read_whiteouts(const std::string &machine)
{
    std::set<std::string> out;
    std::ifstream file(machine_dir(machine) + "/.whiteout");
    std::string line;
    while (std::getline(file, line))
        if (!line.empty())
            out.insert(line);
    return out;
}

void write_whiteouts(const std::string &machine, const std::set<std::string> &entries)
{
    const std::string path = machine_dir(machine) + "/.whiteout";
    if (entries.empty())
    {
        std::error_code ec;
        fs::remove(path, ec);
        return;
    }
    std::ofstream file(path, std::ios::trunc);
    for (const auto &e : entries)
        file << e << "\n";
}

// True if `rest` or one of its parent folders was deleted from the image.
bool whited_out(const std::set<std::string> &wo, const std::string &rest)
{
    if (wo.empty() || rest.empty())
        return false;
    std::string p = rest;
    while (true)
    {
        if (wo.count(p))
            return true;
        const size_t slash = p.rfind('/');
        if (slash == std::string::npos)
            return false;
        p = p.substr(0, slash);
    }
}

// The image's copy of a path, or "" if the machine has no image or the path is deleted.
std::string base_path(const Split &s)
{
    if (s.machine.empty())
        return "";
    const std::string image = machine_image(s.machine);
    if (image.empty())
        return "";
    if (s.rest.empty())
        return vfs::image_root(image);
    if (s.rest[0] == '.' && s.rest.find('/') == std::string::npos)
        return ""; // .image / .whiteout are the machine's own bookkeeping
    if (whited_out(read_whiteouts(s.machine), s.rest))
        return "";
    return join(vfs::image_root(image), s.rest);
}

// Brings a deleted path back: un-deletes it, and if the image has a folder there,
// hides the image's contents so the revived folder starts empty.
void revive(const Split &s)
{
    if (s.machine.empty() || s.rest.empty())
        return;
    auto wo = read_whiteouts(s.machine);
    if (!wo.erase(s.rest))
        return;
    const std::string image = machine_image(s.machine);
    const std::string base = join(vfs::image_root(image), s.rest);
    std::error_code ec;
    if (!image.empty() && fs::is_directory(base, ec))
        for (const auto &entry : fs::directory_iterator(base, ec))
            wo.insert(s.rest + "/" + entry.path().filename().string());
    write_whiteouts(s.machine, wo);
}

void add_whiteout(const std::string &machine, const std::string &rest)
{
    auto wo = read_whiteouts(machine);
    wo.insert(rest);
    write_whiteouts(machine, wo);
}

// Copies the merged view of `from` (file or folder) into the plain path `to`.
bool copy_merged(const std::string &from, const std::string &to)
{
    std::error_code ec;
    if (!vfs::is_directory(from))
    {
        fs::copy_file(vfs::read_path(from), to, fs::copy_options::overwrite_existing, ec);
        return !ec;
    }
    fs::create_directories(to, ec);
    for (const auto &e : vfs::list(from))
        if (!copy_merged(from + "/" + e.name, to + "/" + e.name))
            return false;
    return true;
}

} // namespace

namespace vfs {

std::string image_root(const std::string &image)
{
    return "images/" + image;
}

void set_machine_image(const std::string &machine_name, const std::string &image)
{
    fs::create_directories(machine_dir(machine_name));
    std::ofstream(machine_dir(machine_name) + "/.image", std::ios::trunc) << image << "\n";
}

std::string read_path(const std::string &path)
{
    std::error_code ec;
    if (fs::exists(path, ec))
        return path;
    const std::string base = base_path(split(path));
    if (!base.empty() && fs::exists(base, ec))
        return base;
    return path;
}

bool exists(const std::string &path)
{
    std::error_code ec;
    return fs::exists(read_path(path), ec);
}

bool is_directory(const std::string &path)
{
    std::error_code ec;
    return fs::is_directory(read_path(path), ec);
}

std::string write_path(const std::string &path)
{
    std::error_code ec;
    if (fs::exists(path, ec))
        return path;
    const Split s = split(path);
    if (s.machine.empty() || s.rest.empty())
        return path;

    // Make the parent folder real, but only if it exists in the merged view
    // (writing into a missing folder should still fail, like before).
    const std::string parent = fs::path(path).parent_path().generic_string();
    if (!fs::exists(parent, ec) && is_directory(parent))
        fs::create_directories(parent, ec);

    const std::string base = base_path(s);
    if (!base.empty() && fs::is_regular_file(base, ec))
        fs::copy_file(base, path, ec);
    else
        revive(s);
    return path;
}

std::vector<Entry> list(const std::string &dir)
{
    std::map<std::string, Entry> merged;
    const Split s = split(dir);
    std::set<std::string> wo;
    if (!s.machine.empty())
        wo = read_whiteouts(s.machine);

    auto add_own = [&](const std::string &real_dir) {
        std::error_code ec;
        if (real_dir.empty() || !fs::is_directory(real_dir, ec))
            return;
        for (const auto &entry : fs::directory_iterator(real_dir, ec))
        {
            const std::string name = entry.path().filename().string();
            if (s.rest.empty() && !name.empty() && name[0] == '.')
                continue;
            Entry e{name, entry.is_directory(ec), 0};
            if (!e.is_dir)
                e.size = entry.file_size(ec);
            merged[name] = e;
        }
    };

    add_own(dir); // the machine's own entries win
    const std::string base = base_path(s);
    if (!base.empty())
    {
        // Image entries, minus anything the machine deleted.
        std::error_code ec;
        if (fs::is_directory(base, ec))
            for (const auto &entry : fs::directory_iterator(base, ec))
            {
                const std::string name = entry.path().filename().string();
                if (merged.count(name) || whited_out(wo, join(s.rest, name)))
                    continue;
                Entry e{name, entry.is_directory(ec), 0};
                if (!e.is_dir)
                    e.size = entry.file_size(ec);
                merged[name] = e;
            }
    }

    std::vector<Entry> out;
    for (auto &[name, e] : merged)
        out.push_back(e);
    return out;
}

bool create_directories(const std::string &path)
{
    if (is_directory(path))
        return false;
    const Split s = split(path);
    // Revive every deleted folder along the way, top down.
    if (!s.machine.empty() && !s.rest.empty())
    {
        std::string partial;
        std::string rest = s.rest;
        size_t pos = 0;
        while (true)
        {
            size_t slash = rest.find('/', pos);
            partial = rest.substr(0, slash);
            const std::string full = machine_dir(s.machine) + "/" + partial;
            if (!is_directory(full))
                revive({s.machine, partial});
            if (slash == std::string::npos)
                break;
            pos = slash + 1;
        }
    }
    std::error_code ec;
    fs::create_directories(path, ec);
    return !ec;
}

bool remove(const std::string &path)
{
    if (!exists(path))
        return false;
    const Split s = split(path);
    const std::string base = base_path(s);
    std::error_code ec;
    fs::remove_all(path, ec);
    if (!base.empty() && fs::exists(base, ec) && !s.rest.empty())
        add_whiteout(s.machine, s.rest);
    return true;
}

bool rename(const std::string &from, const std::string &to)
{
    if (!exists(from))
        return false;
    std::error_code ec;
    const Split s = split(from);
    const std::string base = base_path(s);
    const bool from_image = !base.empty() && fs::exists(base, ec);

    write_path(to); // revives `to` and creates its parent if needed
    fs::remove_all(to, ec);

    if (!from_image)
    {
        fs::rename(from, to, ec);
        return !ec;
    }
    // Part of it lives in the image: copy the merged view, then delete the source.
    if (!copy_merged(from, to))
        return false;
    remove(from);
    return true;
}

} // namespace vfs
