#pragma once

#include <cstdint>
#include <string>
#include <vector>

// Copy-on-write file layer for machines.
//
// A machine made from a base image keeps only the files that differ from it:
//   images/<image>/...          shared files, rebuilt from code on every start
//   devices/<name>/.image       which image the machine uses (e.g. "win11")
//   devices/<name>/.whiteout    files/folders deleted from the image, one per line
//   devices/<name>/...          the machine's own files (they win over the image)
// Machines without a .image file are plain folders, exactly as before.
//
// Every function takes the usual "devices/<name>/<path>" string.
namespace vfs {

// Where to read `path` from: the machine's own copy, else the image's copy.
std::string read_path(const std::string &path);

// Makes `path` the machine's own file (copying the image's version first, so
// appends keep the old content) and returns it. Use before opening for writing.
std::string write_path(const std::string &path);

bool exists(const std::string &path);
bool is_directory(const std::string &path);

struct Entry {
    std::string name;
    bool is_dir;
    std::uintmax_t size;
};
// Merged listing of a folder (machine + image, minus deleted entries), sorted by name.
std::vector<Entry> list(const std::string &dir);

// Like fs::create_directories. Returns false if the folder already existed.
bool create_directories(const std::string &path);

// Deletes a file or folder (recursively). Returns false if it didn't exist.
bool remove(const std::string &path);

// Moves/renames a file or folder. Returns false on failure.
bool rename(const std::string &from, const std::string &to);

// Image setup.
std::string image_root(const std::string &image);
void set_machine_image(const std::string &machine_name, const std::string &image);

} // namespace vfs
