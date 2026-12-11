#include "test.h"
#include "../fs/vfs.h"

#include <filesystem>
#include <fstream>

namespace fs = std::filesystem;

namespace {

void write(const std::string &path, const std::string &text)
{
    fs::create_directories(fs::path(path).parent_path());
    std::ofstream(path, std::ios::trunc) << text;
}

// images/base has hosts + Windows/ with two files; machine m1 uses it.
void setup_image()
{
    write("images/base/hosts", "127.0.0.1 localhost\n");
    write("images/base/Windows/a.txt", "a");
    write("images/base/Windows/b.txt", "bb");
    vfs::set_machine_image("m1", "base");
}

std::vector<std::string> names(const std::vector<vfs::Entry> &entries)
{
    std::vector<std::string> out;
    for (const auto &e : entries)
        out.push_back(e.name);
    return out;
}

} // namespace

TEST(vfs_reads_fall_through_to_the_image)
{
    setup_image();
    CHECK(vfs::exists("devices/m1/hosts"));
    CHECK_EQ(vfs::read_path("devices/m1/hosts"), "images/base/hosts");
    CHECK(vfs::is_directory("devices/m1/Windows"));
    CHECK(!vfs::exists("devices/m1/nope.txt"));
    CHECK(!fs::exists("devices/m1/hosts")); // nothing copied just by reading
}

TEST(vfs_write_copies_the_image_file_first)
{
    setup_image();
    const std::string p = vfs::write_path("devices/m1/hosts");
    CHECK_EQ(p, "devices/m1/hosts");
    CHECK_EQ(test::read_file(p), "127.0.0.1 localhost\n"); // so appends keep old content
    std::ofstream(p, std::ios::app) << "10.0.0.5 dc01\n";
    CHECK_EQ(test::read_file(vfs::read_path("devices/m1/hosts")), "127.0.0.1 localhost\n10.0.0.5 dc01\n");
    CHECK_EQ(test::read_file("images/base/hosts"), "127.0.0.1 localhost\n"); // image untouched
}

TEST(vfs_list_merges_machine_and_image)
{
    setup_image();
    write("devices/m1/Windows/c.txt", "ccc");
    const auto entries = vfs::list("devices/m1/Windows");
    CHECK_EQ(names(entries), (std::vector<std::string>{"a.txt", "b.txt", "c.txt"}));
    CHECK_EQ(entries[1].size, 2u);
    CHECK(!entries[0].is_dir);
}

TEST(vfs_list_hides_bookkeeping_files)
{
    setup_image();
    for (const auto &e : vfs::list("devices/m1"))
        CHECK(e.name != ".image" && e.name != ".whiteout");
}

TEST(vfs_remove_image_file_uses_whiteout)
{
    setup_image();
    CHECK(vfs::remove("devices/m1/Windows/a.txt"));
    CHECK(!vfs::exists("devices/m1/Windows/a.txt"));
    CHECK(fs::exists("images/base/Windows/a.txt")); // the shared image keeps it
    CHECK_EQ(names(vfs::list("devices/m1/Windows")), std::vector<std::string>{"b.txt"});
    CHECK(!vfs::remove("devices/m1/Windows/a.txt")); // already gone
}

TEST(vfs_removed_folder_hides_its_children)
{
    setup_image();
    CHECK(vfs::remove("devices/m1/Windows"));
    CHECK(!vfs::exists("devices/m1/Windows"));
    CHECK(!vfs::exists("devices/m1/Windows/b.txt"));
}

TEST(vfs_recreated_folder_starts_empty)
{
    setup_image();
    REQUIRE(vfs::remove("devices/m1/Windows"));
    CHECK(vfs::create_directories("devices/m1/Windows"));
    CHECK(vfs::is_directory("devices/m1/Windows"));
    CHECK(vfs::list("devices/m1/Windows").empty());
}

TEST(vfs_create_directories_reports_existing)
{
    setup_image();
    CHECK(!vfs::create_directories("devices/m1/Windows")); // exists in the image
    CHECK(vfs::create_directories("devices/m1/Users/bob"));
    CHECK(vfs::is_directory("devices/m1/Users/bob"));
}

TEST(vfs_rename_image_folder_copies_merged_view)
{
    setup_image();
    write("devices/m1/Windows/c.txt", "ccc");
    CHECK(vfs::rename("devices/m1/Windows", "devices/m1/Old"));
    CHECK(!vfs::exists("devices/m1/Windows"));
    CHECK_EQ(names(vfs::list("devices/m1/Old")), (std::vector<std::string>{"a.txt", "b.txt", "c.txt"}));
    CHECK_EQ(test::read_file(vfs::read_path("devices/m1/Old/b.txt")), "bb");
}

TEST(vfs_rename_missing_fails)
{
    setup_image();
    CHECK(!vfs::rename("devices/m1/nope", "devices/m1/other"));
}

TEST(vfs_machines_without_image_are_plain_folders)
{
    write("devices/plain/file.txt", "x");
    CHECK_EQ(vfs::read_path("devices/plain/file.txt"), "devices/plain/file.txt");
    CHECK_EQ(names(vfs::list("devices/plain")), std::vector<std::string>{"file.txt"});
    CHECK(vfs::remove("devices/plain/file.txt"));
    CHECK(!fs::exists("devices/plain/file.txt"));
    CHECK(!fs::exists("devices/plain/.whiteout"));
}
