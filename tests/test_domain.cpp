#include "test.h"
#include "../domain/domain_commands.h"

TEST(domain_name_validation)
{
    CHECK(is_valid_domain_name("lab.local"));
    CHECK(is_valid_domain_name("afb-1.example.mil"));
    CHECK(!is_valid_domain_name(""));
    CHECK(!is_valid_domain_name(".lab"));
    CHECK(!is_valid_domain_name("lab."));
    CHECK(!is_valid_domain_name("lab..local"));
    CHECK(!is_valid_domain_name("lab_local"));
    CHECK(!is_valid_domain_name("lab local"));
}

TEST(unknown_machine_is_workgroup)
{
    CHECK_EQ(machine_role("nobody"), "workgroup");
    CHECK_EQ(machine_domain("nobody"), "");
    CHECK_EQ(find_dc_for_domain("lab.local"), "");
}
