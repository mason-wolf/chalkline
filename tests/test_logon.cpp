#include "test.h"
#include "../events/logon_events.h"

TEST(split_account_forms)
{
    std::string domain, user;
    split_account("LAB\\bob", "ws01", domain, user);
    CHECK_EQ(domain, "LAB");
    CHECK_EQ(user, "bob");

    split_account("bob@lab.local", "ws01", domain, user);
    CHECK_EQ(domain, "LAB");
    CHECK_EQ(user, "bob");

    split_account("bob", "ws01", domain, user); // bare user = local account
    CHECK_EQ(domain, "WS01");
    CHECK_EQ(user, "bob");

    split_account(".\\bob", "ws01", domain, user); // ".\" also means local
    CHECK_EQ(domain, "WS01");
    CHECK_EQ(user, "bob");
}

TEST(default_password_until_changed)
{
    CHECK_EQ(account_password("ws01", "bob"), std::string(DEFAULT_PASSWORD));
}
