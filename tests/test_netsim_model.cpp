#include "test.h"
#include "../netsim/model.h"

using namespace netsim;

TEST(ip_parse_and_print_round_trip)
{
    uint32_t ip = 0;
    REQUIRE(parse_ip("10.20.30.40", ip));
    CHECK_EQ(ip, 0x0A141E28u);
    CHECK_EQ(ip_str(ip), "10.20.30.40");
    REQUIRE(parse_ip("0.0.0.0", ip));
    CHECK_EQ(ip, 0u);
    REQUIRE(parse_ip("255.255.255.255", ip));
    CHECK_EQ(ip, 0xFFFFFFFFu);
}

TEST(ip_parse_rejects_bad_input)
{
    uint32_t ip = 7;
    for (const char *bad : {"", "10.0.0", "10.0.0.256", "10.0.0.1.", "10.0.0.1 ", "a.b.c.d", "1..2.3", "1000.1.1.1",
                            "10.0.0.-1"})
    {
        if (parse_ip(bad, ip))
            test::fail(__FILE__, __LINE__, std::string("parse_ip accepted \"") + bad + "\"");
    }
    CHECK_EQ(ip, 7u); // untouched on failure
}

TEST(mask_prefix_conversions)
{
    CHECK_EQ(prefix_to_mask(0), 0u);
    CHECK_EQ(prefix_to_mask(8), 0xFF000000u);
    CHECK_EQ(prefix_to_mask(24), 0xFFFFFF00u);
    CHECK_EQ(prefix_to_mask(32), 0xFFFFFFFFu);
    CHECK_EQ(mask_to_prefix(0xFFFFFF00u), 24);
    CHECK_EQ(mask_to_prefix(0xFFFFFFFCu), 30);
    CHECK_EQ(mask_to_prefix(0u), 0);
    CHECK_EQ(mask_to_prefix(0xFF00FF00u), -1); // not contiguous
    for (int p = 0; p <= 32; ++p)
        CHECK_EQ(mask_to_prefix(prefix_to_mask(p)), p);
}

TEST(string_helpers)
{
    CHECK_EQ(lower("GigabitEthernet1/0/1"), "gigabitethernet1/0/1");
    const auto w = split_words("  show   ip  route ");
    REQUIRE(w.size() == 3u);
    CHECK_EQ(w[0], "show");
    CHECK_EQ(w[2], "route");
    CHECK(split_words("   ").empty());
    CHECK_EQ(win_mac("aabb.ccdd.eeff"), "aa-bb-cc-dd-ee-ff");
}

TEST(interface_names_are_canonicalized)
{
    CHECK_EQ(canonical_if("gi1/0/1"), "GigabitEthernet1/0/1");
    CHECK_EQ(canonical_if("GigabitEthernet1/0/1"), "GigabitEthernet1/0/1");
    CHECK_EQ(canonical_if("g 1/0/1"), "GigabitEthernet1/0/1");
    CHECK_EQ(canonical_if("vlan 10"), "Vlan10");
    CHECK_EQ(canonical_if("te1/1/1"), "TenGigabitEthernet1/1/1");
    CHECK_EQ(canonical_if("gi0/0/0.10"), "GigabitEthernet0/0/0.10");
    CHECK_EQ(canonical_if("not an interface"), "");
    CHECK_EQ(short_if("GigabitEthernet1/0/1"), "Gi1/0/1");
    CHECK_EQ(short_if("Vlan10"), "Vl10");
}

TEST(port_match_operators)
{
    PortMatch any;
    CHECK(any.matches(1));
    CHECK_EQ(any.str(), "");

    PortMatch eq{"eq", 445, 0};
    CHECK(eq.matches(445));
    CHECK(!eq.matches(446));
    CHECK_EQ(eq.str(), " eq 445");

    PortMatch neq{"neq", 80, 0};
    CHECK(!neq.matches(80));
    CHECK(neq.matches(81));
    CHECK_EQ(neq.str(), " neq www"); // well-known ports print by name, like IOS

    PortMatch lt{"lt", 1024, 0}, gt{"gt", 1024, 0};
    CHECK(lt.matches(1023) && !lt.matches(1024));
    CHECK(gt.matches(1025) && !gt.matches(1024));

    PortMatch range{"range", 20, 21};
    CHECK(range.matches(20) && range.matches(21) && !range.matches(22));
    CHECK_EQ(range.str(), " range ftp-data ftp");
}

TEST(acl_entry_text)
{
    AclEntry e;
    e.permit = false;
    e.proto = "tcp";
    uint32_t host = 0;
    REQUIRE(parse_ip("10.0.20.5", host));
    e.dst = host;
    e.dst_wc = 0;
    e.dport = {"eq", 445, 0};
    e.log = true;
    CHECK_EQ(e.text(), "deny tcp any host 10.0.20.5 eq 445 log");

    AclEntry std_entry; // standard ACL: no protocol
    REQUIRE(parse_ip("10.0.10.0", std_entry.src));
    std_entry.src_wc = 0x000000FFu;
    CHECK_EQ(std_entry.text(), "permit 10.0.10.0 0.0.0.255");
    CHECK_EQ(std_entry.show_text(), "permit 10.0.10.0, wildcard bits 0.0.0.255");

    AclEntry remark;
    remark.remark = true;
    remark.remark_text = "block smb";
    CHECK_EQ(remark.text(), "remark block smb");
}

TEST(acl_next_sequence_number)
{
    Acl acl;
    CHECK_EQ(acl.next_seq(), 10);
    AclEntry e;
    e.seq = 10;
    acl.entries.push_back(e);
    e.seq = 25;
    acl.entries.push_back(e);
    CHECK_EQ(acl.next_seq(), 30);
}

TEST(interface_carries_vlans)
{
    Interface access;
    access.switchport = true;
    access.access_vlan = 10;
    CHECK(access.carries(10));
    CHECK(!access.carries(20));

    Interface trunk;
    trunk.switchport = true;
    trunk.trunk = true;
    CHECK(trunk.carries(999)); // allowed all by default
    trunk.allowed_all = false;
    trunk.allowed = {10, 20};
    CHECK(trunk.carries(20));
    CHECK(!trunk.carries(30));

    Interface routed; // not a switchport
    CHECK(!routed.carries(1));
}

TEST(models_and_new_devices)
{
    REQUIRE(find_model("C9300-24T") != nullptr);
    CHECK(find_model("no-such-model") == nullptr);

    Device sw = make_device("sw01", "switch", "C9300-24T");
    CHECK(!sw.is_router());
    CHECK(!sw.routes_packets());
    REQUIRE(sw.find_if("GigabitEthernet1/0/1") != nullptr);
    CHECK(sw.find_if("GigabitEthernet1/0/1")->switchport);
    CHECK(sw.vlans.count(1) == 1u);

    const Model *rm = find_model("C8300-1N1S-6T");
    REQUIRE(rm != nullptr);
    REQUIRE(!rm->ports.empty());
    Device r = make_device("r1", "router", "C8300-1N1S-6T");
    CHECK(r.is_router());
    CHECK(r.routes_packets());
    const Interface *first = r.find_if(rm->ports.front());
    REQUIRE(first != nullptr);
    CHECK(first->shutdown); // router ports start shut down
    CHECK(!first->switchport);
}
