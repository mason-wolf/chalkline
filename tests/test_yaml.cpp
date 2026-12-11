#include "test.h"
#include "../topo/yaml.h"

#include <stdexcept>

TEST(yaml_block_map_keeps_file_order)
{
    const yaml::Node n = yaml::parse("name: lab\ndomain: lab.local\nsize: 3\n");
    REQUIRE(n.kind == yaml::Node::Map);
    REQUIRE(n.items.size() == 3u);
    CHECK_EQ(n.items[0].first, "name");
    CHECK_EQ(n.items[1].first, "domain");
    CHECK_EQ(n.items[2].first, "size");
    REQUIRE(n.get("domain") != nullptr);
    CHECK_EQ(n.get("domain")->text, "lab.local");
    CHECK(n.get("missing") == nullptr);
}

TEST(yaml_nested_maps_and_lists)
{
    const yaml::Node n = yaml::parse(
        "routers:\n"
        "  r1:\n"
        "    model: C8300\n"
        "    routes:\n"
        "      - 10.0.0.0/8 10.255.0.2\n"
        "      - 0.0.0.0/0 10.255.0.1\n");
    const yaml::Node *r1 = n.get("routers") ? n.get("routers")->get("r1") : nullptr;
    REQUIRE(r1 != nullptr);
    CHECK_EQ(r1->get("model")->text, "C8300");
    const yaml::Node *routes = r1->get("routes");
    REQUIRE(routes != nullptr);
    REQUIRE(routes->kind == yaml::Node::List);
    REQUIRE(routes->list.size() == 2u);
    CHECK_EQ(routes->list[0].text, "10.0.0.0/8 10.255.0.2");
    CHECK_EQ(routes->list[1].text, "0.0.0.0/0 10.255.0.1");
}

TEST(yaml_list_of_maps)
{
    const yaml::Node n = yaml::parse(
        "links:\n"
        "  - a: sw01\n"
        "    b: r1\n"
        "  - a: sw02\n"
        "    b: r1\n");
    const yaml::Node *links = n.get("links");
    REQUIRE(links != nullptr);
    REQUIRE(links->list.size() == 2u);
    CHECK_EQ(links->list[0].get("a")->text, "sw01");
    CHECK_EQ(links->list[0].get("b")->text, "r1");
    CHECK_EQ(links->list[1].get("a")->text, "sw02");
}

TEST(yaml_flow_collections)
{
    const yaml::Node n = yaml::parse("vlan: {name: USERS, subnet: 10.0.10.0/24}\nports: [gi1/0/1, gi1/0/2]\n");
    const yaml::Node *v = n.get("vlan");
    REQUIRE(v != nullptr);
    REQUIRE(v->kind == yaml::Node::Map);
    CHECK_EQ(v->get("name")->text, "USERS");
    CHECK_EQ(v->get("subnet")->text, "10.0.10.0/24");
    const yaml::Node *p = n.get("ports");
    REQUIRE(p != nullptr);
    REQUIRE(p->kind == yaml::Node::List);
    REQUIRE(p->list.size() == 2u);
    CHECK_EQ(p->list[1].text, "gi1/0/2");
}

TEST(yaml_quotes_and_comments)
{
    const yaml::Node n = yaml::parse(
        "# a comment line\n"
        "a: \"has # hash\"   # trailing comment\n"
        "b: 'single'\n"
        "c: plain # comment\n");
    CHECK_EQ(n.get("a")->text, "has # hash");
    CHECK_EQ(n.get("b")->text, "single");
    CHECK_EQ(n.get("c")->text, "plain");
}

TEST(yaml_block_text_keeps_lines)
{
    const yaml::Node n = yaml::parse(
        "config: |\n"
        "  interface gi0/0/1\n"
        "   ip access-group X in\n"
        "next: 1\n");
    const yaml::Node *c = n.get("config");
    REQUIRE(c != nullptr);
    CHECK_HAS(c->text, "interface gi0/0/1\n");
    CHECK_HAS(c->text, " ip access-group X in");
    CHECK_EQ(n.get("next")->text, "1");
}

TEST(yaml_empty_value_is_null)
{
    const yaml::Node n = yaml::parse("a:\nb: 1\n");
    REQUIRE(n.get("a") != nullptr);
    CHECK(n.get("a")->kind == yaml::Node::Null);
}

TEST(yaml_records_line_numbers)
{
    const yaml::Node n = yaml::parse("a: 1\n\nb: 2\n");
    CHECK_EQ(n.get("b")->line, 3);
}

TEST(yaml_syntax_error_names_the_line)
{
    bool threw = false;
    try
    {
        yaml::parse("a: 1\nb: [unclosed\n");
    }
    catch (const std::runtime_error &e)
    {
        threw = true;
        CHECK_HAS(std::string(e.what()), "line ");
    }
    CHECK(threw);
}
