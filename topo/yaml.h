#pragma once

// A small YAML reader for topology files: block maps and lists, "- key: v"
// list items, [a, b] and {k: v} flow collections, quoted strings, # comments
// and "|" block text. Anchors, tags and multi-document files are not supported.

#include <string>
#include <utility>
#include <vector>

namespace yaml {

struct Node
{
    enum Kind { Null, Scalar, Map, List } kind = Null;
    std::string text;                                // Scalar
    std::vector<std::pair<std::string, Node>> items; // Map, in file order
    std::vector<Node> list;                          // List
    int line = 0;

    const Node *get(const std::string &key) const; // Map lookup, nullptr if absent
};

// Throws std::runtime_error("line N: ...") on a syntax error.
Node parse(const std::string &text);

} // namespace yaml
