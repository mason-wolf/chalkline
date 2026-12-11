#include "yaml.h"

#include <sstream>
#include <stdexcept>

namespace yaml {

const Node *Node::get(const std::string &key) const
{
    for (const auto &[k, v] : items)
        if (k == key)
            return &v;
    return nullptr;
}

namespace {

std::string trim(const std::string &s)
{
    const size_t a = s.find_first_not_of(" \t\r");
    if (a == std::string::npos)
        return "";
    return s.substr(a, s.find_last_not_of(" \t\r") - a + 1);
}

// Removes a " # comment" that is not inside quotes.
std::string strip_comment(const std::string &s)
{
    char quote = 0;
    for (size_t i = 0; i < s.size(); ++i)
    {
        if (quote)
        {
            if (s[i] == quote)
                quote = 0;
        }
        else if (s[i] == '"' || s[i] == '\'')
            quote = s[i];
        else if (s[i] == '#' && (i == 0 || s[i - 1] == ' ' || s[i - 1] == '\t'))
            return s.substr(0, i);
    }
    return s;
}

// Position of the ':' that ends a map key ("key: v" or "key:"), npos if none.
size_t key_colon(const std::string &s)
{
    if (s.empty() || s[0] == '"' || s[0] == '\'' || s[0] == '[' || s[0] == '{')
    {
        if (s.empty() || (s[0] != '"' && s[0] != '\''))
            return std::string::npos;
        const size_t end = s.find(s[0], 1);
        if (end == std::string::npos || end + 1 >= s.size() || s[end + 1] != ':')
            return std::string::npos;
        return end + 1;
    }
    for (size_t i = 0; i < s.size(); ++i)
        if (s[i] == ':' && (i + 1 == s.size() || s[i + 1] == ' '))
            return i;
    return std::string::npos;
}

std::string unquote(const std::string &s)
{
    if (s.size() >= 2 && (s[0] == '"' || s[0] == '\'') && s.back() == s[0])
        return s.substr(1, s.size() - 2);
    return s;
}

// Splits "a, b, {c: d}" on top-level commas.
std::vector<std::string> split_flow(const std::string &s)
{
    std::vector<std::string> out;
    int depth = 0;
    char quote = 0;
    std::string cur;
    for (char c : s)
    {
        if (quote)
        {
            if (c == quote)
                quote = 0;
        }
        else if (c == '"' || c == '\'')
            quote = c;
        else if (c == '[' || c == '{')
            ++depth;
        else if (c == ']' || c == '}')
            --depth;
        else if (c == ',' && depth == 0)
        {
            out.push_back(trim(cur));
            cur.clear();
            continue;
        }
        cur += c;
    }
    if (!trim(cur).empty())
        out.push_back(trim(cur));
    return out;
}

Node value(const std::string &raw, int line)
{
    Node n;
    n.line = line;
    const std::string s = trim(raw);
    if (s.empty() || s == "~" || s == "null")
        return n;
    if (s[0] == '[' || s[0] == '{')
    {
        const char close = s[0] == '[' ? ']' : '}';
        if (s.back() != close)
            throw std::runtime_error("line " + std::to_string(line) + ": missing '" + close + "'");
        const auto parts = split_flow(s.substr(1, s.size() - 2));
        if (s[0] == '[')
        {
            n.kind = Node::List;
            for (const auto &p : parts)
                n.list.push_back(value(p, line));
        }
        else
        {
            n.kind = Node::Map;
            for (const auto &p : parts)
            {
                const size_t c = key_colon(p);
                if (c == std::string::npos)
                    throw std::runtime_error("line " + std::to_string(line) + ": expected 'key: value' in '" + p + "'");
                n.items.push_back({unquote(trim(p.substr(0, c))), value(p.substr(c + 1), line)});
            }
        }
        return n;
    }
    n.kind = Node::Scalar;
    n.text = unquote(s);
    return n;
}

class Parser
{
public:
    explicit Parser(const std::string &text)
    {
        std::istringstream in(text);
        std::string l;
        while (std::getline(in, l))
        {
            if (!l.empty() && l.back() == '\r')
                l.pop_back();
            const size_t text_start = l.find_first_not_of(" \t");
            if (text_start != std::string::npos && l.substr(0, text_start).find('\t') != std::string::npos)
                throw std::runtime_error("line " + std::to_string(lines.size() + 1) + ": use spaces, not tabs, to indent");
            lines.push_back(l);
        }
    }

    Node document()
    {
        int ind;
        if (!next(ind))
            return Node{};
        Node n = block(ind);
        if (next(ind))
            throw err("unexpected indentation");
        return n;
    }

private:
    std::vector<std::string> lines;
    size_t pos = 0;

    std::runtime_error err(const std::string &what) const
    {
        return std::runtime_error("line " + std::to_string(pos + 1) + ": " + what);
    }

    // Moves to the next line with content; returns its indent.
    bool next(int &indent)
    {
        while (pos < lines.size())
        {
            const std::string t = trim(strip_comment(lines[pos]));
            if (!t.empty() && t != "---")
            {
                indent = static_cast<int>(lines[pos].find_first_not_of(' '));
                return true;
            }
            ++pos;
        }
        return false;
    }

    std::string content() const { return trim(strip_comment(lines[pos])); }

    static bool is_item(const std::string &t) { return t == "-" || t.rfind("- ", 0) == 0; }

    Node block(int indent)
    {
        int ind;
        next(ind);
        return is_item(content()) ? list(indent) : map(indent);
    }

    Node list(int indent)
    {
        Node n;
        n.kind = Node::List;
        n.line = static_cast<int>(pos + 1);
        int ind;
        while (next(ind) && ind == indent && is_item(content()))
        {
            const std::string rest = trim(content().substr(1));
            if (rest.empty())
            {
                ++pos;
                int child;
                if (next(child) && child > indent)
                    n.list.push_back(block(child));
                else
                    n.list.push_back(Node{});
            }
            else if (key_colon(rest) != std::string::npos)
            {
                // "- key: v": the item is a map that starts on this line.
                const int col = indent + 1 + static_cast<int>(lines[pos].substr(indent + 1).find_first_not_of(' '));
                lines[pos] = std::string(col, ' ') + lines[pos].substr(col);
                n.list.push_back(map(col));
            }
            else
            {
                n.list.push_back(value(rest, static_cast<int>(pos + 1)));
                ++pos;
            }
        }
        if (next(ind) && ind > indent)
            throw err("unexpected indentation");
        return n;
    }

    Node map(int indent)
    {
        Node n;
        n.kind = Node::Map;
        n.line = static_cast<int>(pos + 1);
        int ind;
        while (next(ind) && ind == indent)
        {
            const std::string t = content();
            if (is_item(t))
                throw err("a list item here needs a key above it");
            const size_t c = key_colon(t);
            if (c == std::string::npos)
                throw err("expected 'key: value', got '" + t + "'");
            const std::string key = unquote(trim(t.substr(0, c)));
            const std::string rest = trim(t.substr(c + 1));
            const int line = static_cast<int>(pos + 1);
            if (n.get(key))
                throw err("duplicate key '" + key + "'");
            if (rest == "|" || rest == "|-" || rest == ">")
            {
                n.items.push_back({key, text_block(indent, line)});
                continue;
            }
            ++pos;
            if (!rest.empty())
            {
                n.items.push_back({key, value(rest, line)});
                continue;
            }
            int child;
            if (next(child) && (child > indent || (child == indent && is_item(content()))))
                n.items.push_back({key, child > indent ? block(child) : list(child)});
            else
            {
                Node empty;
                empty.line = line;
                n.items.push_back({key, empty});
            }
        }
        if (next(ind) && ind > indent)
            throw err("unexpected indentation");
        return n;
    }

    // "key: |" followed by more-indented raw lines (comments kept, as they may be config).
    Node text_block(int indent, int line)
    {
        ++pos;
        std::vector<std::string> raw;
        int common = -1;
        while (pos < lines.size())
        {
            const std::string &l = lines[pos];
            if (trim(l).empty())
            {
                raw.push_back("");
                ++pos;
                continue;
            }
            const int ind = static_cast<int>(l.find_first_not_of(' '));
            if (ind <= indent)
                break;
            if (common < 0 || ind < common)
                common = ind;
            raw.push_back(l);
            ++pos;
        }
        while (!raw.empty() && raw.back().empty())
            raw.pop_back();
        Node n;
        n.kind = Node::Scalar;
        n.line = line;
        for (const auto &l : raw)
            n.text += (l.empty() ? "" : l.substr(common)) + "\n";
        return n;
    }
};

} // namespace

Node parse(const std::string &text)
{
    return Parser(text).document();
}

} // namespace yaml
