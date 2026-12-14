"""Physical join-operator identification from DuckDB query plans."""

def candidate_operators(nodes, asof):
    found = []
    for node in nodes:
        extra = node.get("extra_info", {})
        conditions = str(extra.get("Conditions", ""))
        matched = ("lower_s" in conditions if asof else
                   all(key in conditions for key in ("lo", "hi", "t", "<", ">")))
        if matched:
            found.append(node["name"].strip())
        found.extend(candidate_operators(node.get("children", []), asof))
    return found
