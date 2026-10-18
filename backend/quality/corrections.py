"""Apply approved corrections on top of a raw dataset (FR-04, FR-05).

The raw data from staging is never changed. Instead, approved corrections are
laid over a COPY of it, in the order they were approved:

* update  - set one field of one record to a new value;
* exclude - leave a record out (for example the second copy of a duplicate site);
* rename  - give a site a new ID; sectors, equipment and transmission links that
            point to the old ID are updated in the same step, so nothing is orphaned.

The result can be validated again to show what is left ("after" figures).
"""
import copy

from quality.engine import PRIMARY_KEY

# Child records that point to a site, updated when a site is renamed
SITE_CHILDREN = (("sectors", "site_id"), ("equipment", "site_id"), ("transmission", "site_id"))


def apply_corrections(tables: dict, corrections: list) -> tuple:
    """Return (corrected copy of the tables, number of corrections that found their record).

    `corrections` is a list of dicts with table_name, record_id, action, field, proposed_value.
    """
    corrected = copy.deepcopy(tables)
    applied = 0
    for c in corrections:
        table, key = c["table_name"], PRIMARY_KEY[c["table_name"]]
        rows = corrected.get(table, [])
        matches = [row for row in rows if row.get(key) == c["record_id"]]
        if not matches:
            continue                                      # the record was renamed or excluded earlier
        if c["action"] == "update":
            for row in matches:
                row[c["field"]] = c["proposed_value"]
        elif c["action"] == "exclude":
            # Remove one copy only: for a duplicate ID the other copy stays
            rows.remove(matches[-1])
        elif c["action"] == "rename":
            old, new = c["record_id"], c["proposed_value"]
            for row in matches:
                row[key] = new
            if table == "sites":
                for child_table, fk in SITE_CHILDREN:
                    for child in corrected.get(child_table, []):
                        if child.get(fk) == old:
                            child[fk] = new
        applied += 1
    return corrected, applied
