"""Property-level protection of sensitive RAN fields (design spec 4.3, SR-09, API3:2023).

Precise coordinates and full serial numbers are shown only to roles holding
`sites:read_sensitive` (RAN Engineer). Other roles see a generalised or masked
value. Masking happens on the server before any response is built.
"""
from app.permissions import INTERN, is_allowed

SENSITIVE_FIELDS = {("sites", "latitude"), ("sites", "longitude"), ("equipment", "serial_number"),
                    ("sites", "access_info"), ("sites", "landlord_name"), ("sites", "landlord_phone")}
# Shown only as "filled in": how to get into a site, and who owns it (personal data, PDPL)
PRESENCE_ONLY = {("sites", "access_info"), ("sites", "landlord_name")}


def is_sensitive(table: str, field: str) -> bool:
    return (table, field) in SENSITIVE_FIELDS


def can_see_sensitive(role: str) -> bool:
    return is_allowed(role, "sites:read_sensitive")


def generalise(table: str, field: str, value):
    """The masked form of a sensitive value: what roles without sites:read_sensitive see, and
    what every export contains, whatever the role (a file leaves the system's control)."""
    if value is None or not is_sensitive(table, field):
        return value
    if str(value).strip() == "":
        return value                                     # an empty value stays visibly empty (a data gap)
    if (table, field) in PRESENCE_ONLY:
        return "(provided)"
    if field in ("latitude", "longitude"):
        try:
            return f"{float(value):.2f}"                 # about 1 km: enough to locate a region, not a mast
        except ValueError:
            return "(hidden)"
    text = str(value)
    return "****" + text[-4:] if len(text) > 4 else "****"


def mask(table: str, field: str, value, role: str):
    """Return the value as this role may see it."""
    if value is None or not is_sensitive(table, field) or can_see_sensitive(role):
        return value
    if role == INTERN and field not in ("latitude", "longitude"):
        return "(hidden)"
    return generalise(table, field, value)
