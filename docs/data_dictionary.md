# Synthetic RAN Data Dictionary (draft v0.1)

**Status:** draft for review by the industry mentor (Mohammed Shehzad).
**Purpose:** defines the structure of the synthetic dataset used by the project.
All values are invented. No real Batelco records, identifiers or locations are used.

Legend: **M** = mandatory field · **S** = sensitive field (encrypted / masked in the system) · **FK** = link to another table

---

## 1. Site
A physical location hosting radio equipment.

| Field | Type | M | S | Allowed values / format | Notes |
|---|---|---|---|---|---|
| site_id | text | M | | `BH-<REGION>-<NNNN>` e.g. `BH-CAP-0147` | Unique key |
| site_name | text | M | | Free text | Duplicates may hide behind different names |
| region | text | M | | Capital, Muharraq, Northern, Southern | Bahrain's four governorates |
| latitude | decimal | M | S | Within Bahrain bounding box | Invented; not tied to real sites |
| longitude | decimal | M | S | Within Bahrain bounding box | Invented; not tied to real sites |
| site_type | text | M | | Macro, Micro, Indoor, Small Cell | |
| status | text | M | | Planned, Active, Decommissioned | |
| num_sectors | integer | M | | 1–4 | Must match sectors actually linked |
| on_air_date | date | | | YYYY-MM-DD | Empty if Planned |
| last_updated | date | M | | YYYY-MM-DD | Used for staleness checks |

## 2. Sector
A directional coverage area of a site.

| Field | Type | M | S | Allowed values / format | Notes |
|---|---|---|---|---|---|
| sector_id | text | M | | `<site_id>-S<n>` e.g. `BH-CAP-0147-S1` | Unique key |
| site_id | text | M | | FK → Site | Must exist |
| sector_number | integer | M | | 1–4 | |
| azimuth | integer | M | | 0–359 degrees | Antenna direction |

## 3. Cell
A logical radio cell for one technology within a sector.

| Field | Type | M | S | Allowed values / format | Notes |
|---|---|---|---|---|---|
| cell_id | text | M | | `<sector_id>-<TECH>-<BAND>` e.g. `BH-CAP-0147-S1-4G-1800` | Unique key |
| sector_id | text | M | | FK → Sector | Must exist |
| technology | text | M | | 2G, 3G, 4G, 5G | |
| band | text | M | | 2G: 900/1800 · 3G: 2100 · 4G: 800/1800/2600 · 5G: 3500 | Illustrative list, to be confirmed |
| controller_id | text | | | FK → Controller | **Required** for 2G (BSC) and 3G (RNC); **must be empty** for 4G/5G |
| status | text | M | | Active, Locked, Decommissioned | |

## 4. Equipment
Radio and baseband hardware installed at a site.

| Field | Type | M | S | Allowed values / format | Notes |
|---|---|---|---|---|---|
| equipment_id | text | M | | `EQ-<NNNNNN>` | Unique key |
| site_id | text | M | | FK → Site | Must exist |
| equipment_type | text | M | | Baseband, Radio Unit, Antenna | |
| vendor | text | M | | Vendor A, Vendor B, Vendor C | Generic names on purpose |
| model | text | M | | Invented model codes | |
| serial_number | text | M | S | Invented | Treated as sensitive |
| supported_technologies | text | M | | Combination of 2G/3G/4G/5G | Must cover the site's cell technologies |
| status | text | M | | Active, Spare, Decommissioned | |

## 5. Controller
Radio controller for legacy technologies.

| Field | Type | M | S | Allowed values / format | Notes |
|---|---|---|---|---|---|
| controller_id | text | M | | `BSC-<NN>` or `RNC-<NN>` | Unique key |
| controller_type | text | M | | BSC (for 2G), RNC (for 3G) | |
| region | text | M | | Capital, Muharraq, Northern, Southern | |
| status | text | M | | Active, Decommissioned | |

## 6. Transmission
Backhaul links connecting a site to the network.

| Field | Type | M | S | Allowed values / format | Notes |
|---|---|---|---|---|---|
| link_id | text | M | | `TX-<NNNNN>` | Unique key |
| site_id | text | M | | FK → Site | A-end of the link |
| far_end_id | text | M | | Site ID or hub ID | B-end of the link |
| medium | text | M | | Fibre, Microwave | |
| capacity_mbps | integer | M | | 100–10000 | |
| status | text | M | | Active, Decommissioned | |

---

## 7. Errors injected on purpose (ground truth)

Each injected error is recorded in a separate "answer key" file so the project can
measure exactly how many errors the system detects. Rates are initial guesses and
should be adjusted to match what engineers see in practice.

| # | Error type | Example | Initial rate | Rule that should catch it |
|---|---|---|---|---|
| E1 | Missing mandatory field | Site without coordinates | 5% of sites | VR-01 |
| E2 | Coordinates out of range | Latitude outside Bahrain | 1% of sites | VR-02 |
| E3 | Invalid value | Technology = "LTE4" | 1% of cells | VR-03 |
| E4 | Technology–controller mismatch | 4G cell linked to an RNC; 3G cell with no RNC | 1% of cells | VR-04 |
| E5 | Sector count mismatch | num_sectors = 3 but 4 sectors linked | 2% of sites | VR-05 |
| E6 | Orphan record | Cell linked to a sector that does not exist | 1% of cells | VR-06 |
| E7 | Duplicate site | Same site as `BH-CAP-0147` and "Manama 147" nearby | 2% of sites | VR-07 |
| E8 | Naming convention broken | `bh_cap_147` | 2% of sites | VR-08 |
| E9 | Status conflict | Active site whose equipment is all decommissioned | 1% of sites | VR-09 |
| E10 | Stale record | Not updated for more than 2 years | 3% of sites | VR-10 |

**Dataset sizes:** 1,000 sites for normal work; 10,000 sites for performance tests.

---

## 8. Questions for the mentor
1. Are these tables and fields close to how RAN data is structured at Batelco? Is any important field missing or unnecessary?
2. Is there a naming convention for site, sector and cell IDs that the synthetic data should imitate (format only)?
3. Which data errors do engineers see most often, and roughly how often (for example "about 5% of sites have missing coordinates")?
4. Are the technology and band lists realistic enough for a synthetic dataset?
