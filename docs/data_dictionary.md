# Synthetic RAN Data Dictionary (draft v0.4)

**Status:** reviewed by the industry mentor (Mohammed Shehzad) on 4 October 2026: correct as a
starting point. The additions from that review (site access and landlord details, more 5G
detail) were built on 5 October (Sections 1, 3, 7 and 9).
**Purpose:** defines the structure of the synthetic dataset used by the project.
All values are invented. No real Batelco records, identifiers or locations are used.

Legend: **M** = mandatory field · **S** = sensitive field (masked by role; serial numbers, access information and landlord details are also encrypted at rest) · **P** = personal data (Bahrain PDPL, Law No. 30 of 2018) · **FK** = link to another table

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
| access_info | text | | S | Free text, at most 300 characters | How to get in (keys, escort, permit). Describes physical security, so encrypted; engineers see it, others see "(provided)". Missing → VR-11 |
| landlord_name | text | | S, P | `Landlord <NNNN>` (numbered placeholder) | Personal data: invented placeholders only; engineers see it, others "(provided)". Missing → VR-12 |
| landlord_phone | text | | S, P | `+973 0NNN NNNN` (lab format) | Personal data: no real Bahraini number starts with 0 after +973, so none can be real; others see the last 4 digits. Missing → VR-12; wrong format → VR-13 |

Access and landlord details are optional in the trusted tables: a site without them is still
published, with a warning, because the site itself is correct (the gap is the finding).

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

A 5G cell needs a 4G cell on the same sector to anchor to (5G non-standalone); VR-14 checks it.
Confirmed at the M2 review (7 October 2026): Batelco's 5G is non-standalone (NSA), so the rule stays as it is.
The site-ID format `BH-<REGION>-<NNNN>` stays synthetic (M2): no real Batelco identifiers are used.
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
| serial_number | text | M | S | Invented | Sensitive: masked by role and stored encrypted (AES-256-GCM) in every table |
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
| E11 | Missing access information | Site with no access note | 4% of sites | VR-11 |
| E12 | Missing landlord details | No landlord name or no phone | 4% of sites | VR-12 |
| E13 | Wrong landlord phone format | `01234567` (no +973, no spaces) | 1% of sites | VR-13 |
| E14 | 5G cell without its 4G anchor | The sector's 4G cells removed | 1% of 5G cells | VR-14 |

E11 to E14 (added 5 Oct) use their own random stream and only sites or cells without another
error, so E1 to E10 and the D1 baseline are exactly as before: with seed 42 there are 361 + 100
injected errors. When an older error breaks a 4G anchor (E3 makes a 4G cell "LTE4", E6 moves it),
VR-14 also flags the 5G cell; the answer key records this in a `side_effects` column so the
evaluation counts it as expected, not as a false alarm.

**Dataset sizes:** 1,000 sites for normal work; 10,000 sites for performance tests.

---

## 8. Anomalies injected on purpose ("next month's export")

`python -m data_generator.drift` copies the published export and changes some records in ways that are valid but
suspicious, plus normal everyday changes that must not be flagged. Only records without an injected data-quality error
are changed, one change per record, all listed in `anomaly_truth.csv`.

| # | Change | Rate | Detector |
|---|---|---|---|
| X1 | Site moved 0.5–3 km | 1% of sites | AN-01 |
| X2 | Decommissioned site set back to Active | 1% of sites | AN-02 |
| X3 | Equipment given another unit's serial number | 0.5% of equipment | AN-03 |
| X4 | Site record 30–400 days older than the trusted one | 1% of sites | AN-04 |
| X5 | Site removed with everything attached to it | 0.5% of sites | AN-05 |
| X6 | Link capacity changed tenfold or more | 1% of links | AN-06 |
| X7 | Second sector re-aimed within 10° of the first | 1% of sites | AN-07 |
| X8 | 15% of active sites decommissioned in one upload (`--mass-change` only) | once | AN-08 |
| B1–B5 | Normal: survey corrections of 20–150 m, go-lives, routine updates, capacity upgrades, re-aiming by 1–5° | 1–5% | none |

## 9. Mentor review (4 October 2026)

The four questions of draft v0.1 were sent to the industry mentor. His answers, and what they mean for the
synthetic data:

| # | Question | Answer (summary) | Action |
|---|---|---|---|
| 1 | Are the tables and fields close to how RAN data is organised? | Correct as a start; more fields are needed, as discussed with the RAN development team | Add the fields agreed with that team (list to be collected) |
| 2 | Is there a naming convention for site, sector and cell IDs (format only)? | Yes, a specific format exists; a planning-team colleague will explain it | Ask for the **format only**, never a list of real IDs. The format lives in three places, changed together: the generator, the rule catalogue (VR-08) and the `core` constraint `ck_site_id_format` |
| 3 | Which data errors are most common, and how often? | Missing site information, especially **how to access the site** and **landlord information**; details from a back-office colleague | Add access and landlord fields (below) and inject missing values; set the rates from that colleague's figures |
| 4 | Are the technology and band lists realistic? | "We need to add 5G as well" | 5G (3500 MHz) is already in the list: clarify whether more 5G bands or more 5G details are meant |

**Built on 5 October** (Sections 1, 3 and 7; design change DC-20). The plan as agreed after the review:

| Table | Field(s) | Sensitivity | Notes |
|---|---|---|---|
| Site | Access information (for example access type, permit needed, access notes) | **S** | Can describe physical security arrangements, so it is treated as sensitive: masked by role and encrypted at rest |
| Site | Landlord information (for example landlord name and contact number) | **S** (personal data) | Personal data under Bahrain's Personal Data Protection Law (Law No. 30 of 2018): invented values only, phone numbers in a format no real number uses, visible only to roles that need them, encrypted at rest |
| (all) | Fields agreed with the RAN development team | to be decided | Classified one by one when the list is known |

New validation rules check that the access and landlord fields are filled in (VR-11, VR-12) and
that the phone number has the right format (VR-13); for question 4, VR-14 adds a 5G detail (the
4G anchor). Still open with the mentor: the full field list from the RAN development team, the
site-ID format from the planning team, the real error rates, and whether 5G is non-standalone.
