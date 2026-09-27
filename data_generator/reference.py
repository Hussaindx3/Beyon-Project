"""Reference values for the synthetic RAN dataset.

Everything here is invented or generic. Town names are only used to make site
names readable; coordinates are random and are NOT tied to any real site.
Change the values in this file (not in the generator) to tune the dataset.
"""

# Region code -> (region name, towns used in site names, rough coordinate box)
# Box = (min_lat, max_lat, min_lon, max_lon)
REGIONS = {
    "CAP": ("Capital",  ["Manama", "Seef", "Juffair", "Adliya", "Hoora", "Sanabis"], (26.18, 26.25, 50.55, 50.62)),
    "MUH": ("Muharraq", ["Muharraq", "Busaiteen", "Hidd", "Arad", "Galali", "Amwaj"], (26.22, 26.29, 50.58, 50.66)),
    "NOR": ("Northern", ["Budaiya", "Saar", "Janabiya", "Hamad Town", "Diraz", "Jidhafs"], (26.12, 26.24, 50.44, 50.55)),
    "SOU": ("Southern", ["Riffa", "Isa Town", "Awali", "Zallaq", "Sitra", "Askar"], (25.80, 26.12, 50.48, 50.62)),
}
REGION_WEIGHTS = {"CAP": 0.35, "MUH": 0.20, "NOR": 0.25, "SOU": 0.20}

# Bahrain-wide box used by validation rule VR-02 (coordinates in range)
BAHRAIN_BOX = (25.55, 26.35, 50.35, 50.85)

SITE_TYPES = {"Macro": 0.60, "Micro": 0.20, "Indoor": 0.12, "Small Cell": 0.08}
SITE_STATUS = {"Active": 0.85, "Planned": 0.07, "Decommissioned": 0.08}

# Number of sectors per site type: (choices, weights)
SECTORS_BY_TYPE = {
    "Macro": ([2, 3, 4], [0.10, 0.80, 0.10]),
    "Micro": ([1, 2], [0.60, 0.40]),
    "Indoor": ([1], [1.0]),
    "Small Cell": ([1], [1.0]),
}

# Probability that a site carries each technology (4G is always present)
TECH_PROBABILITY = {"2G": 0.50, "3G": 0.70, "4G": 1.00, "5G": 0.35}

# Allowed bands per technology (illustrative list, to be confirmed by the mentor)
BANDS = {
    "2G": ["900", "1800"],
    "3G": ["2100"],
    "4G": ["800", "1800", "2600"],
    "5G": ["3500"],
}

# Which controller type each technology needs (None = no controller allowed)
CONTROLLER_FOR_TECH = {"2G": "BSC", "3G": "RNC", "4G": None, "5G": None}

VENDORS = ["Vendor A", "Vendor B", "Vendor C"]
TX_MEDIUM = {"Fibre": 0.60, "Microwave": 0.40}

# Injected error rates (share of sites or cells). Adjust after the mentor's feedback.
ERROR_RATES = {
    "E1_missing_field": 0.05,        # sites
    "E2_coords_out_of_range": 0.01,  # sites
    "E3_invalid_value": 0.01,        # cells
    "E4_tech_controller": 0.01,      # cells
    "E5_sector_mismatch": 0.02,      # sites
    "E6_orphan_cell": 0.01,          # cells
    "E7_duplicate_site": 0.02,       # sites (extra duplicate records are added)
    "E8_bad_naming": 0.02,           # sites
    "E9_status_conflict": 0.01,      # sites
    "E10_stale_record": 0.03,        # sites
}

# Which validation rule should catch each error type (see docs/data_dictionary.md)
RULE_FOR_ERROR = {
    "E1_missing_field": "VR-01",
    "E2_coords_out_of_range": "VR-02",
    "E3_invalid_value": "VR-03",
    "E4_tech_controller": "VR-04",
    "E5_sector_mismatch": "VR-05",
    "E6_orphan_cell": "VR-06",
    "E7_duplicate_site": "VR-07",
    "E8_bad_naming": "VR-08",
    "E9_status_conflict": "VR-09",
    "E10_stale_record": "VR-10",
}

STALE_AFTER_DAYS = 730  # a record not updated for 2 years is "stale"
