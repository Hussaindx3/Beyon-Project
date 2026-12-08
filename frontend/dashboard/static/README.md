# Dashboard static files (served by Streamlit at /dashboard/app/static/)

Everything in this folder is served to anyone who can reach the dashboard, so only two kinds of file
belong here: fonts and the Site map's street map style. Nothing about the sites, the users or the lab.

`qatar2022-heavy.ttf` is the heading font. It is FIFA's font ("Exclusively designed for FIFA. All
rights reserved"), so it is **not** in Git (`.gitignore`) and is never published with the project:
copy it here on the lab laptop only. Without it the headings fall back to the dashboard's normal
font, and nothing else changes.

`osm-style.json` is the street map under the Site map page (DC-70): it says where the map's pictures
(tiles) come from, `https://tile.openstreetmap.org`, with OpenStreetMap's credit line. It holds no
site and no key. The browser asks OpenStreetMap for the tiles of the area on screen; the sites' points
are drawn by the browser on top and never go to OpenStreetMap. The page's security policy allows that
one address only (`infra/nginx/snippets/dashboard_headers.conf`).
