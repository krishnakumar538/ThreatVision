"""Static ISO country centroid coordinates for verified country-level globe markers.

ThreatVision never fabricates attack locations. A marker is placed at its country
centroid ONLY when a verified database record explicitly carries a country code.
"""
from __future__ import annotations

COUNTRY_CENTROIDS: dict[str, dict[str, float | str]] = {
    "US": {"name": "United States", "lat": 39.8283, "lon": -98.5795},
    "GB": {"name": "United Kingdom", "lat": 55.3781, "lon": -3.4360},
    "IN": {"name": "India", "lat": 20.5937, "lon": 78.9629},
    "DE": {"name": "Germany", "lat": 51.1657, "lon": 10.4515},
    "FR": {"name": "France", "lat": 46.2276, "lon": 2.2137},
    "CA": {"name": "Canada", "lat": 56.1304, "lon": -106.3468},
    "AU": {"name": "Australia", "lat": -25.2744, "lon": 133.7751},
    "JP": {"name": "Japan", "lat": 36.2048, "lon": 138.2529},
    "KR": {"name": "South Korea", "lat": 35.9078, "lon": 127.7669},
    "CN": {"name": "China", "lat": 35.8617, "lon": 104.1954},
    "RU": {"name": "Russia", "lat": 61.5240, "lon": 105.3188},
    "BR": {"name": "Brazil", "lat": -14.2350, "lon": -51.9253},
    "NL": {"name": "Netherlands", "lat": 52.1326, "lon": 5.2913},
    "SG": {"name": "Singapore", "lat": 1.3521, "lon": 103.8198},
    "AE": {"name": "United Arab Emirates", "lat": 23.4241, "lon": 53.8478},
    "IL": {"name": "Israel", "lat": 31.0461, "lon": 34.8516},
    "UA": {"name": "Ukraine", "lat": 48.3794, "lon": 31.1656},
    "IT": {"name": "Italy", "lat": 41.8719, "lon": 12.5674},
    "ES": {"name": "Spain", "lat": 40.4637, "lon": -3.7492},
    "SE": {"name": "Sweden", "lat": 60.1282, "lon": 18.6435},
    "CH": {"name": "Switzerland", "lat": 46.8182, "lon": 8.2275},
    "PL": {"name": "Poland", "lat": 51.9194, "lon": 19.1451},
    "ZA": {"name": "South Africa", "lat": -30.5595, "lon": 22.9375},
    "MX": {"name": "Mexico", "lat": 23.6345, "lon": -102.5528},
    "ID": {"name": "Indonesia", "lat": -0.7893, "lon": 113.9213},
    "SA": {"name": "Saudi Arabia", "lat": 23.8859, "lon": 45.0792},
    "EU": {"name": "European Union", "lat": 50.8503, "lon": 4.3517},
}


def get_country_coords(code: str | None) -> dict[str, float | str] | None:
    if not code:
        return None
    return COUNTRY_CENTROIDS.get(code.strip().upper())
