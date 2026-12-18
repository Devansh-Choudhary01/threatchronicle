"""Build the threat-map country shapes and the country reference list from Natural Earth.

Input: the public-domain Natural Earth 1:110m Admin 0 countries GeoJSON
(https://github.com/nvkelso/natural-earth-vector/blob/master/geojson/ne_110m_admin_0_countries.geojson).

Outputs:
- apps/web/public/geo/world-110m.json: SVG path data in a Natural Earth I projection, one entry per country.
- reference/countries.json: ISO 3166-1 alpha-2 codes, display names and name variants used to match
  country names in cited sources (MISP galaxy, MITRE ATT&CK, incident claims).

Usage: py -3 scripts/build_world_map.py PATH_TO_ne_110m_admin_0_countries.geojson
"""
import json
import math
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
WIDTH = 1000
MIN_LAT = -58  # Antarctica is left out of the map.

# Name variants that sources use but Natural Earth does not carry.
EXTRA_ALIASES = {
    'US': ['United States', 'U.S.', 'USA', 'United States of America'],
    'GB': ['United Kingdom', 'UK', 'U.K.', 'Britain', 'Great Britain', 'England', 'Scotland', 'Wales', 'Northern Ireland'],
    'KR': ['South Korea', 'Republic of Korea'],
    'KP': ['North Korea', "Democratic People's Republic of Korea", 'DPRK'],
    'RU': ['Russia', 'Russian Federation'],
    'IR': ['Iran', 'Islamic Republic of Iran'],
    'SY': ['Syria'],
    'VN': ['Vietnam', 'Viet Nam'],
    'TW': ['Taiwan'],
    'CZ': ['Czech Republic', 'Czechia'],
    'MK': ['Macedonia', 'North Macedonia'],
    'MM': ['Myanmar', 'Burma'],
    'CI': ['Ivory Coast', "Cote d'Ivoire", "Côte d'Ivoire"],
    'AE': ['United Arab Emirates', 'UAE'],
    'PS': ['Palestine', 'Palestinian Territories'],
    'BA': ['Bosnia and Herzegovina', 'Bosnia'],
    'CD': ['Democratic Republic of the Congo', 'DR Congo', 'DRC'],
    'CG': ['Republic of the Congo'],
    'LA': ['Laos'],
    'MD': ['Moldova'],
    'TZ': ['Tanzania'],
    'BO': ['Bolivia'],
    'VE': ['Venezuela'],
    'TR': ['Turkey', 'Türkiye', 'Turkiye'],
    'SZ': ['Eswatini', 'Swaziland'],
}


def project(lon, lat):
    lam, phi = math.radians(lon), math.radians(max(lat, MIN_LAT))
    p2 = phi * phi
    p4 = p2 * p2
    x = lam * (0.8707 - 0.131979 * p2 + p4 * (-0.013791 + p4 * (0.003971 * p2 - 0.001529 * p4)))
    y = phi * (1.007226 + p2 * (0.015085 + p4 * (-0.044475 + 0.028874 * p2 - 0.005916 * p4)))
    return x, y


X_MAX = project(180, 0)[0]
Y_TOP = project(0, 90)[1]
Y_BOTTOM = project(0, MIN_LAT)[1]
SCALE = WIDTH / (2 * X_MAX)
HEIGHT = round((Y_TOP - Y_BOTTOM) * SCALE)


def to_view(lon, lat):
    x, y = project(lon, lat)
    return round((x + X_MAX) * SCALE, 1), round((Y_TOP - y) * SCALE, 1)


def ring_path(ring):
    points = [to_view(lon, lat) for lon, lat in ring]
    deduped = [points[0]] + [p for i, p in enumerate(points[1:], 1) if p != points[i - 1]]
    if len(deduped) < 3:
        return '', 0, None
    area = 0.0
    for (x1, y1), (x2, y2) in zip(deduped, deduped[1:] + deduped[:1]):
        area += x1 * y2 - x2 * y1
    return 'M' + 'L'.join(f'{x:g},{y:g}' for x, y in deduped) + 'Z', abs(area) / 2, deduped


def build(source):
    data = json.loads(Path(source).read_text(encoding='utf-8'))
    shapes, countries = [], []
    for feature in data['features']:
        props = feature['properties']
        iso = props.get('ISO_A2_EH') or props.get('ISO_A2')
        if not iso or iso == '-99' or props.get('ADMIN') == 'Antarctica':
            continue
        geometry = feature['geometry']
        polygons = geometry['coordinates'] if geometry['type'] == 'MultiPolygon' else [geometry['coordinates']]
        paths, largest = [], (0, None)
        for polygon in polygons:
            for index, ring in enumerate(polygon):
                result = ring_path(ring)
                if not result[0]:
                    continue
                path, area, points = result
                paths.append(path)
                if index == 0 and area > largest[0]:
                    largest = (area, points)
        if not paths:
            continue
        points = largest[1]
        xs, ys = [p[0] for p in points], [p[1] for p in points]
        display = EXTRA_ALIASES.get(iso, [props.get('NAME_LONG') or props['NAME']])[0]
        shapes.append({'iso': iso, 'name': display, 'd': ''.join(paths),
                       'cx': round((min(xs) + max(xs)) / 2, 1), 'cy': round((min(ys) + max(ys)) / 2, 1)})
        names = [props.get(key) for key in ('NAME', 'NAME_LONG', 'ADMIN', 'NAME_EN', 'FORMAL_EN', 'NAME_SORT')]
        aliases = list(dict.fromkeys(n for n in names + EXTRA_ALIASES.get(iso, []) if n))
        countries.append({'iso': iso, 'name': display, 'aliases': aliases})
    shapes.sort(key=lambda s: s['iso'])
    countries.sort(key=lambda c: c['iso'])
    geo = ROOT / 'apps' / 'web' / 'public' / 'geo'
    geo.mkdir(parents=True, exist_ok=True)
    (geo / 'world-110m.json').write_text(json.dumps({
        'source': 'Natural Earth 1:110m Admin 0 countries (public domain), Natural Earth I projection',
        'width': WIDTH, 'height': HEIGHT, 'countries': shapes}, separators=(',', ':')), encoding='utf-8')
    reference = ROOT / 'reference'
    reference.mkdir(exist_ok=True)
    (reference / 'countries.json').write_text(json.dumps({
        'source': 'Natural Earth 1:110m Admin 0 countries (public domain) with added name variants',
        'countries': countries}, indent=1, ensure_ascii=False) + '\n', encoding='utf-8')
    return len(shapes)


if __name__ == '__main__':
    if len(sys.argv) != 2:
        raise SystemExit(__doc__)
    print(build(sys.argv[1]), 'countries written')
