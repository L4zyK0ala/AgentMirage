"""Build agentmirage/data/world.json (country outlines for the console map) from Natural Earth.

    curl -LO https://raw.githubusercontent.com/nvkelso/natural-earth-vector/v5.1.2/geojson/ne_110m_admin_0_countries.geojson
    python tools/build_worldmap.py ne_110m_admin_0_countries.geojson

Natural Earth is public domain ("Made with Natural Earth", naturalearthdata.com). Projection: Natural Earth I
(Šavrič, Jenny, Patterson, Petrovič, Hurni 2011), coordinates rounded to 0.1 of a 1000-unit-wide map. Antarctica
is left out: no traffic comes from it and it takes a third of the height.
"""
from __future__ import annotations

import json
import math
import sys
from pathlib import Path

OUT = Path(__file__).resolve().parents[1] / "agentmirage" / "data" / "world.json"
WIDTH = 1000.0


def project(lon: float, lat: float) -> tuple[float, float]:
    lam, phi = math.radians(lon), math.radians(lat)
    p2 = phi * phi
    p4 = p2 * p2
    x = lam * (0.870700 - 0.131979 * p2 - 0.013791 * p4 + 0.003971 * p4 * p4 * p2 - 0.001529 * p4 * p4 * p4)
    y = phi * (1.007226 + 0.015085 * p2 - 0.044475 * p4 * p2 + 0.028874 * p4 * p4 - 0.005916 * p4 * p4 * p2)
    return x, y


def main(src: str) -> None:
    data = json.loads(Path(src).read_text(encoding="utf-8"))
    xmax = project(180, 0)[0]
    scale = WIDTH / (2 * xmax)
    shapes, ymin, ymax = [], math.inf, -math.inf
    for f in data["features"]:
        p = f["properties"]
        code = p.get("ISO_A2_EH") if p.get("ISO_A2") == "-99" else p.get("ISO_A2")
        if not code or code == "-99" or code == "AQ":
            continue
        g = f["geometry"]
        polys = g["coordinates"] if g["type"] == "MultiPolygon" else [g["coordinates"]]
        parts = []
        for poly in polys:
            for ring in poly:
                pts, last = [], None
                for lon, lat in ring:
                    x, y = project(lon, lat)
                    pt = (round((x + xmax) * scale, 1), round(-y * scale, 1))
                    if pt != last:
                        pts.append(pt)
                        last = pt
                if len(pts) >= 3:
                    parts.append(pts)
                    ymin = min(ymin, *(q[1] for q in pts))
                    ymax = max(ymax, *(q[1] for q in pts))
        shapes.append((code, p.get("NAME") or code, p.get("NAME_TR") or p.get("NAME") or code, parts))
    out = []
    for code, name, name_tr, parts in sorted(shapes):
        d = "".join("M" + "L".join(f"{x:g},{y - ymin:g}" for x, y in pts) + "Z" for pts in parts)
        out.append({"c": code, "n": name, "tr": name_tr, "d": d})
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps({"source": "Natural Earth 1:110m admin 0 countries v5.1.2 (public domain)",
                               "width": WIDTH, "height": round(ymax - ymin, 1), "countries": out},
                              ensure_ascii=False, separators=(",", ":")), encoding="utf-8")
    print(f"{len(out)} countries, {OUT.stat().st_size // 1024} KB -> {OUT}")


if __name__ == "__main__":
    main(sys.argv[1])
