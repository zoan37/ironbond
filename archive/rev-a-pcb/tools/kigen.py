"""Tiny KiCad 10 schematic writer.

Parts are placed at explicit coordinates and connected by attaching a short
wire stub + net label (or power symbol) to each pin. No wire routing between
parts, so the generated sheets read like a netlist with pictures: every pin
says which net it is on.
"""
import copy
import math
import os
import uuid

from sexp import Sym, dump, find, findall, parse

NS = uuid.UUID("6b1c0c9e-3d0a-4c39-9a51-0f0e5c1e7a11")
KICAD_SCH_VERSION = 20260101
GRID = 1.27

# Nets drawn as power symbols instead of global labels.
POWER_NETS = {
    "GND": "power:GND",
    "+3V3": "power:+3V3",
    "VBUS": "power:VBUS",
    "+3.3VA": "power:+3.3VA",
}


def uid(*parts):
    return str(uuid.uuid5(NS, "/".join(str(p) for p in parts)))


def snap(v):
    return round(round(v / GRID) * GRID, 4)


def _has_hide(node):
    for e in node:
        if e == "hide":
            return True
        if isinstance(e, list) and e and e[0] == "hide" and (len(e) == 1 or e[1] == "yes"):
            return True
    return False


class Libs:
    def __init__(self, dirs):
        self.dirs = dirs
        self.cache = {}

    def _lib(self, lib):
        if lib not in self.cache:
            for d in self.dirs:
                p = os.path.join(d, lib + ".kicad_sym")
                if os.path.exists(p):
                    self.cache[lib] = parse(open(p).read())[0]
                    break
            else:
                raise FileNotFoundError(lib)
        return self.cache[lib]

    def raw(self, lib, name):
        for s in findall(self._lib(lib), "symbol"):
            if s[1] == name:
                return s
        raise KeyError(f"{lib}:{name}")

    def flat(self, lib, name):
        s = copy.deepcopy(self.raw(lib, name))
        ext = find(s, "extends")
        if not ext:
            return s
        parent = self.flat(lib, ext[1])
        out = copy.deepcopy(parent)
        out[1] = name
        child_props = {p[1]: p for p in findall(s, "property")}
        for i, e in enumerate(out):
            if isinstance(e, list) and e and e[0] == "property" and e[1] in child_props:
                out[i] = child_props.pop(e[1])
        for p in child_props.values():
            out.append(p)
        pre = parent[1] + "_"
        for e in out:
            if isinstance(e, list) and e and e[0] == "symbol" and e[1].startswith(pre):
                e[1] = name + "_" + e[1][len(pre):]
        return out

    def embedded(self, lib_id):
        lib, name = lib_id.split(":", 1)
        s = self.flat(lib, name)
        s[1] = lib_id
        return s

    def pins(self, lib_id):
        lib, name = lib_id.split(":", 1)
        s = self.flat(lib, name)
        out = []

        def walk(x):
            for e in x:
                if isinstance(e, list):
                    if e and e[0] == "pin":
                        at = find(e, "at")
                        out.append(
                            dict(
                                num=find(e, "number")[1],
                                name=find(e, "name")[1],
                                etype=str(e[1]),
                                x=float(at[1]),
                                y=float(at[2]),
                                ang=float(at[3]) if len(at) > 3 else 0.0,
                                hidden=_has_hide(e),
                            )
                        )
                    elif e and e[0] == "symbol":
                        walk(e)

        walk(s)
        return out


def _font(size=1.27, justify=None, hide=False):
    eff = [Sym("effects"), [Sym("font"), [Sym("size"), size, size]]]
    if justify:
        eff.append([Sym("justify")] + [Sym(j) for j in justify.split()])
    if hide:
        eff.append([Sym("hide"), Sym("yes")])
    return eff


def _prop(name, value, x, y, hide=False, size=1.27, justify=None, ang=0):
    return [
        Sym("property"), name, value,
        [Sym("at"), x, y, ang],
        [Sym("show_name"), Sym("no")],
        [Sym("do_not_autoplace"), Sym("no")],
        _font(size, justify, hide),
    ]


def _rot(px, py, rot):
    """Symbol-space (y up) offset -> sheet-space (y down) offset, CCW rotation."""
    r = math.radians(rot)
    x = px * math.cos(r) - py * math.sin(r)
    y = px * math.sin(r) + py * math.cos(r)
    return x, -y


class Part:
    def __init__(self, sheet, lib_id, ref, value, at, rot=0, footprint="", datasheet="",
                 fields=None, dnp=False, in_bom=True, on_board=True):
        self.sheet = sheet
        self.lib_id = lib_id
        self.ref = ref
        self.value = value
        self.x, self.y = snap(at[0]), snap(at[1])
        self.rot = rot
        self.footprint = footprint
        self.datasheet = datasheet
        self.fields = fields or {}
        self.dnp = dnp
        self.in_bom = in_bom
        self.on_board = on_board
        self.pins = sheet.libs.pins(lib_id)

    def pin_pos(self, num_or_name):
        cands = [p for p in self.pins if p["num"] == num_or_name]
        if not cands:
            cands = [p for p in self.pins if p["name"] == num_or_name]
        if not cands:
            raise KeyError(f"{self.ref}: no pin {num_or_name}")
        p = cands[0]
        dx, dy = _rot(p["x"], p["y"], self.rot)
        out_ang = (p["ang"] + 180 + self.rot) % 360  # direction pointing away from body
        return round(self.x + dx, 4), round(self.y + dy, 4), out_ang, p

    def _prop_pos(self, name):
        lib = self.sheet.libs.flat(*self.lib_id.split(":", 1))
        prop = [p for p in findall(lib, "property") if p[1] == name][0]
        at = find(prop, "at")
        px, py, pa = float(at[1]), float(at[2]), float(at[3]) if len(at) > 3 else 0.0
        eff = find(prop, "effects")
        j = find(eff, "justify") if eff else None
        just = " ".join(str(s) for s in j[1:]) if j else None
        if self.rot == 0:
            return round(self.x + px, 4), round(self.y - py, 4), pa, just
        if self.rot in (90, 270) and len(self.pins) == 2:
            dy = -2.54 if name == "Reference" else 2.54
            return self.x, round(self.y + dy, 4), 0, None
        dx, dy = _rot(px, py, self.rot)
        return round(self.x + dx, 4), round(self.y + dy, 4), 0, just

    def sexp(self, project, path):
        lib_pins = sorted({p["num"] for p in self.pins}, key=lambda n: (len(n), n))
        node = [
            Sym("symbol"),
            [Sym("lib_id"), self.lib_id],
            [Sym("at"), self.x, self.y, self.rot],
            [Sym("unit"), 1],
            [Sym("body_style"), 1],
            [Sym("exclude_from_sim"), Sym("no")],
            [Sym("in_bom"), Sym("yes" if self.in_bom else "no")],
            [Sym("on_board"), Sym("yes" if self.on_board else "no")],
            [Sym("in_pos_files"), Sym("yes" if self.on_board else "no")],
            [Sym("dnp"), Sym("yes" if self.dnp else "no")],
            [Sym("uuid"), uid(self.sheet.name, "sym", self.ref)],
        ]
        power = self.ref.startswith("#")
        for name, val, hide in (("Reference", self.ref, power), ("Value", self.value, False)):
            x, y, a, just = self._prop_pos(name)
            node.append(_prop(name, val, x, y, hide=hide, justify=just, ang=a))
        node.append(_prop("Footprint", self.footprint, self.x, self.y, hide=True))
        node.append(_prop("Datasheet", self.datasheet, self.x, self.y, hide=True))
        for k, v in self.fields.items():
            node.append(_prop(k, v, self.x, self.y, hide=True))
        for n in lib_pins:
            node.append([Sym("pin"), n, [Sym("uuid"), uid(self.sheet.name, "pin", self.ref, n)]])
        node.append([
            Sym("instances"),
            [Sym("project"), project,
             [Sym("path"), path, [Sym("reference"), self.ref], [Sym("unit"), 1]]],
        ])
        return node


class Sheet:
    def __init__(self, project, name, filename, libs, title, page, refs):
        self.project = project
        self.name = name
        self.filename = filename
        self.libs = libs
        self.title = title
        self.page = page
        self.refs = refs  # shared ref counter dict
        self.parts = []
        self.items = []
        self.used_libs = []
        self.connected = {}  # (ref, pin) -> net
        self.power_points = {}  # (x, y) -> power net already present there
        self.anchors = {}  # (x, y) -> net, for short detection
        self.sheet_uuid = uid("sheet", name)

    # -- references ---------------------------------------------------------
    def next_ref(self, prefix):
        self.refs[prefix] = self.refs.get(prefix, 0) + 1
        return f"{prefix}{self.refs[prefix]}"

    def _use(self, lib_id):
        if lib_id not in self.used_libs:
            self.used_libs.append(lib_id)

    # -- parts --------------------------------------------------------------
    def part(self, lib_id, prefix, value, at, rot=0, **kw):
        ref = kw.pop("ref", None) or self.next_ref(prefix)
        p = Part(self, lib_id, ref, value, at, rot, **kw)
        self._use(lib_id)
        self.parts.append(p)
        return p

    def conn(self, part, pin, net, stub=2.54, shape="bidirectional", turn=False):
        """Attach net to pin: stub wire + global label or power symbol.

        pin may be a pin number or name; if a name matches several pins
        (e.g. VDD), all of them are connected.
        """
        cands = [p for p in part.pins if p["num"] == pin] or [p for p in part.pins if p["name"] == pin]
        if not cands:
            raise KeyError(f"{part.ref}: no pin {pin}")
        seen = set()
        for p in cands:
            x, y, ang, _ = part.pin_pos(p["num"])
            self.connected[(part.ref, p["num"])] = net
            if (x, y) in seen:
                continue
            seen.add((x, y))
            self._attach(x, y, ang, net, stub, shape, key=f"{part.ref}.{p['num']}", turn=turn)

    def _claim(self, pt, net):
        """Short detector: every wire end / label anchor belongs to exactly one net."""
        prev = self.anchors.get(pt)
        if prev is not None and prev != net:
            raise SystemExit(f"{self.name}: short at {pt}: {prev} vs {net}")
        self.anchors[pt] = net

    def _attach(self, x, y, ang, net, stub, shape, key, turn=False):
        dx = round(math.cos(math.radians(ang)), 6)
        dy = -round(math.sin(math.radians(ang)), 6)
        ex, ey = round(x + dx * stub, 4), round(y + dy * stub, 4)
        self._claim((x, y), net)
        self._claim((ex, ey), net)
        if stub:
            self.wire((x, y), (ex, ey), key=key)
        if net is None:
            self.items.append([Sym("no_connect"), [Sym("at"), x, y], [Sym("uuid"), uid(self.name, "nc", key)]])
        elif net in POWER_NETS:
            lib_id = POWER_NETS[net]
            pin = self.libs.pins(lib_id)[0]
            if turn and int(ang) % 180 == 0 and stub:
                # horizontal pin: turn toward the rail's natural side, keep symbol upright
                vdir = 1 if pin["ang"] == 270 else -1  # GND hangs down, rails point up
                tx, ty = ex, round(ey + vdir * 2.54, 4)
                self._claim((tx, ty), net)
                if self.power_points.get((ex, ey)) == net:
                    self._junction(ex, ey, key)
                    return
                if self.power_points.get((tx, ty)) == net:
                    self.wire((ex, ey), (tx, ty), key=key + "v")
                    self._junction(tx, ty, key)
                    self.power_points[(ex, ey)] = net
                    return
                self.wire((ex, ey), (tx, ty), key=key + "v")
                self.power_points[(ex, ey)] = net
                self.power_points[(tx, ty)] = net
                ex, ey, rot = tx, ty, 0
            else:
                rot = (ang - pin["ang"]) % 360
            ref = self.next_ref("#PWR")
            p = Part(self, lib_id, ref, net, (ex, ey), rot)
            self._use(lib_id)
            self.parts.append(p)
        else:
            a = int(ang) % 360
            just = "left" if a in (0, 90) else "right"
            self.items.append([
                Sym("global_label"), net,
                [Sym("shape"), Sym(shape)],
                [Sym("at"), ex, ey, a],
                [Sym("fields_autoplaced"), Sym("yes")],
                _font(1.27, just),
                [Sym("uuid"), uid(self.name, "gl", key)],
                [Sym("property"), "Intersheetrefs", "${INTERSHEET_REFS}",
                 [Sym("at"), ex, ey, 0], _font(1.27, just, hide=True)],
            ])

    def nc(self, part, pin):
        x, y, ang, p = part.pin_pos(pin)
        self.connected[(part.ref, p["num"])] = None
        self.items.append([Sym("no_connect"), [Sym("at"), x, y], [Sym("uuid"), uid(self.name, "nc", part.ref, pin)]])

    def flag(self, net, at):
        """PWR_FLAG on a net, placed as its own little island."""
        x, y = snap(at[0]), snap(at[1])
        f = self.part("power:PWR_FLAG", "#FLG", "PWR_FLAG", (x, y))
        fx, fy, ang, _ = f.pin_pos("1")
        self._attach(fx, fy, ang, net, 2.54, "passive", key=f"{f.ref}.1")

    def _junction(self, x, y, key):
        self.items.append([Sym("junction"), [Sym("at"), x, y], [Sym("diameter"), 0],
                           [Sym("color"), 0, 0, 0, 0], [Sym("uuid"), uid(self.name, "jn", key)]])

    def wire(self, a, b, key):
        self.items.append([
            Sym("wire"),
            [Sym("pts"), [Sym("xy"), a[0], a[1]], [Sym("xy"), b[0], b[1]]],
            [Sym("stroke"), [Sym("width"), 0], [Sym("type"), Sym("default")]],
            [Sym("uuid"), uid(self.name, "w", key, a, b)],
        ])

    def text(self, s, at, size=1.27):
        self.items.append([
            Sym("text"), s,
            [Sym("exclude_from_sim"), Sym("no")],
            [Sym("at"), snap(at[0]), snap(at[1]), 0],
            _font(size, "left top"),
            [Sym("uuid"), uid(self.name, "txt", s[:40], at)],
        ])

    def box(self, title, a, b):
        """Dashed group outline with a heading."""
        self.items.append([
            Sym("rectangle"),
            [Sym("start"), snap(a[0]), snap(a[1])],
            [Sym("end"), snap(b[0]), snap(b[1])],
            [Sym("stroke"), [Sym("width"), 0], [Sym("type"), Sym("dash")]],
            [Sym("fill"), [Sym("type"), Sym("none")]],
            [Sym("uuid"), uid(self.name, "box", title)],
        ])
        self.text(title, (a[0] + 1.27, a[1] + 1.27), size=2.0)

    # -- output -------------------------------------------------------------
    def sexp(self, root_uuid, rev, date, children=()):
        is_root = self.name == "root"
        doc = [
            Sym("kicad_sch"),
            [Sym("version"), KICAD_SCH_VERSION],
            [Sym("generator"), "eeschema"],
            [Sym("generator_version"), "10.0"],
            [Sym("uuid"), root_uuid if is_root else self.sheet_uuid],
            [Sym("paper"), "A3"],
            [Sym("title_block"),
             [Sym("title"), self.title],
             [Sym("date"), date],
             [Sym("rev"), rev],
             [Sym("company"), "clearsign-wallet"],
             [Sym("comment"), 1, "Generated by tools/build_schematic.py - edit the script, not this file"]],
            [Sym("lib_symbols")] + [self.libs.embedded(l) for l in self.used_libs],
        ]
        path = "/" + root_uuid if is_root else f"/{root_uuid}/{self.sheet_uuid}"
        # For the root sheet the instance path is just "/<root>".
        doc.extend(self.items)
        for p in self.parts:
            doc.append(p.sexp(self.project, path))
        for i, ch in enumerate(children):
            doc.append(ch.sheet_symbol(root_uuid, self.project, i))
        if is_root:
            doc.append([Sym("sheet_instances"), [Sym("path"), "/", [Sym("page"), "1"]]])
        doc.append([Sym("embedded_fonts"), Sym("no")])
        return doc

    def sheet_symbol(self, root_uuid, project, idx):
        x, y = 30 + idx * 75, 60
        w, h = 60, 30
        return [
            Sym("sheet"),
            [Sym("at"), x, y],
            [Sym("size"), w, h],
            [Sym("exclude_from_sim"), Sym("no")],
            [Sym("in_bom"), Sym("yes")],
            [Sym("on_board"), Sym("yes")],
            [Sym("dnp"), Sym("no")],
            [Sym("stroke"), [Sym("width"), 0], [Sym("type"), Sym("solid")]],
            [Sym("fill"), [Sym("color"), 0, 0, 0, 0]],
            [Sym("uuid"), self.sheet_uuid],
            _prop("Sheetname", self.title, x, y - 0.75, justify="left bottom", size=1.6),
            _prop("Sheetfile", self.filename, x, y + h + 0.75, justify="left top"),
            [Sym("instances"), [Sym("project"), project,
                                [Sym("path"), "/" + root_uuid, [Sym("page"), str(self.page)]]]],
        ]

    def write(self, outdir, root_uuid, rev, date, children=()):
        txt = dump(self.sexp(root_uuid, rev, date, children))
        with open(os.path.join(outdir, self.filename), "w") as f:
            f.write(txt + "\n")

    def check_unconnected(self):
        """Visible pins that were neither connected nor marked NC."""
        missing = []
        for p in self.parts:
            if p.ref.startswith("#"):
                continue
            seen_pos = {}
            for pin in p.pins:
                if pin["etype"] == "no_connect":
                    continue
                if (p.ref, pin["num"]) in self.connected:
                    continue
                x, y, _, _ = p.pin_pos(pin["num"])
                # stacked pins sharing a position with a connected pin are fine
                if any(self.connected.get((p.ref, q["num"]), "x") != "x"
                       and p.pin_pos(q["num"])[:2] == (x, y) for q in p.pins):
                    continue
                missing.append(f"{p.ref}.{pin['num']}({pin['name']})")
        return missing
