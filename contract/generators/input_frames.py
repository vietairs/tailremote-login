# Copyright (C) 2026 Viet D Nguyen. All rights reserved. See contract/LICENSE.
"""Mouse, keyboard, text and pinch: what a person does, and the exact bytes that an app must send for it.

Makes input-frames.json, and contract_vectors.h with the same messages for the C and C++ tests of the hosts.
"""

import math
import struct

ABOUT = [
    "All numbers with more than one byte are little-endian. Every message in 'bytes' is binary, every message in 'text' is a text message.",
    "Each case starts with a new connection. 'events' is what the person does, 'sent' is what the app sends, in this order.",
    "Channel 'input' is reliable and ordered. Channel 'mouse' is not. Only a move with no button held may use 'mouse', and only when it is open.",
    "x and y go from 0 (left, top) to 1 (right, bottom). Limit them to this range, multiply by 65535 and round. Exactly half goes up.",
    "Modifier bits: Shift 1, Control 2, Alt 4, Meta 8, Caps Lock 16. Buttons: left 0, middle 1, right 2, back 3, forward 4.",
    "'sequence' starts at 1 for each connection. Each move and each button message takes the next number, on both channels together. After 4294967295 comes 1. Never send 0.",
    "The mouse channel can lose the last move. Before a key, text, wheel or pinch message, the app repeats the last hover position on 'input'.",
    "dx, dy and amount are 32-bit floating point numbers. They must be finite. Positive dy shows what is further down.",
    "'arrivals' are messages in the order in which a host receives them. 'takesEffect' says if the pointer moves to that place.",
    "'differsOn' names a program that does not do this yet. The contract stays as written here.",
    "'ignoredBy' lists fields that a host reads past. Do not depend on them for that system. Send Shift, Control, Alt and Meta as key messages too.",
]

# Which fields never have an effect on a host. Its test cannot compare them.
IGNORED_BY = {
    "macos": [],
    "windows": ["modifiers", "repeat"],
    "linux": ["modifiers, except for keys", "repeat", "pixels"],
}

HOST_BITS = {"macos": 1, "windows": 2, "linux": 4}


# ---- From an event to a message ----


def to_u16(value):
    return math.floor(min(1.0, max(0.0, value)) * 65535 + 0.5)


def to_f32(value):
    """The value that is left after storing it in 32 bits."""
    return struct.unpack("<f", struct.pack("<f", value))[0]


def place(event):
    if "x" not in event:
        return {"hasPosition": False, "x": 0, "y": 0}
    return {"hasPosition": True, "x": to_u16(event["x"]), "y": to_u16(event["y"])}


def meaning(event, sequence):
    """What the message for this event must say. `sequence` is used by pointer messages only."""
    kind = event["type"]
    modifiers = event.get("modifiers", 0)
    if kind == "pointer":
        point = {"x": to_u16(event["x"]), "y": to_u16(event["y"]), "sequence": sequence}
        if event["action"] == "move":
            return {"kind": "move", "modifiers": modifiers, **point}
        return {"kind": "button", "down": event["action"] == "down", "modifiers": modifiers, "button": event["button"], **point}
    if kind == "wheel":
        return {
            "kind": "wheel",
            "modifiers": modifiers,
            "pixels": event.get("pixel", True),
            **place(event),
            "dx": to_f32(event["dx"]),
            "dy": to_f32(event["dy"]),
        }
    if kind == "key":
        return {
            "kind": "key",
            "down": event["action"] == "down",
            "modifiers": modifiers,
            "repeat": event["repeat"],
            "code": event["code"],
        }
    if kind == "text":
        return {"kind": "text", "text": event["text"]}
    if kind == "magnify":
        return {"kind": "magnify", "phase": event["phase"], **place(event), "amount": to_f32(event["amount"])}
    raise ValueError(kind)


PHASES = ["begin", "change", "end"]


def encode(m):
    kind = m["kind"]
    if kind == "move":
        return struct.pack("<BBHHI", 1, m["modifiers"], m["x"], m["y"], m["sequence"])
    if kind == "button":
        return struct.pack("<BBBHHI", 2 if m["down"] else 3, m["modifiers"], m["button"], m["x"], m["y"], m["sequence"])
    if kind == "wheel":
        flags = m["pixels"] * 1 + m["hasPosition"] * 2
        return struct.pack("<BBBHHff", 4, m["modifiers"], flags, m["x"], m["y"], m["dx"], m["dy"])
    if kind == "key":
        code = m["code"].encode()
        return struct.pack("<BBBB", 5 if m["down"] else 6, m["modifiers"], m["repeat"], len(code)) + code
    if kind == "text":
        text = m["text"].encode()
        return struct.pack("<BH", 7, len(text)) + text
    if kind == "magnify":
        return struct.pack("<BBBHHf", 8, PHASES.index(m["phase"]), m["hasPosition"], m["x"], m["y"], m["amount"])
    raise ValueError(kind)


def message(channel, means):
    return {"channel": channel, "bytes": encode(means).hex(), "means": means}


class Connection:
    """The messages of one connection, with the rules for channels and sequence numbers."""

    def __init__(self, mouse_open):
        self.mouse_open = mouse_open
        self.sequence = 0
        self.unconfirmed_hover = None
        self.sent = []

    def add(self, channel, event):
        if event["type"] == "pointer":
            self.sequence += 1
        self.sent.append(message(channel, meaning(event, self.sequence)))

    def handle(self, event):
        if event["type"] == "sas":
            self.sent.append({"channel": "input", "text": "sas"})
        elif event["type"] == "pointer":
            hover = event["action"] == "move" and not event["buttons"]
            by_mouse = hover and self.mouse_open
            self.unconfirmed_hover = event if by_mouse else None
            self.add("mouse" if by_mouse else "input", event)
        elif event.get("text") != "" and event.get("code") != "":
            if self.unconfirmed_hover:
                self.add("input", self.unconfirmed_hover)
                self.unconfirmed_hover = None
            self.add("input", event)


def case(name, *events, mouse_open=True, differs_on=None):
    connection = Connection(mouse_open)
    for event in events:
        connection.handle(event)
    return {
        "name": name,
        **({} if mouse_open else {"mouseChannelOpen": False}),
        **({"differsOn": differs_on} if differs_on else {}),
        "events": list(events),
        "sent": connection.sent,
    }


# ---- The events ----


def move(x, y, buttons=0, modifiers=0):
    return {"type": "pointer", "action": "move", "x": x, "y": y, "buttons": buttons, "modifiers": modifiers}


def button(action, number, x=0.25, y=0.75, modifiers=0):
    # `buttons` holds the buttons that are down after this event. Middle and right have their places swapped there.
    held = [1, 4, 2, 8, 16][number] if action == "down" else 0
    return {
        "type": "pointer", "action": action, "x": x, "y": y, "button": number, "buttons": held, "modifiers": modifiers,
    }


def wheel(dx, dy, position=(0.25, 0.75), modifiers=0, **more):
    point = {"x": position[0], "y": position[1]} if position else {}
    return {"type": "wheel", **point, "dx": dx, "dy": dy, "modifiers": modifiers, **more}


def key(action, code, modifiers=0, repeat=False):
    return {"type": "key", "action": action, "code": code, "modifiers": modifiers, "repeat": repeat}


def text(value):
    return {"type": "text", "text": value}


def magnify(phase, amount, position=(0.25, 0.75)):
    point = {"x": position[0], "y": position[1]} if position else {}
    return {"type": "magnify", "phase": phase, **point, "amount": amount}


def cases():
    yield case("move with no button held", move(0.25, 0.75))
    yield case("move to the top left corner", move(0, 0))
    yield case("move to the bottom right corner", move(1, 1))
    yield case("move to the middle: exactly half goes up", move(0.5, 0.5))
    yield case("move past the left and the bottom edge", move(-0.25, 1.5))
    yield case("move by the smallest step: low and high byte", move(1 / 65535, 256 / 65535))
    yield case("move while the mouse channel is not open", move(0.25, 0.75), mouse_open=False)
    yield case("move with the left button held", move(0.25, 0.75, buttons=1))
    for name, bits in (("Shift", 1), ("Control", 2), ("Alt", 4), ("Meta", 8), ("Caps Lock", 16), ("all modifiers", 31)):
        yield case(f"move with {name}", move(0.25, 0.75, modifiers=bits))

    for number, name in enumerate(("left", "middle", "right", "back", "forward")):
        yield case(f"{name} button", button("down", number), button("up", number))
    yield case("button with all modifiers in the corner", button("down", 0, 1, 0, 31), button("up", 0, 0, 1, 31))

    yield case("wheel down", wheel(0, 120))
    yield case("wheel up and to the left, with parts of a pixel", wheel(-12.5, -3.25, modifiers=1))
    yield case("wheel to the right", wheel(40, 0))
    yield case("wheel by less than one pixel", wheel(0.1, -0.1))
    yield case("wheel by a very large step", wheel(-100000, 100000))
    yield case("wheel with no movement", wheel(0, 0))
    yield case("wheel without a position", wheel(3, -7, position=None, modifiers=31))
    yield case("wheel in lines instead of pixels", wheel(1, 3, pixel=False))

    yield case("key press and release", key("down", "KeyA"), key("up", "KeyA"))
    yield case("key held down", key("down", "ArrowDown"), key("down", "ArrowDown", repeat=True), key("up", "ArrowDown"))
    yield case(
        "capital letter: Shift is a key of its own",
        key("down", "ShiftLeft", 1), key("down", "KeyA", 1), key("up", "KeyA", 1), key("up", "ShiftLeft"),
    )
    yield case("key with all modifiers", key("down", "Delete", 31))
    yield case("key with a short name", key("down", "F1"))
    yield case("key with a long name", key("down", "MediaTrackPrevious"))
    yield case("key that no system knows, with the longest name", key("down", "NoSuchKey" + "x" * 246))
    yield case("key without a name: nothing is sent", key("down", ""))

    yield case("text with one letter", text("a"))
    yield case("text with letters of 1, 2, 3 and 4 bytes", text("aé世😀"))
    yield case("text of 258 bytes: low and high byte of the length", text("0123456789abcdef" * 16 + "gh"))
    yield case("longest piece of text: 1024 letters of 3 bytes", text("あ" * 1024))
    yield case("text without letters: nothing is sent", text(""))

    yield case(
        "pinch to zoom in, then out",
        magnify("begin", 0), magnify("change", 0.25), magnify("change", -0.125, (0.75, 0.25)), magnify("end", 0),
    )
    yield case("strongest zoom of one message", magnify("change", math.expm1(4)), magnify("change", math.expm1(-4)))
    yield case("pinch without a position", magnify("begin", 0, None), magnify("change", 0.5, None), magnify("end", 0, None))

    yield case("click after a move", move(0.5, 0.25), button("down", 0, 0.5, 0.25), button("up", 0, 0.5, 0.25))
    yield case("drag", button("down", 0, 0.25, 0.25), move(0.5, 0.75, buttons=1), button("up", 0, 0.5, 0.75))
    for name, event in (
        ("key", key("down", "Enter")), ("text", text("ok")), ("wheel", wheel(0, 10)), ("pinch", magnify("begin", 0)),
    ):
        yield case(f"{name} after a move: the place is sent again first", move(0.5, 0.25), event)

    yield case("Control Alt Delete, on Windows only: a text message", {"type": "sas"})


# ---- The order in which messages arrive ----


def arrival(name, *steps, differs_on=None):
    frames = []
    for number, (kind, sequence, takes_effect) in enumerate(steps):
        # Each message has a place of its own, so that a test can see which one took effect.
        event = {"x": (number + 1) / 8, "y": (number + 1) / 16}
        event = move(**event) if kind == "move" else button(kind, 0, **event)
        means = meaning(event, sequence)
        frames.append({"bytes": encode(means).hex(), "takesEffect": takes_effect, "means": means})
    return {"name": name, **({"differsOn": differs_on} if differs_on else {}), "messages": frames}


def arrivals():
    last = 4294967295
    yield arrival("in order", ("move", 1, True), ("move", 2, True), ("down", 3, True), ("move", 4, True), ("up", 5, True))
    yield arrival("the first number can be any number", ("move", 0x01020304, True), ("move", 0x01020305, True))
    yield arrival("an old move is ignored", ("move", 1, True), ("move", 3, True), ("move", 2, False), ("move", 4, True))
    yield arrival("the same move again is ignored", ("move", 7, True), ("move", 7, False))
    yield arrival("a move from before the click is ignored", ("move", 1, True), ("down", 3, True), ("move", 2, False))
    yield arrival("after the last number comes 1", ("move", last, True), ("move", 1, True), ("move", last, False))
    yield arrival(
        "a late button counts, and does not let an older move back in",
        ("down", 1, True), ("move", 4, True), ("up", 2, True), ("move", 3, False), ("move", 5, True),
        differs_on={"linux": "The older move after the late button moves the pointer back."},
    )


# ---- The same messages for C and C++ ----


def c_bytes(data):
    rows = [data[i:i + 16] for i in range(0, len(data), 16)]
    return "{\n" + "".join("    " + ", ".join(f"0x{b:02x}" for b in row) + ",\n" for row in rows) + "}"


def c_text(value):
    """Three-digit octal, so that no letter after a byte can change it. Short pieces, because compilers limit a line."""
    data = value.encode()
    pieces = [data[i:i + 24] for i in range(0, len(data), 24)] or [b""]
    return "\n        ".join('"' + "".join(chr(b) if chr(b).isalnum() and b < 128 else f"\\{b:03o}" for b in p) + '"' for p in pieces)


def c_fields(m):
    yield "kind", "CONTRACT_" + m["kind"].upper()
    for name, field in (("modifiers", "modifiers"), ("button", "button"), ("x", "x"), ("y", "y")):
        if name in m:
            yield field, str(m[name])
    if "sequence" in m:
        yield "sequence", f"{m['sequence']}u"
    for name, field in (("down", "down"), ("repeat", "repeat"), ("pixels", "pixels"), ("hasPosition", "has_position")):
        if name in m:
            yield field, str(int(m[name]))
    if "phase" in m:
        yield "phase", str(PHASES.index(m["phase"]))
    for name in ("dx", "dy", "amount"):
        if name in m:
            yield name, f"{float(m[name])!r}f"
    for name in ("code", "text"):
        if name in m:
            yield "utf8_length", str(len(m[name].encode()))
            yield "utf8", c_text(m[name])


HEADER_START = """\
/* Made by contract/make-vectors.py from contract/generators/input_frames.py. Do not edit.
 * Copyright (C) 2026 Viet D Nguyen. All rights reserved.
 * This file is also available under AGPL-3.0-only. See contract/LICENSE.
 *
 * The binary messages of input-frames.json, for the C and C++ tests of the hosts. */
#ifndef CONTRACT_VECTORS_H
#define CONTRACT_VECTORS_H

#include <stddef.h>
#include <stdint.h>

typedef enum {
    CONTRACT_MOVE,
    CONTRACT_BUTTON,
    CONTRACT_WHEEL,
    CONTRACT_KEY,
    CONTRACT_TEXT,
    CONTRACT_MAGNIFY
} contract_kind_t;

/* Hosts, for differs_on. */
enum { CONTRACT_ON_MACOS = 1, CONTRACT_ON_WINDOWS = 2, CONTRACT_ON_LINUX = 4 };

/* One message and what it says. A field that its kind does not have is 0. */
typedef struct {
    const char *name;
    const uint8_t *bytes;
    size_t length;
    contract_kind_t kind;
    uint8_t modifiers;
    uint8_t button;
    uint8_t phase; /* 0 begin, 1 change, 2 end */
    uint8_t down;
    uint8_t repeat;
    uint8_t pixels;
    uint8_t has_position;
    uint16_t x;
    uint16_t y;
    uint32_t sequence;
    float dx;
    float dy;
    float amount;
    const char *utf8; /* the text, or the name of the key */
    size_t utf8_length;
    uint8_t takes_effect; /* for contract_arrivals only */
} contract_message_t;

typedef struct {
    const char *name;
    const contract_message_t *messages;
    size_t count;
    unsigned differs_on;
} contract_arrival_t;

#define CONTRACT_COUNT(list) (sizeof(list) / sizeof((list)[0]))
"""

FIELD_ORDER = [
    "kind", "modifiers", "button", "phase", "down", "repeat", "pixels", "has_position", "x", "y", "sequence",
    "dx", "dy", "amount", "utf8", "utf8_length", "takes_effect",
]
DEFAULTS = {"dx": "0.0f", "dy": "0.0f", "amount": "0.0f", "sequence": "0u", "utf8": '""'}


def header(data):
    out = [HEADER_START]
    count = 0

    def row(name, item, takes_effect):
        nonlocal count
        count += 1
        out.append(f"static const uint8_t contract_bytes_{count}[] = {c_bytes(bytes.fromhex(item['bytes']))};\n")
        fields = dict(c_fields(item["means"]), takes_effect=str(int(takes_effect)))
        values = [fields.get(field, DEFAULTS.get(field, "0")) for field in FIELD_ORDER]
        place = f"contract_bytes_{count}, sizeof(contract_bytes_{count})"
        return f"    {{\n        {c_text_name(name)}, {place},\n        " + ", ".join(values) + ",\n    },\n"

    rows = [
        row(f"{c['name']}, message {number}", item, False)
        for c in data["cases"]
        for number, item in enumerate(c["sent"], 1)
        if "bytes" in item
    ]
    out.append("static const contract_message_t contract_input[] = {\n" + "".join(rows) + "};\n")

    lists = []
    for index, item in enumerate(data["arrivals"], 1):
        rows = [row(f"{item['name']}, message {n}", m, m["takesEffect"]) for n, m in enumerate(item["messages"], 1)]
        out.append(f"static const contract_message_t contract_arrival_{index}[] = {{\n" + "".join(rows) + "};\n")
        bits = sum(HOST_BITS[host] for host in item.get("differsOn", {}))
        name = f"contract_arrival_{index}"
        lists.append(f"    {{{c_text_name(item['name'])}, {name}, CONTRACT_COUNT({name}), {bits}u}},\n")
    out.append("static const contract_arrival_t contract_arrivals[] = {\n" + "".join(lists) + "};\n")
    out.append("#endif\n")
    return "\n".join(out)


def c_text_name(name):
    if not name.isascii() or '"' in name or "\\" in name:
        raise ValueError(f"use plain letters in the name of a case: {name}")
    return f'"{name}"'


def build():
    data = {"about": ABOUT, "ignoredBy": IGNORED_BY, "cases": list(cases()), "arrivals": list(arrivals())}
    return {"input-frames.json": data, "contract_vectors.h": header(data)}
