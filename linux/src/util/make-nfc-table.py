#!/usr/bin/env python3
"""Writes tr_nfc_table.h from the Unicode data of Python. Run it by hand; the result is checked in."""

from pathlib import Path
import unicodedata as u

pairs, only, marks = [], [], []
for cp in range(0x80, 0x10000):
    ch = chr(cp)
    if u.combining(ch):
        if marks and marks[-1][0] + marks[-1][1] == cp and marks[-1][2] == u.combining(ch):
            marks[-1][1] += 1
        else:
            marks.append([cp, 1, u.combining(ch)])
    parts = u.decomposition(ch).split()
    if not parts or parts[0].startswith('<') or 0xF900 <= cp <= 0xFAFF:
        continue
    row = (cp, int(parts[0], 16), int(parts[1], 16) if len(parts) > 1 else 0)
    (pairs if u.normalize('NFC', ch) == ch else only).append(row)


def lines(rows, per):
    text = ['{%s},' % ','.join('0x%x' % n for n in row) for row in rows]
    return '\n'.join('    ' + ' '.join(text[i:i + per]) for i in range(0, len(text), per))


Path(__file__).with_name('tr_nfc_table.h').write_text(f'''/* Made by make-nfc-table.py. Do not edit. */
#pragma once

#include <stdint.h>

/* Letter, then the two characters it is made of. */
static const uint16_t NFC_PAIRS[][3] = {{
{lines(pairs, 5)}
}};

/* The same for letters that are only taken apart. The second part may be 0. */
static const uint16_t NFC_ONLY_APART[][3] = {{
{lines(only, 5)}
}};

/* First character, count and class of the marks that follow a letter. */
static const uint16_t NFC_MARKS[][3] = {{
{lines(marks, 6)}
}};
''')
print(len(pairs), len(only), len(marks))
