"""Find personal data in this repo before it is published.

The repo is public and GitHub Pages publishes ``main``, so the only identifying
data allowed is the store's public information, listed in ``ALLOWED``. The
scans cover file contents, path names, ref names, commit identities, commit
messages and annotated tags. A finding names its location and rule, never the
matched text, because the CI logs of a public repo are public.
"""

import base64
import binascii
import html
import re
import struct
import subprocess
import sys
import unicodedata
import urllib.parse
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

# One entry per rule id. A reviewed false positive is one literal added to its
# rule's set, with a comment that names the reason, after the owner's go.
ALLOWED: dict[str, frozenset[str]] = {
    "email": frozenset(
        {
            "dimtao-changwon@users.noreply.github.com",  # the store's commit address
            "noreply@anthropic.com",  # Claude's commit and co-author address
            "noreply@github.com",  # GitHub's committer on a web merge
            # The store manager's GitHub account, the author of her merged pull requests.
            "371351775+ssm1977@users.noreply.github.com",
        }
    ),
    # "ssm1977" is the store manager's GitHub account (owner's go, 2026-12-20).
    "identity-name": frozenset({"딤타오 창원점", "Claude", "GitHub", "ssm1977"}),
    # The store's two listed numbers (KakaoMap, 다이닝코드), as digits.
    "phone": frozenset({"0552627771", "050714915105"}),
    "resident-number": frozenset(),
    "business-number": frozenset(),
    "card-number": frozenset(),
    "account-number": frozenset(),
    # The store's address (KakaoMap), compared with all whitespace removed.
    "road-address": frozenset({"단정로25"}),
    "lot-address": frozenset({"상남동22-7"}),
    "apartment-unit": frozenset(),
    "private-link": frozenset(),
    "local-path": frozenset(),
    # The store's GitHub organization, and the gitleaks release URL in CI.
    "github-account": frozenset({"dimtao-changwon", "gitleaks", "ssm1977"}),
    "image-metadata": frozenset(),
}

NOT_EMAIL_SUFFIXES = frozenset(
    {"png", "jpg", "jpeg", "webp", "gif", "svg", "css", "js", "html"}
)

# Built from parts, so this file does not match its own rules.
XMP_MARKERS = ("<x:" + "xmpmeta", "http://ns.adobe.com/" + "xap/1.0/")
EXIF_MARKER = b"Exif" + b"\x00\x00"

PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"
JPEG_SIGNATURE = b"\xff\xd8"
# Chunks that hold pixels, colour and layout. Any other chunk can carry text,
# so it counts as metadata.
PNG_PIXEL_CHUNKS = frozenset(
    {
        b"IHDR",
        b"PLTE",
        b"IDAT",
        b"IEND",
        b"tRNS",
        b"gAMA",
        b"cHRM",
        b"sRGB",
        b"iCCP",
        b"bKGD",
        b"pHYs",
        b"sBIT",
    }
)
WEBP_PIXEL_CHUNKS = frozenset(
    {b"VP8 ", b"VP8L", b"VP8X", b"ALPH", b"ANIM", b"ANMF", b"ICCP"}
)
# APP1 (Exif, XMP), APP3 to APP13, APP15 and COM; APP0 (JFIF), APP2 (ICC
# colour) and APP14 (Adobe colour flags) hold no personal data.
JPEG_METADATA_MARKERS = frozenset({0xE1, *range(0xE3, 0xEE), 0xEF, 0xFE})

IDENT_PATTERN = re.compile(r"(?P<name>.*) <(?P<email>[^<>]*)> \d+ [+-]\d{4}")
WHITESPACE = re.compile(r"\s")
# Characters a browser does not show: zero-width spaces and joiners, the soft hyphen.
INVISIBLE = re.compile("[\u00ad\u200b-\u200d\u2060\ufeff]")
EMBEDDED_IMAGE = re.compile(r"data:image/[\w.+-]+;base64,([A-Za-z0-9+/=]+)")
# Header lines of a commit or tag that hold only object ids and types.
OBJECT_FIELDS = frozenset({"tree", "parent", "object", "type"})
# Between the groups of a phone number: nothing, or one space, dot or dash
# (hyphen, en dash, em dash) with spaces around it.
PHONE_SEPARATOR = r"(?:\s*[-.\u2010-\u2015]\s*|\s)?"


@dataclass(frozen=True)
class Finding:
    """One rule hit at one location; it never holds the matched text."""

    location: str
    rule: str
    term_line: int | None

    def __str__(self) -> str:
        if self.term_line is None:
            return f"{self.location}: {self.rule}"
        return f"{self.location}: {self.rule} term #{self.term_line}"


@dataclass(frozen=True)
class PrivateTerm:
    """A term from the owner's private list: its line there and its folded text."""

    line: int
    text: str


@dataclass(frozen=True)
class TextRule:
    """A pattern, the value compared with ``ALLOWED``, and a test that the match counts."""

    name: str
    pattern: re.Pattern[str]
    key: Callable[[re.Match[str]], str]
    counts: Callable[[re.Match[str]], bool]


class MalformedImageError(ValueError):
    """An image whose chunks or segments run past the end of the file."""


def _whole(match: re.Match[str]) -> str:
    return match.group(0)


def _squeezed(match: re.Match[str]) -> str:
    return WHITESPACE.sub("", match.group(0))


def _lowered(match: re.Match[str]) -> str:
    return match.group(0).lower()


def _phone_digits(match: re.Match[str]) -> str:
    digits = re.sub(r"\D", "", match.group(0))
    if match.group(0).startswith("+"):
        return "0" + digits[2:].lstrip("0")
    return digits


def _road_key(match: re.Match[str]) -> str:
    return WHITESPACE.sub("", match.group(1) + match.group(2))


def _owner(match: re.Match[str]) -> str:
    return next(group for group in match.groups() if group is not None).lower()


def _always(match: re.Match[str]) -> bool:
    return True


def _is_email(match: re.Match[str]) -> bool:
    return match.group(0).rsplit(".", 1)[1].lower() not in NOT_EMAIL_SUFFIXES


def _passes_luhn(match: re.Match[str]) -> bool:
    digits = [int(d) for d in re.sub(r"\D", "", match.group(0))]
    total = 0
    for position, digit in enumerate(reversed(digits)):
        if position % 2:
            digit *= 2
            if digit > 9:
                digit -= 9
        total += digit
    return total % 10 == 0


TEXT_RULES = (
    TextRule(
        "email",
        re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}"),
        _lowered,
        _is_email,
    ),
    TextRule(
        "phone",
        re.compile(
            r"(?<![\d+])(?:\+82[-.\s]?(?:\(0\)\s?)?\(?|\(?0)"
            r"(?:1[016789]|2|[3-6][1-5]|50[2-8]|70|80)\)?"
            rf"{PHONE_SEPARATOR}\d{{3,4}}{PHONE_SEPARATOR}\d{{4}}(?!\d)"
        ),
        _phone_digits,
        _always,
    ),
    TextRule(
        "resident-number",
        re.compile(
            r"(?<!\d)\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])[-\s]?[1-8]\d{6}(?!\d)"
        ),
        _whole,
        _always,
    ),
    TextRule(
        "business-number",
        re.compile(r"(?<!\d)\d{3}-\d{2}-\d{5}(?!\d)"),
        _whole,
        _always,
    ),
    TextRule(
        "card-number",
        # Card numbers start with 2 to 6 or 9 (Korean domestic cards); the first digit
        # and the Luhn check keep SVG coordinates such as "1000 2000 3000 4000" out.
        re.compile(r"(?<!\d)[2-69]\d{3}(?:[- .]?\d{4}){3}(?!\d)"),
        _whole,
        _passes_luhn,
    ),
    TextRule(
        "account-number",
        re.compile(
            r"(?<!\d)(?:\d{3,6}-\d{2,6}-\d{5,7}(?:-\d{1,3})?|\d{3}-\d{4}-\d{4}-\d{2})(?!\d)"
        ),
        _whole,
        _always,
    ),
    TextRule(
        "road-address",
        # (?<!으) skips the particle 으로 ("식사시 기본으로 2개"), which reads like a road name.
        re.compile(
            r"[가-힣]+(?:시|군|구)\s(?:[가-힣]+(?:구|군)\s)?([가-힣0-9]+(?<!으)(?:대로|로|길))"
            r"\s?(\d{1,4}(?:-\d{1,4})?)(?![\dA-Za-z가-힣])"
        ),
        _road_key,
        _always,
    ),
    TextRule(
        "lot-address",
        re.compile(r"[가-힣]{1,10}동\s?\d{1,4}-\d{1,4}(?=번지|[^\d가-힣]|$)"),
        _squeezed,
        _always,
    ),
    TextRule("apartment-unit", re.compile(r"\d{1,4}동\s?\d{1,4}호"), _whole, _always),
    TextRule(
        "private-link",
        re.compile(
            r"(?:drive|docs|photos)\.google\.com|photos\.app\.goo\.gl", re.IGNORECASE
        ),
        _whole,
        _always,
    ),
    TextRule(
        "local-path",
        re.compile(r"(?<![\w.-])(?:/(?:Users|home)/|[A-Za-z]:\\Users\\)[^\s/\\\"'<>]+"),
        _whole,
        _always,
    ),
    TextRule(
        "github-account",
        re.compile(
            r"github\.com[/:]([A-Za-z0-9-]+)|([A-Za-z0-9-]+)\.github\.io"
            r"|raw\.githubusercontent\.com/([A-Za-z0-9-]+)",
            re.IGNORECASE,
        ),
        _owner,
        _always,
    ),
    TextRule(
        "image-metadata",
        re.compile("|".join(re.escape(marker) for marker in XMP_MARKERS)),
        _whole,
        _always,
    ),
)


def load_private_terms(path: Path) -> tuple[PrivateTerm, ...]:
    """Read the owner's private list: one term per line, ``#`` comments and blank lines skipped."""
    terms = []
    for number, raw in enumerate(
        path.read_text(encoding="utf-8-sig").splitlines(), start=1
    ):
        text = unicodedata.normalize("NFKC", raw).strip()
        if not text or text.startswith("#"):
            continue
        if "#" in text:
            raise ValueError(
                f"line {number} of the private list {path} holds a '#' after its term; "
                "put the comment on a line of its own"
            )
        terms.append(PrivateTerm(number, text.casefold()))
    if not terms:
        raise ValueError(
            f"the private list {path} holds no term; add one term per line"
        )
    return tuple(terms)


def _term_findings(
    location: str, folded: str, private_terms: tuple[PrivateTerm, ...]
) -> list[Finding]:
    return [
        Finding(location, "private-term", term.line)
        for term in private_terms
        if term.text in folded
    ]


def _readings(line: str) -> tuple[str, ...]:
    """Return the line as written and, when it differs, as a browser shows it.

    The second reading has HTML entities and percent escapes decoded and invisible
    characters removed.
    """
    shown = INVISIBLE.sub("", html.unescape(urllib.parse.unquote(line)))
    return (line,) if shown == line else (line, shown)


def scan_text(
    location: str, text: str, private_terms: tuple[PrivateTerm, ...]
) -> list[Finding]:
    """Run every text rule and private term on each line; one finding per rule per line."""
    findings = []
    lines = unicodedata.normalize("NFKC", text).splitlines()
    for number, line in enumerate(lines, start=1):
        where = f"{location}:{number}"
        readings = _readings(line)
        for rule in TEXT_RULES:
            if any(
                rule.counts(match) and rule.key(match) not in ALLOWED[rule.name]
                for reading in readings
                for match in rule.pattern.finditer(reading)
            ):
                findings.append(Finding(where, rule.name, None))
        findings.extend(
            _term_findings(where, "\n".join(readings).casefold(), private_terms)
        )
    return findings


def scan_identity(
    location: str, ident: str, private_terms: tuple[PrivateTerm, ...]
) -> list[Finding]:
    """Check a git identity (``Name <email> time zone``) against the allowed names and emails."""
    parsed = IDENT_PATTERN.fullmatch(ident.strip())
    if parsed is None:
        raise ValueError(
            f"{location}: the identity line does not have the form 'Name <email> time zone'"
        )
    name = unicodedata.normalize("NFKC", parsed["name"])
    email = parsed["email"].lower()
    findings = []
    if name not in ALLOWED["identity-name"]:
        findings.append(Finding(location, "identity-name", None))
    if email not in ALLOWED["email"]:
        findings.append(Finding(location, "email", None))
    findings.extend(
        _term_findings(location, f"{name} {email}".casefold(), private_terms)
    )
    return findings


def _unpack(fmt: str, data: bytes, offset: int) -> tuple[Any, ...]:
    try:
        return struct.unpack_from(fmt, data, offset)
    except struct.error as error:
        raise MalformedImageError(
            "a chunk or segment header runs past the end of the file"
        ) from error


def _png_chunk_types(data: bytes) -> list[bytes]:
    kinds = []
    offset = len(PNG_SIGNATURE)
    while True:
        length, kind = _unpack(">I4s", data, offset)
        offset += 12 + length
        if offset > len(data):
            raise MalformedImageError("a PNG chunk runs past the end of the file")
        kinds.append(kind)
        if kind == b"IEND":
            if offset != len(data):
                raise MalformedImageError("bytes follow the PNG end chunk")
            return kinds


def _jpeg_scan_end(data: bytes, offset: int) -> int:
    """Return where the compressed image data that starts at ``offset`` ends.

    Inside that data 0xFF is followed by 0x00 or a restart marker (0xD0 to 0xD7);
    any other byte after 0xFF starts the next segment.
    """
    while True:
        offset = data.find(b"\xff", offset)
        if offset == -1 or offset + 1 >= len(data):
            raise MalformedImageError("the JPEG image data has no end marker")
        following = data[offset + 1]
        if following == 0x00 or 0xD0 <= following <= 0xD7:
            offset += 2
        elif following == 0xFF:
            offset += 1
        else:
            return offset


def _jpeg_markers(data: bytes) -> list[int]:
    markers: list[int] = []
    offset = len(JPEG_SIGNATURE)
    while True:
        prefix, marker = _unpack(">BB", data, offset)
        if prefix != 0xFF:
            raise MalformedImageError("a JPEG segment does not start with 0xFF")
        if marker == 0xFF:
            offset += 1
            continue
        if marker == 0xD9:
            if offset + 2 != len(data):
                raise MalformedImageError("bytes follow the JPEG end marker")
            return markers
        if marker == 0x01 or 0xD0 <= marker <= 0xD7:
            offset += 2
            continue
        (length,) = _unpack(">H", data, offset + 2)
        offset += 2 + length
        if length < 2 or offset > len(data):
            raise MalformedImageError("a JPEG segment runs past the end of the file")
        markers.append(marker)
        if marker == 0xDA:
            offset = _jpeg_scan_end(data, offset)


def _webp_chunk_types(data: bytes) -> list[bytes]:
    kinds = []
    offset = 12
    while offset < len(data):
        kind, size = _unpack("<4sI", data, offset)
        end = offset + 8 + size
        if end > len(data):
            raise MalformedImageError("a WebP chunk runs past the end of the file")
        kinds.append(kind)
        offset = end + size % 2
    return kinds


def _is_webp(data: bytes) -> bool:
    return data[:4] == b"RIFF" and data[8:12] == b"WEBP"


def _is_image(data: bytes) -> bool:
    return (
        data.startswith(PNG_SIGNATURE)
        or data.startswith(JPEG_SIGNATURE)
        or _is_webp(data)
    )


def _image_has_metadata(data: bytes) -> bool:
    if data.startswith(PNG_SIGNATURE):
        in_structure = any(
            kind not in PNG_PIXEL_CHUNKS for kind in _png_chunk_types(data)
        )
    elif data.startswith(JPEG_SIGNATURE):
        in_structure = any(
            marker in JPEG_METADATA_MARKERS for marker in _jpeg_markers(data)
        )
    else:
        in_structure = any(
            kind not in WEBP_PIXEL_CHUNKS for kind in _webp_chunk_types(data)
        )
    markers = (EXIF_MARKER, *(marker.encode() for marker in XMP_MARKERS))
    return in_structure or any(marker in data for marker in markers)


def scan_blob(
    location: str, data: bytes, private_terms: tuple[PrivateTerm, ...]
) -> list[Finding]:
    """Scan file content: PNG, JPEG and WebP for metadata, UTF-8 text by the text rules.

    Any other file is ``unreviewed-file-type``, because no rule can read it.
    """
    if _is_image(data):
        try:
            has_metadata = _image_has_metadata(data)
        except MalformedImageError:
            return [Finding(location, "unreviewed-file-type", None)]
        findings = [Finding(location, "image-metadata", None)] if has_metadata else []
        lowered = data.lower()
        findings.extend(
            Finding(location, "private-term", term.line)
            for term in private_terms
            if term.text.encode() in lowered
        )
        return findings
    if b"\0" in data:
        return [Finding(location, "unreviewed-file-type", None)]
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return [Finding(location, "unreviewed-file-type", None)]
    findings = scan_text(location, text, private_terms)
    for number, line in enumerate(text.splitlines(), start=1):
        for match in EMBEDDED_IMAGE.finditer(line):
            where = f"{location}:{number} embedded image"
            try:
                payload = base64.b64decode(match.group(1), validate=True)
            except binascii.Error:
                findings.append(Finding(where, "unreviewed-file-type", None))
                continue
            findings.extend(scan_blob(where, payload, private_terms))
    return findings


# A replace ref would show the scan a stand-in while a push sends the real commit.
GIT = ("git", "--no-replace-objects")


@dataclass(frozen=True)
class TreeChange:
    """One entry of ``git diff --raw`` or ``git log --raw``: new mode, new object, path, status."""

    mode: str
    obj: str
    path: str
    status: str


def _git(repo: Path, *args: str) -> bytes:
    return subprocess.run(
        [*GIT, "-C", str(repo), *args], check=True, stdout=subprocess.PIPE
    ).stdout


def _read_objects(repo: Path, names: list[str]) -> dict[str, bytes]:
    """Read many objects through one ``git cat-file --batch`` process."""
    output = subprocess.run(
        [*GIT, "-C", str(repo), "cat-file", "--batch"],
        input="".join(f"{name}\n" for name in names).encode(),
        check=True,
        stdout=subprocess.PIPE,
    ).stdout
    objects = {}
    offset = 0
    for name in names:
        end = output.index(b"\n", offset)
        header = output[offset:end].decode("utf-8").split(" ")
        if len(header) != 3:
            raise ValueError(f"git cat-file could not read object {name}")
        start = end + 1
        size = int(header[2])
        objects[name] = output[start : start + size]
        offset = start + size + 1
    return objects


def _change(meta: str, path: bytes) -> TreeChange:
    _, mode, _, obj, status = meta.lstrip("\n")[1:].split(" ")
    return TreeChange(mode, obj, path.decode("utf-8"), status)


def _staged_changes(repo: Path) -> list[TreeChange]:
    tokens = _git(
        repo,
        "diff",
        "--cached",
        "--raw",
        "-z",
        "--no-abbrev",
        "--no-renames",
        "--ignore-submodules=none",
    ).split(b"\0")
    changes = [
        _change(meta.decode("utf-8"), path)
        for meta, path in zip(tokens[0::2], tokens[1::2])
    ]
    return [change for change in changes if change.status != "D"]


def _commit_changes(repo: Path) -> list[tuple[str, list[TreeChange]]]:
    """List every commit on every ref, newest first, with what it adds or changes.

    Each commit is compared with its first parent and a root commit with the empty
    tree, so every path and blob of every commit appears at least once.
    """
    output = _git(
        repo,
        "log",
        "--all",
        "--raw",
        "-z",
        "--no-abbrev",
        "--no-renames",
        "--root",
        "--diff-merges=first-parent",
        "--ignore-submodules=none",
        "--format=%x01%H",
    )
    commits: list[tuple[str, list[TreeChange]]] = []
    tokens = iter(output.split(b"\0"))
    for token in tokens:
        text = token.decode("utf-8").lstrip("\n")
        if text.startswith("\x01"):
            commits.append((text[1:], []))
        elif text.startswith(":"):
            change = _change(text, next(tokens))
            if change.status != "D":
                commits[-1][1].append(change)
        elif text:
            raise ValueError(
                f"git log printed a token of {len(text)} characters where a commit or entry belongs"
            )
    return commits


def _label_names(
    kind: str, names: list[str], private_terms: tuple[PrivateTerm, ...]
) -> tuple[dict[str, str], list[Finding]]:
    """Scan path or ref names; a name with a finding is shown by its number, never by its text."""
    labels = {}
    findings = []
    for number, name in enumerate(names, start=1):
        name_findings = scan_text(f"{kind} #{number} name", name, private_terms)
        labels[name] = f"{kind} #{number}" if name_findings else name
        findings.extend(name_findings)
    return labels, findings


def _scan_header(
    location: str,
    raw: bytes,
    identity_fields: tuple[str, ...],
    private_terms: tuple[PrivateTerm, ...],
) -> list[Finding]:
    """Scan a commit or tag object: its identity lines, its other header lines, its message.

    Object ids and signature blocks are skipped; every other header line, such as
    the tag that git embeds in the commit that merges it, is read as text.
    """
    header, _, message = raw.decode("utf-8").partition("\n\n")
    findings = []
    other_lines = []
    in_signature = False
    for line in header.splitlines():
        if line.startswith(" "):
            if not in_signature:
                other_lines.append(line)
            continue
        field, _, value = line.partition(" ")
        in_signature = field.startswith("gpgsig")
        if field in identity_fields:
            findings.extend(scan_identity(f"{location} {field}", value, private_terms))
        elif field not in OBJECT_FIELDS and not in_signature:
            other_lines.append(value)
    findings.extend(
        scan_text(f"{location} header", "\n".join(other_lines), private_terms)
    )
    findings.extend(scan_text(f"{location} message", message, private_terms))
    return findings


def _tag_target_type(raw: bytes) -> str:
    header = raw.decode("utf-8").partition("\n\n")[0]
    for line in header.splitlines():
        field, _, value = line.partition(" ")
        if field == "type":
            return value
    raise ValueError("a tag object has no type line")


def _scan_blobs(
    repo: Path, blob_locations: dict[str, str], private_terms: tuple[PrivateTerm, ...]
) -> list[Finding]:
    contents = _read_objects(repo, list(blob_locations))
    return [
        finding
        for obj, location in blob_locations.items()
        for finding in scan_blob(location, contents[obj], private_terms)
    ]


def scan_staged(repo: Path, private_terms: tuple[PrivateTerm, ...]) -> list[Finding]:
    """Scan what the next commit would hold: staged paths and contents, and the commit identities."""
    changes = _staged_changes(repo)
    labels, findings = _label_names(
        "path", [change.path for change in changes], private_terms
    )
    blob_locations: dict[str, str] = {}
    for change in changes:
        if change.mode == "160000":
            findings.append(Finding(labels[change.path], "submodule", None))
        else:
            blob_locations.setdefault(change.obj, labels[change.path])
    findings.extend(_scan_blobs(repo, blob_locations, private_terms))
    for role in ("author", "committer"):
        ident = _git(repo, "var", f"GIT_{role.upper()}_IDENT").decode("utf-8")
        findings.extend(scan_identity(f"staged {role}", ident, private_terms))
    return findings


def scan_history(repo: Path, private_terms: tuple[PrivateTerm, ...]) -> list[Finding]:
    """Scan every ref name, commit (identities, message, paths, contents) and annotated tag."""
    refs = [
        line.split(" ", 2)
        for line in _git(
            repo, "for-each-ref", "--format=%(objecttype) %(objectname) %(refname)"
        )
        .decode("utf-8")
        .splitlines()
    ]
    ref_labels, findings = _label_names(
        "ref", [ref for _, _, ref in refs], private_terms
    )
    tags = [(ref_labels[ref], obj) for kind, obj, ref in refs if kind == "tag"]
    findings.extend(
        Finding(ref_labels[ref], "ref-not-a-commit", None)
        for kind, _, ref in refs
        if kind not in ("commit", "tag")
    )
    commits = _commit_changes(repo)
    paths = list(dict.fromkeys(c.path for _, changes in commits for c in changes))
    path_labels, path_findings = _label_names("path", paths, private_terms)
    findings.extend(path_findings)
    headers = _read_objects(
        repo, [sha for sha, _ in commits] + [obj for _, obj in tags]
    )
    for label, obj in tags:
        findings.extend(
            _scan_header(f"tag {label}", headers[obj], ("tagger",), private_terms)
        )
        if _tag_target_type(headers[obj]) != "commit":
            findings.append(Finding(f"tag {label}", "ref-not-a-commit", None))
    blob_locations: dict[str, str] = {}
    for sha, changes in commits:
        short = sha[:12]
        findings.extend(
            _scan_header(
                f"commit {short}", headers[sha], ("author", "committer"), private_terms
            )
        )
        for change in changes:
            location = f"commit {short} {path_labels[change.path]}"
            if change.mode == "160000":
                findings.append(Finding(location, "submodule", None))
            else:
                blob_locations.setdefault(change.obj, location)
    findings.extend(_scan_blobs(repo, blob_locations, private_terms))
    return findings


SCANS: dict[str, Callable[[Path, tuple[PrivateTerm, ...]], list[Finding]]] = {
    "staged": scan_staged,
    "history": scan_history,
}


def run(mode: str, repo: Path, private_terms: tuple[PrivateTerm, ...]) -> int:
    """Print one line per finding, a summary on stderr, and return the exit code (0 clean, 1 found)."""
    findings = SCANS[mode](repo, private_terms)
    for finding in findings:
        print(finding)
    if not findings:
        print(f"pii_check {mode}: no personal data found", file=sys.stderr)
        return 0
    print(
        f"pii_check {mode}: {len(findings)} finding(s). Remove the personal data; only the store's "
        "public information may enter this repo. A new allowed value needs the owner's go.",
        file=sys.stderr,
    )
    if any(finding.rule == "image-metadata" for finding in findings):
        print(
            "Strip the image's metadata (location, camera and author fields), then stage it again.",
            file=sys.stderr,
        )
    if mode == "history":
        print(
            "If a finding is in a commit already pushed, tell the owner: a new commit does not remove it.",
            file=sys.stderr,
        )
    return 1
