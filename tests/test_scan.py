"""Tests for pii_check.scan.

Strings shaped like personal data are joined from parts at run time, so this
file never holds a match and passes its own self-scan.
"""

import base64
import struct
import subprocess
import zlib
from pathlib import Path

import pytest

from pii_check import scan

REPO_ROOT = Path(__file__).resolve().parents[1]
NO_TERMS: tuple[scan.PrivateTerm, ...] = ()
STORE_NAME = "딤타오 창원점"
STORE_EMAIL = "dimtao-changwon@users.noreply.github.com"


def j(*parts: str) -> str:
    return "".join(parts)


def rules(text: str) -> set[str]:
    return {finding.rule for finding in scan.scan_text("f", text, NO_TERMS)}


@pytest.mark.parametrize(
    ("text", "rule"),
    [
        (j("hong", "@", "example", ".com"), "email"),
        (j("010", "-1234", "-5678"), "phone"),
        (j("０１０", "－１２３４", "－５６７８"), "phone"),
        (j("+82 ", "10-1234", "-5678"), "phone"),
        (j("(02) ", "123-", "4567"), "phone"),
        (j("010 - ", "9876 - ", "5432"), "phone"),
        (j("010", "\u2013", "9876", "\u2013", "5432"), "phone"),
        (j("+82 ", "(0)10-", "9876-", "5432"), "phone"),
        (j("900101", "-1234567"), "resident-number"),
        (j("123", "-45-", "67890"), "business-number"),
        (j("4111 ", "1111 ", "1111 ", "1111"), "card-number"),
        (j("2221 ", "0000 ", "0000 ", "0009"), "card-number"),
        (j("41111111", "11111111"), "card-number"),
        (j("4111.", "1111.", "1111.", "1111"), "card-number"),
        (j("hong", "&#64;", "example", ".com"), "email"),
        (j("mailto:hong", "%40", "example", ".com"), "email"),
        (j("010", "&#45;1234", "&#45;5678"), "phone"),
        (j("010-12", "\u200b", "34-5678"), "phone"),
        (j("/Us", "ers/홍길동/x"), "local-path"),
        (j("C:", "\\Us", "ers\\홍길동"), "local-path"),
        (j("https://someone", ".github", ".io/x"), "github-account"),
        (
            j("https://raw.github", "usercontent.com/someone/r/main/x.png"),
            "github-account",
        ),
        (j("git@github", ".com:someone/repo.git"), "github-account"),
        (j("123", "-456789", "-01234"), "account-number"),
        (j("301", "-1234-", "5678-11"), "account-number"),
        (j("서울시 ", "강남구 ", "테헤란로 ", "123"), "road-address"),
        (j("역삼동 ", "123-45"), "lot-address"),
        (j("101", "동 ", "1203호"), "apartment-unit"),
        (j("https://drive", ".google", ".com/file/d/x"), "private-link"),
        (j("https://photos.app", ".goo.gl/x"), "private-link"),
        (j("/Us", "ers/someone/x"), "local-path"),
        (j("file:///ho", "me/someone/x"), "local-path"),
        (j("C:", "\\Us", "ers\\someone"), "local-path"),
        (j("https://github", ".com/someone"), "github-account"),
        (j("<x:", "xmpmeta>"), "image-metadata"),
        # Known limit kept on purpose: "-시" as "when" reads as a city.
        (j("포장시 ", "개별로 ", "2"), "road-address"),
    ],
)
def test_rule_flags(text: str, rule: str) -> None:
    assert rule in rules(text)


@pytest.mark.parametrize(
    "text",
    [
        "photo@2x.png",
        "2025-02-17",
        "1234-5678",
        j("900101", "-0234567"),
        j("901301", "-1234567"),
        "1000 2000 3000 4000",
        j("4111 ", "1111 ", "1111 ", "1112"),
        "식사시 기본으로 2개",
        "https://example.com/home/page",
        "actions/checkout@v7",
        "Gothic+A1:wght@400;600;800",
    ],
)
def test_near_misses_pass(text: str) -> None:
    assert rules(text) == set()


@pytest.mark.parametrize(
    "text",
    [
        "055-262-7771",
        "tel:055-262-7771",
        '"telephone": "+82-55-262-7771"',
        "0507-1491-5105",
        "경남 창원시 성산구 단정로 25",
        "창원시 성산구 단정로 25, 2층",
        "상남동 22-7",
        "상남동 22-7번지",
        "https://github.com/dimtao-changwon",
        "https://github.com/gitleaks/gitleaks/releases",
        "Co-Authored-By: Claude <noreply@anthropic.com>",
        STORE_EMAIL,
    ],
)
def test_store_public_info_passes(text: str) -> None:
    assert rules(text) == set()


def test_site_passes() -> None:
    assert (
        scan.scan_blob("index.html", (REPO_ROOT / "index.html").read_bytes(), NO_TERMS)
        == []
    )


def test_finding_has_line_number() -> None:
    text = j("hello\n", "call ", "010-1234", "-5678")
    assert [str(f) for f in scan.scan_text("a.txt", text, NO_TERMS)] == [
        "a.txt:2: phone"
    ]


def test_private_term_reports_its_line_not_its_text(tmp_path: Path) -> None:
    listing = tmp_path / "terms.txt"
    listing.write_text("# family\n\nSecretName\n", encoding="utf-8")
    terms = scan.load_private_terms(listing)
    findings = scan.scan_text("a.txt", "hello SECRETNAME", terms)
    assert [str(f) for f in findings] == ["a.txt:1: private-term term #3"]


def test_private_list_without_terms_is_an_error(tmp_path: Path) -> None:
    listing = tmp_path / "terms.txt"
    listing.write_text("# only a comment\n\n", encoding="utf-8")
    with pytest.raises(ValueError, match="holds no term"):
        scan.load_private_terms(listing)


def test_missing_private_list_is_an_error(tmp_path: Path) -> None:
    with pytest.raises(FileNotFoundError):
        scan.load_private_terms(tmp_path / "missing.txt")


def test_identity_rules() -> None:
    clean = f"{STORE_NAME} <{STORE_EMAIL}> 1734567890 +0900"
    assert scan.scan_identity("x", clean, NO_TERMS) == []
    other = j("Hong ", "Gildong <hong", "@", "example", ".com> 1734567890 +0900")
    assert {f.rule for f in scan.scan_identity("x", other, NO_TERMS)} == {
        "identity-name",
        "email",
    }
    with pytest.raises(ValueError, match="does not have the form"):
        scan.scan_identity("x", "not an identity", NO_TERMS)


def png(*chunks: tuple[bytes, bytes]) -> bytes:
    body = b"".join(
        struct.pack(">I", len(data))
        + kind
        + data
        + struct.pack(">I", zlib.crc32(kind + data))
        for kind, data in chunks
    )
    return scan.PNG_SIGNATURE + body


def jpeg(*segments: tuple[int, bytes]) -> bytes:
    body = b"".join(
        bytes([0xFF, marker]) + struct.pack(">H", len(data) + 2) + data
        for marker, data in segments
    )
    return scan.JPEG_SIGNATURE + body + b"\xff\xda\x00\x02" + b"\x12\x34" + b"\xff\xd9"


def webp(*chunks: tuple[bytes, bytes]) -> bytes:
    body = b"".join(
        kind + struct.pack("<I", len(data)) + data + b"\0" * (len(data) % 2)
        for kind, data in chunks
    )
    return b"RIFF" + struct.pack("<I", len(body) + 4) + b"WEBP" + body


IHDR = (b"IHDR", b"\0" * 13)
IDAT = (b"IDAT", b"\x78\x9c\x00")
IEND = (b"IEND", b"")
# A comment segment placed after the image data instead of before it.
JPEG_COMMENT_AFTER_SCAN = (
    scan.JPEG_SIGNATURE
    + b"\xff\xda\x00\x02\x12\x34"
    + b"\xff\xfe\x00\x05abc"
    + b"\xff\xd9"
)


@pytest.mark.parametrize(
    ("data", "rule"),
    [
        (png(IHDR, (b"tEXt", b"Author\0x"), IDAT, IEND), "image-metadata"),
        (png(IHDR, (b"eXIf", b"MM\0*"), IDAT, IEND), "image-metadata"),
        (jpeg((0xE0, b"JFIF\0"), (0xE1, b"Exif\0\0MM")), "image-metadata"),
        (jpeg((0xE0, b"JFIF\0"), (0xFE, b"comment")), "image-metadata"),
        (webp((b"VP8 ", b"\0" * 10), (b"EXIF", b"MM\0*")), "image-metadata"),
        (png(IHDR, (b"auTh", b"x"), IDAT, IEND), "image-metadata"),
        (webp((b"VP8 ", b"\0" * 10), (b"NOTE", b"xx")), "image-metadata"),
        (JPEG_COMMENT_AFTER_SCAN, "image-metadata"),
        (png(IHDR, IDAT, IEND) + b"extra", "unreviewed-file-type"),
        (jpeg((0xE0, b"JFIF\0")) + b"extra", "unreviewed-file-type"),
        ("hello".encode("utf-16-le"), "unreviewed-file-type"),
        (png(IHDR, IDAT), "unreviewed-file-type"),
        (scan.PNG_SIGNATURE + b"\0\0\0\x50IHDR", "unreviewed-file-type"),
        ("한글".encode("cp949"), "unreviewed-file-type"),
        (b"GIF89a\x01\x00\x01\x00\x80\x00\x00\xff\xff\xff", "unreviewed-file-type"),
    ],
)
def test_binary_findings(data: bytes, rule: str) -> None:
    assert [f.rule for f in scan.scan_blob("img", data, NO_TERMS)] == [rule]


@pytest.mark.parametrize(
    "data",
    [
        png(IHDR, IDAT, IEND),
        jpeg((0xE0, b"JFIF\0"), (0xE2, b"ICC_PROFILE\0"), (0xEE, b"Adobe")),
        webp((b"VP8 ", b"\0" * 9)),
    ],
)
def test_clean_images_pass(data: bytes) -> None:
    assert scan.scan_blob("img", data, NO_TERMS) == []


def test_private_term_in_image_bytes() -> None:
    data = png(IHDR, (b"IDAT", b"..SecretName.."), IEND)
    terms = (scan.PrivateTerm(5, "secretname"),)
    assert [str(f) for f in scan.scan_blob("img", data, terms)] == [
        "img: private-term term #5"
    ]


def test_output_never_holds_the_match() -> None:
    samples = [
        j("hong", "@", "example", ".com"),
        j("010", "-1234", "-5678"),
        j("서울시 ", "강남구 ", "테헤란로 ", "123"),
        j("/Us", "ers/someone"),
    ]
    for sample in samples:
        findings = scan.scan_text("a.txt", f"x {sample} y", NO_TERMS)
        assert findings
        assert all(sample not in str(f) for f in findings)


def test_package_and_tests_pass_their_own_rules() -> None:
    files = sorted((REPO_ROOT / "pii_check").glob("*.py")) + sorted(
        (REPO_ROOT / "tests").glob("*.py")
    )
    assert files
    for path in files:
        assert scan.scan_blob(path.name, path.read_bytes(), NO_TERMS) == [], path.name


def git(repo: Path, *args: str) -> str:
    return subprocess.run(
        ["git", "-C", str(repo), *args], check=True, capture_output=True, text=True
    ).stdout


@pytest.fixture
def repo(store_repo: Path) -> Path:
    (store_repo / "index.html").write_text("<p>055-262-7771</p>\n", encoding="utf-8")
    git(store_repo, "add", "index.html")
    git(store_repo, "commit", "-q", "-m", "Add the page")
    return store_repo


def test_staged_clean(repo: Path) -> None:
    (repo / "index.html").write_text("<p>hello</p>\n", encoding="utf-8")
    git(repo, "add", "index.html")
    assert scan.scan_staged(repo, NO_TERMS) == []


def test_staged_content_and_identity(repo: Path) -> None:
    (repo / "notes.txt").write_text(j("call ", "010-1234", "-5678\n"), encoding="utf-8")
    git(repo, "add", "notes.txt")
    git(repo, "config", "user.name", "Someone Else")
    assert [str(f) for f in scan.scan_staged(repo, NO_TERMS)] == [
        "notes.txt:1: phone",
        "staged author: identity-name",
        "staged committer: identity-name",
    ]


def test_staged_path_name_is_hidden(repo: Path) -> None:
    secret = "secretname"
    (repo / f"{secret}.txt").write_text("hello\n", encoding="utf-8")
    git(repo, "add", f"{secret}.txt")
    findings = scan.scan_staged(repo, (scan.PrivateTerm(1, secret),))
    assert [str(f) for f in findings] == ["path #1 name:1: private-term term #1"]


def test_history_identity_message_submodule_and_tag(repo: Path) -> None:
    blob = git(repo, "rev-parse", "HEAD").strip()
    git(repo, "update-index", "--add", "--cacheinfo", f"160000,{blob},sub")
    git(
        repo,
        "-c",
        "user.name=Someone Else",
        "commit",
        "-q",
        "-m",
        j("Call ", "010-1234", "-5678"),
    )
    git(repo, "tag", "-a", "v1", "-m", j("Card ", "4111 ", "1111 ", "1111 ", "1111"))
    head = git(repo, "rev-parse", "HEAD").strip()[:12]
    found = {str(f) for f in scan.scan_history(repo, NO_TERMS)}
    assert found == {
        f"commit {head} author: identity-name",
        f"commit {head} committer: identity-name",
        f"commit {head} message:1: phone",
        f"commit {head} sub: submodule",
        "tag refs/tags/v1 message:1: card-number",
    }


def test_history_clean(repo: Path) -> None:
    assert scan.scan_history(repo, NO_TERMS) == []


def test_history_covers_merged_branches_and_deleted_files(repo: Path) -> None:
    git(repo, "switch", "-q", "-c", "side")
    (repo / "notes.txt").write_text(j("call ", "010-1234", "-5678\n"), encoding="utf-8")
    git(repo, "add", "notes.txt")
    git(repo, "commit", "-q", "-m", "Add notes")
    git(repo, "switch", "-q", "main")
    git(repo, "merge", "-q", "--no-ff", "-m", "Merge side", "side")
    git(repo, "branch", "-q", "-D", "side")
    git(repo, "rm", "-q", "notes.txt")
    git(repo, "commit", "-q", "-m", "Remove notes")
    found = [str(f) for f in scan.scan_history(repo, NO_TERMS)]
    assert len(found) == 1
    assert found[0].endswith(" notes.txt:1: phone")


def test_store_phone_in_international_form_passes() -> None:
    assert rules("+82 (0)55-262-7771") == set()


def test_history_reads_the_real_commit_behind_a_replace_ref(repo: Path) -> None:
    clean = git(repo, "rev-parse", "HEAD").strip()
    (repo / "notes.txt").write_text(j("call ", "010-1234", "-5678\n"), encoding="utf-8")
    git(repo, "add", "notes.txt")
    git(repo, "commit", "-q", "-m", "Add notes")
    git(repo, "replace", "HEAD", clean)
    found = [str(f) for f in scan.scan_history(repo, NO_TERMS)]
    assert len(found) == 1
    assert found[0].endswith(" notes.txt:1: phone")


def test_history_flags_refs_that_do_not_lead_to_a_commit(repo: Path) -> None:
    blob = git(repo, "rev-parse", "HEAD:index.html").strip()
    git(repo, "tag", "blob-tag", blob)
    git(repo, "tag", "-a", "-m", "release", "v1")
    git(repo, "tag", "-a", "-m", "outer", "v1-outer", "v1")
    assert [str(f) for f in scan.scan_history(repo, NO_TERMS)] == [
        "refs/tags/blob-tag: ref-not-a-commit",
        "tag refs/tags/v1-outer: ref-not-a-commit",
    ]


def test_store_github_pages_address_passes() -> None:
    assert rules("https://dimtao-changwon.github.io/") == set()


def test_private_list_drops_a_byte_order_mark(tmp_path: Path) -> None:
    path = tmp_path / "terms.txt"
    path.write_bytes(b"\xef\xbb\xbf" + "first\n".encode())
    assert scan.load_private_terms(path) == (scan.PrivateTerm(1, "first"),)


def test_private_list_refuses_a_comment_after_a_term(tmp_path: Path) -> None:
    path = tmp_path / "terms.txt"
    path.write_text("first  # the old account\n", encoding="utf-8")
    with pytest.raises(ValueError, match="line 1 of the private list") as error:
        scan.load_private_terms(path)
    assert "first" not in str(error.value)


def test_image_embedded_in_text_is_checked() -> None:
    photo = jpeg((0xE0, b"JFIF\0"), (0xE1, b"Exif\0\0MM"))
    page = (
        '<p>x</p>\n<img src="data:image/jpeg;base64,'
        + base64.b64encode(photo).decode()
        + '">\n'
    )
    assert [str(f) for f in scan.scan_blob("index.html", page.encode(), NO_TERMS)] == [
        "index.html:2 embedded image: image-metadata"
    ]
    clean = base64.b64encode(jpeg((0xE0, b"JFIF\0"))).decode()
    assert (
        scan.scan_blob("x", f"data:image/jpeg;base64,{clean}".encode(), NO_TERMS) == []
    )


def test_submodule_is_found_when_git_is_told_to_ignore_submodules(repo: Path) -> None:
    git(repo, "config", "diff.ignoreSubmodules", "all")
    head = git(repo, "rev-parse", "HEAD").strip()
    git(repo, "update-index", "--add", "--cacheinfo", f"160000,{head},sub")
    assert "sub: submodule" in [str(f) for f in scan.scan_staged(repo, NO_TERMS)]


def test_history_reads_extra_commit_header_lines(repo: Path) -> None:
    raw = git(repo, "cat-file", "commit", "HEAD")
    header, _, message = raw.partition("\n\n")
    extra = j("reviewer Someone <someone", "@", "example", ".com>")
    forged = subprocess.run(
        ["git", "-C", str(repo), "hash-object", "-t", "commit", "-w", "--stdin"],
        input=f"{header}\n{extra}\n\n{message}",
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()
    git(repo, "update-ref", "refs/heads/main", forged)
    assert [str(f) for f in scan.scan_history(repo, NO_TERMS)] == [
        f"commit {forged[:12]} header:1: email"
    ]


def test_store_manager_account_is_an_allowed_author() -> None:
    ident = "ssm1977 <371351775+ssm1977@users.noreply.github.com> 1766200000 +0900"
    assert scan.scan_identity("commit x author", ident, NO_TERMS) == []
